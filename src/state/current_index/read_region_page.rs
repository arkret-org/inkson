use super::*;

impl CurrentIndex {
    #[cfg(any(test, target_arch = "wasm32", feature = "spec-conformance"))]
    pub(super) async fn read_region_page(
        &self,
        realm: &str,
        prefix: String,
        after: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<CurrentTargetPage> {
        anyhow::ensure!(
            (1..=PAGE_LIMIT).contains(&limit),
            "invalid current page limit"
        );
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        if let Some(after) = after {
            anyhow::ensure!(
                after.starts_with(&prefix),
                "current page cursor has another target"
            );
        }
        let rows = self.backend.scan(&prefix, None, after, limit).await?;
        let has_more = rows.len() == limit;
        let mut next_cursor = None;
        let mut consumed = after.map(str::to_owned);
        let mut entries = Vec::new();
        let mut bytes_used = 0usize;
        for (key, bytes) in rows {
            let selector: CurrentSelector = serde_json::from_slice(&bytes)?;
            if let Some(entry) = self.ready_selector(realm, &selector, generation).await? {
                let size = arkret_sdk::canonical::canonical_json_bytes(&entry)?.len();
                anyhow::ensure!(size <= 8 * 1024 * 1024, "current entry exceeds byte limit");
                if bytes_used + size > 8 * 1024 * 1024 {
                    next_cursor = consumed.clone();
                    break;
                }
                bytes_used += size;
                entries.push(entry);
            }
            consumed = Some(key);
        }
        if next_cursor.is_none() && has_more {
            next_cursor = consumed;
        }
        Ok(CurrentTargetPage {
            entries,
            next_cursor,
        })
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn stage_frame(
        &self,
        expected_generation: u64,
        frame: &AccountSubscribeFrame,
    ) -> anyhow::Result<CurrentStage> {
        self.stage_verified_frame(
            expected_generation,
            frame,
            &std::collections::BTreeSet::new(),
        )
        .await
    }

    /// Stage one frame whose `preview_only` windows in
    /// `resolved_preview_streams` were replayed from genesis by a verified
    /// scan; every other preview window still withholds its current.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn stage_verified_frame(
        &self,
        expected_generation: u64,
        frame: &AccountSubscribeFrame,
        resolved_preview_streams: &std::collections::BTreeSet<arkret_sdk::StreamRef>,
    ) -> anyhow::Result<CurrentStage> {
        self.stage_verified_frame_with_snapshots(
            expected_generation,
            frame,
            resolved_preview_streams,
            &BTreeMap::new(),
        )
        .await
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn stage_verified_frame_with_snapshots(
        &self,
        expected_generation: u64,
        frame: &AccountSubscribeFrame,
        resolved_preview_streams: &std::collections::BTreeSet<arkret_sdk::StreamRef>,
        snapshots: &BTreeMap<String, crate::realm_events_engine::VerifiedCurrentSnapshot>,
    ) -> anyhow::Result<CurrentStage> {
        self.stage_committed_frame_with_snapshots(
            || Ok(expected_generation),
            frame,
            resolved_preview_streams,
            snapshots,
            None,
            None,
        )
        .await
    }

    /// Read the durable Account pointer only after acquiring the shared writer
    /// lease. A live Realm installer may advance it while this writer waits.
    pub(crate) async fn stage_committed_frame_with_snapshots(
        &self,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
        frame: &AccountSubscribeFrame,
        resolved_preview_streams: &std::collections::BTreeSet<arkret_sdk::StreamRef>,
        snapshots: &BTreeMap<String, crate::realm_events_engine::VerifiedCurrentSnapshot>,
        account_scope_changes: Option<&dyn Fn() -> anyhow::Result<BTreeSet<String>>>,
        verified_history: Option<&crate::realm_events_engine::VerifiedAccountFrame>,
    ) -> anyhow::Result<CurrentStage> {
        let snapshots = snapshots
            .iter()
            .map(|(realm, proof)| (realm.clone(), proof.snapshot()))
            .collect();
        self.stage_current_install_with_history(
            committed_generation,
            Some(frame),
            None,
            resolved_preview_streams,
            &snapshots,
            &|| {
                if let Some(history) = verified_history {
                    history.check_session()?;
                }
                Ok(())
            },
            None,
            None,
            account_scope_changes,
            verified_history,
        )
        .await
    }

    /// A genuine authenticated original enters the same current plan, lease,
    /// generation and GC transaction as Account current; it is not an Account frame.
    #[cfg(test)]
    pub(crate) async fn stage_own_station_snapshot(
        &self,
        expected_generation: u64,
        response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
            arkret_sdk::StreamRef,
            arkret_sdk::RealmStateSnapshot,
        >,
        guard: &dyn Fn() -> anyhow::Result<()>,
    ) -> anyhow::Result<CurrentStage> {
        self.stage_committed_own_station_snapshot(|| Ok(expected_generation), response, guard)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn stage_committed_own_station_snapshot(
        &self,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
        response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
            arkret_sdk::StreamRef,
            arkret_sdk::RealmStateSnapshot,
        >,
        guard: &dyn Fn() -> anyhow::Result<()>,
    ) -> anyhow::Result<CurrentStage> {
        self.stage_committed_own_station_snapshot_with_history(
            committed_generation,
            response,
            None,
            &[],
            guard,
        )
        .await
    }

    pub(crate) async fn stage_committed_own_station_snapshot_with_history(
        &self,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
        response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
            arkret_sdk::StreamRef,
            arkret_sdk::RealmStateSnapshot,
        >,
        transition: Option<crate::realm_events_engine::PinDisclosureTransition>,
        pages: &[garth::own_station_results::OwnStationScanPage],
        guard: &dyn Fn() -> anyhow::Result<()>,
    ) -> anyhow::Result<CurrentStage> {
        guard()?;
        // The authenticated carrier owns an immutable Snapshot. Validate its
        // complete structure/content address once; every later guard still
        // checks the live provider, session and caller's installation fence.
        garth::own_station_results::consume_bound_snapshot(response, response.request())?;
        let check = || -> anyhow::Result<()> {
            guard()?;
            response.value()?;
            Ok(())
        };
        check()?;
        let snapshot = response.value()?;
        let realm_id = response.request().require_realm_id()?;
        let realm = realm_id.to_string();
        let mut originals = Vec::new();
        for page in pages {
            anyhow::ensure!(
                page.session() == response.session(),
                "search replay belongs to another session"
            );
            originals.extend(page.rows()?.iter().cloned());
        }
        let entry = arkret_sdk::sync::RealmSyncEntry {
            committed_events: (!originals.is_empty()).then_some(originals),
            current: Some(
                arkret_models_collaboration::sync_frames::current_states::AccountStateView {
                    realm_id: realm_id.clone(),
                    governance_generation: snapshot.governance_generation,
                    stream_heads: snapshot.visible_stream_heads.clone(),
                    entries: snapshot.current_state_entries.clone(),
                },
            ),
            ..Default::default()
        };
        let snapshots = BTreeMap::from([(realm.clone(), snapshot)]);
        self.stage_current_install(
            committed_generation,
            None,
            Some((realm, entry)),
            &Default::default(),
            &snapshots,
            &check,
            Some((response.clone(), transition)),
            None,
            None,
        )
        .await
    }

    /// Confirm that an authenticated exact editing response still matches the
    /// installed peer revision and the Realm high-water at a single local cut.
    pub(crate) async fn require_consent_edit_cut(
        &self,
        committed_generation: u64,
        response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
            arkret_sdk::ConsentCurrentReadRequestBody,
            arkret_sdk::SelfConsentCurrentReadResponseBody,
        >,
    ) -> anyhow::Result<()> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned() && self.generation.load(Ordering::Acquire) == committed_generation,
            "Consent edit local current cut changed"
        );
        let value = response.value()?;
        let realm = value.realm_id().as_str();
        let progress = self.progress_at(realm, committed_generation).await?;
        anyhow::ensure!(
            progress.observed_governance_generation == Some(value.governance_generation())
                && progress
                    .observed_heads
                    .contains(value.effective_stream_head()),
            "Consent edit is older than the installed holder cut"
        );

        let selector = CurrentSelector::Consent {
            peer_id: response.request().peer.actor_id().clone(),
        };
        match value.current() {
            arkret_sdk::ConsentCurrentReadState::Present { current_state } => {
                let row = self
                    .visible_selector(realm, &selector, committed_generation)
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!("Consent edit has no installed accepted peer revision")
                    })?;
                anyhow::ensure!(
                    revision_of(&row) == &current_state.revision,
                    "Consent edit differs from the installed accepted peer revision"
                );
            }
            arkret_sdk::ConsentCurrentReadState::NeverWritten => {
                self.require_consent_never_written(realm, &selector, committed_generation)
                    .await?;
            }
        }
        response.value()?;
        Ok(())
    }

    pub(crate) async fn stage_consent_current(
        &self,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
        response: &arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
            arkret_sdk::ConsentCurrentReadRequestBody,
            arkret_sdk::SelfConsentCurrentReadResponseBody,
        >,
        guard: &dyn Fn() -> anyhow::Result<()>,
    ) -> anyhow::Result<CurrentStage> {
        let check = || -> anyhow::Result<()> {
            guard()?;
            // The SDK bound the independent PCR/authority and authenticated self session;
            // transferable PCRs additionally require an independently anchored assertion and JWS.
            // Recheck the session and short receipt lease at each install cut.
            response.value()?;
            Ok(())
        };
        check()?;
        let value = response.value()?;
        let rows = match value.current() {
            arkret_sdk::ConsentCurrentReadState::Present {
                current_state: result,
            } => {
                vec![serde_json::from_value::<CurrentState>(
                    serde_json::to_value(result)?,
                )?]
            }
            arkret_sdk::ConsentCurrentReadState::NeverWritten => Vec::new(),
        };
        let entry = arkret_sdk::sync::RealmSyncEntry {
            current: Some(
                arkret_models_collaboration::sync_frames::current_states::AccountStateView {
                    realm_id: value.realm_id().clone(),
                    governance_generation: value.governance_generation(),
                    stream_heads: vec![value.effective_stream_head().clone()],
                    entries: rows,
                },
            ),
            ..Default::default()
        };
        self.stage_current_install(
            committed_generation,
            None,
            Some((value.realm_id().to_string(), entry)),
            &Default::default(),
            &Default::default(),
            &check,
            None,
            Some(response.clone()),
            None,
        )
        .await
    }

    pub(super) async fn stage_current_install(
        &self,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
        frame: Option<&AccountSubscribeFrame>,
        standalone: Option<(String, arkret_sdk::sync::RealmSyncEntry)>,
        resolved_preview_streams: &std::collections::BTreeSet<arkret_sdk::StreamRef>,
        snapshots: &BTreeMap<String, &arkret_sdk::RealmStateSnapshot>,
        guard: &dyn Fn() -> anyhow::Result<()>,
        bound: Option<(
            crate::realm_events_engine::CreatorOwnSnapshot,
            Option<crate::realm_events_engine::PinDisclosureTransition>,
        )>,
        targeted_consent: Option<
            arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
                arkret_sdk::ConsentCurrentReadRequestBody,
                arkret_sdk::SelfConsentCurrentReadResponseBody,
            >,
        >,
        account_scope_changes: Option<&dyn Fn() -> anyhow::Result<BTreeSet<String>>>,
    ) -> anyhow::Result<CurrentStage> {
        self.stage_current_install_with_history(
            committed_generation,
            frame,
            standalone,
            resolved_preview_streams,
            snapshots,
            guard,
            bound,
            targeted_consent,
            account_scope_changes,
            None,
        )
        .await
    }

    pub(super) async fn stage_current_install_with_history(
        &self,
        committed_generation: impl FnOnce() -> anyhow::Result<u64>,
        frame: Option<&AccountSubscribeFrame>,
        standalone: Option<(String, arkret_sdk::sync::RealmSyncEntry)>,
        resolved_preview_streams: &std::collections::BTreeSet<arkret_sdk::StreamRef>,
        snapshots: &BTreeMap<String, &arkret_sdk::RealmStateSnapshot>,
        guard: &dyn Fn() -> anyhow::Result<()>,
        bound: Option<(
            crate::realm_events_engine::CreatorOwnSnapshot,
            Option<crate::realm_events_engine::PinDisclosureTransition>,
        )>,
        targeted_consent: Option<
            arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
                arkret_sdk::ConsentCurrentReadRequestBody,
                arkret_sdk::SelfConsentCurrentReadResponseBody,
            >,
        >,
        account_scope_changes: Option<&dyn Fn() -> anyhow::Result<BTreeSet<String>>>,
        verified_history: Option<&crate::realm_events_engine::VerifiedAccountFrame>,
    ) -> anyhow::Result<CurrentStage> {
        let lease = self.acquire_lease().await?;
        guard()?;
        if let Some(response) = &targeted_consent
            && matches!(
                response.value()?.current(),
                arkret_sdk::ConsentCurrentReadState::NeverWritten
            )
        {
            let arkret_sdk::ConsentPeer::Actor { actor_id } = &response.request().peer;
            let selector = CurrentSelector::Consent {
                peer_id: actor_id.clone(),
            };
            anyhow::ensure!(
                self.visible_selector(
                    response.value()?.realm_id().as_str(),
                    &selector,
                    self.generation.load(Ordering::Acquire)
                )
                .await?
                .is_none(),
                "never-written Consent contradicts an installed accepted peer current"
            );
        }
        let expected_generation = committed_generation()?;
        let account_scope_changes = account_scope_changes
            .map(|read| read())
            .transpose()?
            .unwrap_or_default();
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        if self.generation.load(Ordering::Acquire) != expected_generation {
            return Err(CurrentGenerationChanged.into());
        }
        if let Some(response) = &targeted_consent
            && matches!(
                response.value()?.current(),
                arkret_sdk::ConsentCurrentReadState::NeverWritten
            )
        {
            let selector = CurrentSelector::Consent {
                peer_id: response.request().peer.actor_id().clone(),
            };
            self.require_consent_never_written(
                response.value()?.realm_id().as_str(),
                &selector,
                expected_generation,
            )
            .await?;
            guard()?;
        }
        let generation = expected_generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("current generation exhausted"))?;
        let suffix = version(generation);
        let manifest_key = format!("{}stage/{suffix}", self.prefix);
        let deletes: Vec<String> = self
            .backend
            .get(&manifest_key)
            .await?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()?
            .unwrap_or_default();
        let mut writes = BTreeMap::<String, Vec<u8>>::new();
        let mut unversioned = BTreeMap::<String, Vec<u8>>::new();
        // Publish write barrier. Maintenance and staging share one lease, so the
        // epoch read here is the epoch the running mark phase collects under.
        // Marking every snapshot this frame roots, in the same apply as the
        // rows that root it, means a mark cursor that already passed a Realm
        // cannot lose the evidence and never has to restart its scan.
        let gc: GcState = self.load_state(&self.gc_state_key()).await?;
        guard()?;
        if frame.is_none()
            && targeted_consent.is_none()
            && standalone
                .as_ref()
                .is_none_or(|(_, entry)| entry.committed_events.as_ref().is_none_or(Vec::is_empty))
            && let Some((realm, _)) = &standalone
        {
            let snapshot = snapshots.get(realm).copied().ok_or_else(|| {
                anyhow::anyhow!("standalone current stage has no original snapshot")
            })?;
            let progress = self.progress_at(realm, expected_generation).await?;
            guard()?;
            let original_digest = hash(snapshot)?;
            if !progress.needs_refresh
                && progress.signed_snapshot.as_ref().is_some_and(|cut| {
                    cut.snapshot_id == snapshot.snapshot_id
                        && cut.original_digest.as_ref() == Some(&original_digest)
                })
            {
                return Ok(CurrentStage {
                    index: self.clone(),
                    previous_generation: expected_generation,
                    generation: expected_generation,
                    filtered: None,
                    changed: false,
                    _lease: lease,
                    publication: None,
                });
            }
        }
        let mut filtered = frame.cloned();
        let mut progress_updates = BTreeMap::<String, CurrentRealmProgress>::new();
        for realm in account_scope_changes {
            let mut progress = self.progress_at(&realm, expected_generation).await?;
            progress.remember_current_watermarks()?;
            progress.reset();
            progress_updates.insert(realm.clone(), progress);
            writes.insert(
                format!("{}refresh/{}/{suffix}", self.prefix, hash(&realm)?),
                serde_json::to_vec(&generation)?,
            );
        }
        if frame.is_some_and(|frame| {
            frame.kind == arkret_sdk::sync::AccountSubscribeFrameKind::ResyncRequired
        }) {
            writes.insert(
                format!("{}reset/{suffix}", self.prefix),
                serde_json::to_vec(&generation)?,
            );
        }
        if let Some(invalidations) = frame.and_then(|frame| frame.realm_invalidations.as_ref()) {
            for invalidation in invalidations {
                let realm = invalidation.realm_id.as_str();
                let mut progress = match progress_updates.get(realm) {
                    Some(progress) => progress.clone(),
                    None => self.progress_at(realm, expected_generation).await?,
                };
                if progress.has_invalidation
                    && invalidation.revision <= progress.invalidation_revision
                {
                    continue;
                }
                progress.remember_current_watermarks()?;
                progress.invalidate(invalidation.revision);
                progress_updates.insert(realm.to_owned(), progress);
                writes.insert(
                    format!("{}refresh/{}/{suffix}", self.prefix, hash(&realm)?),
                    serde_json::to_vec(&generation)?,
                );
            }
        }
        let mut standalone_entries = standalone.map(|entry| BTreeMap::from([entry]));
        let entries = match &mut filtered {
            Some(frame) => frame.realms_page.as_mut().map(|realms| &mut realms.entries),
            None => standalone_entries.as_mut(),
        };
        if let Some(entries) = entries {
            for (realm, incoming) in entries {
                guard()?;
                let snapshot = snapshots.get(realm).copied();
                if let Some(snapshot) = snapshot {
                    let current = incoming.current.as_mut().ok_or_else(|| {
                        anyhow::anyhow!("complete Snapshot has no Account current cut")
                    })?;
                    anyhow::ensure!(
                        crate::realm_events_engine::snapshot_covers_account_cut(snapshot, current),
                        "verified Snapshot does not cover Account cut"
                    );
                    // The fresh signed Snapshot is an independent complete cut.
                    // Account history may lag it; its baseline cannot describe
                    // these newer rows or turn their installation into a discard.
                    // A snapshot commits state only. Never transfer content
                    // coordinates across a change in tenure or stream heads.
                    let mut content = Vec::new();
                    if current.governance_generation == snapshot.governance_generation
                        && current.stream_heads == snapshot.visible_stream_heads
                    {
                        // A redaction on the signed cut overrides an
                        // independently delivered revision at the same head.
                        let removed = snapshot
                            .current_state_entries
                            .iter()
                            .filter_map(|row| match selector_of(row) {
                                arkret_wire::CurrentSelector::ObjectRedaction { target_ref } => {
                                    Some(target_ref.as_str())
                                }
                                _ => None,
                            })
                            .collect::<std::collections::BTreeSet<_>>();
                        content.extend(current.entries.iter().filter(|entry| matches!(selector_of(entry),
                            arkret_wire::CurrentSelector::MessageRevision{message_id} if !removed.contains(message_id.as_str()))).cloned());
                    }
                    current.governance_generation = snapshot.governance_generation;
                    current.stream_heads = snapshot.visible_stream_heads.clone();
                    current.entries = snapshot.current_state_entries.clone();
                    current.entries.extend(content);
                    incoming.baseline = None;
                }
                let mut previous = match progress_updates.remove(realm) {
                    Some(progress) => progress,
                    None => self.progress_at(realm, expected_generation).await?,
                };
                let pin_predecessor = bound
                    .as_ref()
                    .and_then(|(_, proof)| proof.as_ref())
                    .or_else(|| {
                        verified_history.and_then(|history| history.pin_disclosures.get(realm))
                    })
                    .filter(|proof| {
                        snapshot.is_some_and(|incoming| incoming.snapshot_id == proof.incoming)
                            && previous
                                .signed_snapshot
                                .as_ref()
                                .is_some_and(|cut| cut.snapshot_id == proof.previous)
                    });
                let frozen_baseline_page = snapshot.is_none() && incoming.baseline.is_some();
                if let Some(baseline) = &incoming.baseline {
                    if previous
                        .baseline
                        .as_ref()
                        .is_some_and(|old| old.snapshot_cursor == baseline.snapshot_cursor)
                    {
                        anyhow::ensure!(
                            incoming
                                .current
                                .as_ref()
                                .is_none_or(|current| previous.governance_generation
                                    == Some(current.governance_generation)),
                            "frozen current baseline changed governance generation"
                        );
                    }
                    if previous
                        .baseline
                        .as_ref()
                        .is_none_or(|old| old.snapshot_cursor != baseline.snapshot_cursor)
                    {
                        previous.baseline_started_generation = Some(generation);
                    }
                    if let Some(cursor) = frame.and_then(|frame| frame.cursor.as_ref()) {
                        let page_prefix = format!(
                            "{}seen/{}/{}/page-{}/",
                            self.prefix,
                            snapshot_key(&baseline.snapshot_cursor)?,
                            hash(realm)?,
                            hash(cursor)?
                        );
                        let digest = hash(incoming)?;
                        if let Some(previous_digest) = self
                            .latest::<String>(&page_prefix, expected_generation)
                            .await?
                        {
                            anyhow::ensure!(
                                previous_digest == digest,
                                "frozen current page changed bytes"
                            );
                        } else {
                            writes.insert(
                                format!("{page_prefix}{suffix}"),
                                serde_json::to_vec(&digest)?,
                            );
                        }
                    }
                }
                if snapshot.is_none()
                    && current_reads_preview_stream(incoming, resolved_preview_streams)
                {
                    // Without a verified Snapshot, a preview-only window
                    // cannot supply exact current or baseline coverage.
                    incoming.current = None;
                    incoming.baseline = None;
                }
                if let Some(baseline) = &incoming.baseline {
                    anyhow::ensure!(
                        baseline.coverage.realm_id.as_str() == realm,
                        "current coverage belongs to another Realm"
                    );
                    anyhow::ensure!(
                        !baseline.complete || baseline.coverage.complete_for_authorized_streams,
                        "complete current baseline has incomplete stream coverage"
                    );
                }
                previous.remember_current_watermarks()?;
                // Keep the old authenticated coordinates until every row in
                // this batch has been checked against both sides of the cut.
                let retained_heads = previous.observed_heads.clone();
                if let Some(current) = &incoming.current {
                    anyhow::ensure!(
                        previous
                            .observed_governance_generation
                            .is_none_or(|old| current.governance_generation >= old),
                        "current governance generation regresses observed authority"
                    );
                    for old in &previous.observed_heads {
                        if let Some(new) = current
                            .stream_heads
                            .iter()
                            .find(|head| head.stream_ref == old.stream_ref)
                        {
                            require_compatible_stream_coordinates(old, new)?;
                            if new.stream_position < old.stream_position && !frozen_baseline_page {
                                return Err(CurrentCutSuperseded.into());
                            }
                            anyhow::ensure!(
                                new.stream_position != old.stream_position
                                    || (new.stream_position == old.stream_position
                                        && new.commit_id == old.commit_id),
                                "current head regresses or forks observed stream"
                            );
                        }
                    }
                    previous.observed_governance_generation = Some(current.governance_generation);
                    for head in &current.stream_heads {
                        match previous
                            .observed_heads
                            .iter_mut()
                            .find(|old| old.stream_ref == head.stream_ref)
                        {
                            Some(old) if head.stream_position > old.stream_position => {
                                *old = head.clone()
                            }
                            Some(_) => {}
                            None => previous.observed_heads.push(head.clone()),
                        }
                    }
                    if snapshot.is_some()
                        && let Some(installed) = &previous.signed_snapshot
                    {
                        for old in &installed.stream_heads {
                            if let Some(new) = current
                                .stream_heads
                                .iter()
                                .find(|head| head.stream_ref == old.stream_ref)
                            {
                                require_compatible_stream_coordinates(old, new)?;
                                anyhow::ensure!(
                                    new.stream_position > old.stream_position
                                        || (new.stream_position == old.stream_position
                                            && new.commit_id == old.commit_id),
                                    "signed current Snapshot regresses an installed stream head"
                                );
                            }
                        }
                    }
                    if !frozen_baseline_page
                        && previous.signed_snapshot.as_ref().is_some_and(|cut| {
                            cut.stream_heads.len() != current.stream_heads.len()
                                || !current
                                    .stream_heads
                                    .iter()
                                    .all(|head| cut.stream_heads.contains(head))
                        })
                    {
                        previous.signed_snapshot = None;
                        previous.needs_refresh = true;
                    }
                    current
                        .validate()
                        .map_err(|error| anyhow::anyhow!("{error}"))?;
                    anyhow::ensure!(
                        current.realm_id.as_str() == realm,
                        "current result belongs to another Realm"
                    );
                    if let Some(baseline) = &incoming.baseline {
                        anyhow::ensure!(
                            current.stream_heads == baseline.coverage.stream_heads,
                            "current result and baseline have different stream heads"
                        );
                    }
                    if let Some(installed) = previous.governance_generation {
                        anyhow::ensure!(
                            current.governance_generation >= installed,
                            "older governance generation cannot replace current results"
                        );
                        if current.governance_generation > installed {
                            anyhow::ensure!(
                                incoming.baseline.is_some()
                                    || snapshot.is_some()
                                    || targeted_consent.is_some(),
                                "governance generation changed without a fresh baseline"
                            );
                            previous.begin_governance_generation(current.governance_generation);
                        }
                    } else {
                        previous.governance_generation = Some(current.governance_generation);
                    }
                }
                let mut plan = plan_current_install(&previous, incoming)?;
                if let Some(snapshot) = snapshot {
                    anyhow::ensure!(
                        !plan.discard_frame
                            && incoming.unavailable.is_none()
                            && incoming.current.is_some(),
                        "signed current Snapshot cannot complete a discarded or unavailable cut"
                    );
                    plan.progress.signed_snapshot = Some(SignedSnapshotCoverage {
                        snapshot_id: snapshot.snapshot_id.clone(),
                        stream_heads: snapshot.visible_stream_heads.clone(),
                        original_digest: Some(hash(snapshot)?),
                        search_floor: Some(snapshot.retention_and_history_floor.clone()),
                        search_grants: Some(
                            snapshot
                                .current_state_entries
                                .iter()
                                .filter_map(|row| match selector_of(row) {
                                    CurrentSelector::CapabilityGrant { grant_id } => {
                                        Some(grant_id.clone())
                                    }
                                    _ => None,
                                })
                                .collect(),
                        ),
                        search_policies: Some(
                            snapshot
                                .current_state_entries
                                .iter()
                                .filter_map(|row| match selector_of(row) {
                                    CurrentSelector::Policy { policy_id } => {
                                        Some(policy_id.clone())
                                    }
                                    _ => None,
                                })
                                .collect(),
                        ),
                    });
                    plan.progress.needs_refresh = false;
                    plan.cleanup = Some(CurrentCoverageCleanup {
                        snapshot_cursor: snapshot.snapshot_id.to_string(),
                    });
                }
                let baseline = incoming.baseline.clone();
                let mut accepted = Vec::new();
                let mut delivered = std::collections::BTreeSet::new();
                let mut delivered_positions = BTreeMap::new();
                let mut delivered_commits = BTreeMap::new();
                // `RealmSyncEntry::current` is the Station's typed
                // `AccountStateView`; its entries are already selected and
                // signed, so nothing is re-decoded out of opaque JSON here.
                let entries = incoming
                    .current
                    .as_ref()
                    .map(|current| current.entries.clone())
                    .unwrap_or_default();
                anyhow::ensure!(
                    snapshot.is_some() || targeted_consent.is_some() || entries.len() <= 100,
                    "current selector limit exceeded"
                );
                let realm_stream = arkret_wire::StreamRef::Realm {
                    realm_id: arkret_sdk::RealmId::new(realm.clone())?,
                };
                for entry in &entries {
                    if plan.discard_frame {
                        break;
                    }
                    let selector = selector_of(entry);
                    let CurrentState::Value { revision, .. } = entry;
                    let row_head = arkret_wire::CommitStreamHead {
                        stream_ref: realm_stream.clone(),
                        commit_id: revision.commit_id.clone(),
                        stream_position: revision.stream_position,
                    };
                    anyhow::ensure!(
                        delivered_positions
                            .insert(
                                (&realm_stream, revision.stream_position),
                                &revision.commit_id
                            )
                            .is_none_or(|old| old == &revision.commit_id)
                            && delivered_commits
                                .insert(
                                    (&realm_stream, &revision.commit_id),
                                    revision.stream_position
                                )
                                .is_none_or(|old| old == revision.stream_position),
                        "current rows conflict on native stream coordinates"
                    );
                    for known in retained_heads
                        .iter()
                        .chain(previous.observed_heads.iter())
                        .chain(
                            incoming
                                .current
                                .iter()
                                .flat_map(|current| &current.stream_heads),
                        )
                    {
                        require_compatible_stream_coordinates(known, &row_head)?;
                    }
                    let key = selector_key(selector)?;
                    anyhow::ensure!(delivered.insert(key.clone()), "duplicate current selector");
                    // This commitment belongs to the immutable disclosure, not
                    // the mutable current row that a live delta may advance.
                    let disclosed_digest = if let Some(coverage) = snapshot
                        .map(|s| s.snapshot_id.to_string())
                        .or_else(|| baseline.as_ref().map(|b| b.snapshot_cursor.clone()))
                    {
                        let digest = arkret_wire::Hash::new(
                            arkret_sdk::canonical::canonical_sha256(entry)?,
                        )?;
                        let retained = self
                            .seen_digest(&coverage, realm, selector, expected_generation)
                            .await?;
                        anyhow::ensure!(
                            retained.as_ref().is_none_or(|old| old == &digest),
                            "frozen current selector changed its original row"
                        );
                        if snapshot.is_none()
                            && previous
                                .baseline
                                .as_ref()
                                .is_some_and(|old| old.snapshot_cursor == coverage && old.complete)
                        {
                            anyhow::ensure!(
                                retained.is_some(),
                                "completed frozen baseline added an unknown selector"
                            );
                        }
                        Some(digest)
                    } else {
                        None
                    };
                    let old = self
                        .raw_selector(realm, selector, expected_generation)
                        .await?;
                    if snapshot.is_some()
                        && old.as_ref().is_some_and(|old| {
                            revision_of(old).stream_position > revision_of(entry).stream_position
                        })
                    {
                        anyhow::bail!("signed current Snapshot predates an installed current row");
                    }
                    let pin_view_change = if let (Some(proof), Some(old)) =
                        (pin_predecessor, old.as_ref())
                        && matches!(selector, CurrentSelector::Pin { .. })
                        && revision_of(old) == revision
                        && old != entry
                    {
                        // The Garth comparison covered these exact snapshots. A later delta may
                        // have replaced the durable row, so match its certified preimage as well.
                        let retained = self
                            .seen_digest(
                                proof.previous.as_ref(),
                                realm,
                                selector,
                                expected_generation,
                            )
                            .await?;
                        let old_digest =
                            arkret_wire::Hash::new(arkret_sdk::canonical::canonical_sha256(old)?)?;
                        retained.as_ref() == Some(&old_digest)
                    } else {
                        false
                    };
                    let (write, seen) = if pin_view_change {
                        (true, false)
                    } else {
                        plan_current_entry(
                            &previous,
                            baseline.as_ref(),
                            entry,
                            old.as_ref(),
                            snapshot.is_some(),
                        )?
                    };
                    if seen || snapshot.is_some() {
                        plan.seen_selectors.push((
                            key,
                            disclosed_digest.ok_or_else(|| {
                                anyhow::anyhow!("current disclosure has no original row commitment")
                            })?,
                        ));
                    }
                    if let Some(retired) =
                        self.retired(realm, selector, expected_generation).await?
                    {
                        anyhow::ensure!(
                            retired.target == target_of(selector),
                            "retired selector changed its target"
                        );
                        anyhow::ensure!(
                            retired.revision.commit_id != revision_of(entry).commit_id
                                || retired.revision.stream_position
                                    == revision_of(entry).stream_position,
                            "retired current Commit changed its native stream position"
                        );
                        if retired.revision.stream_position == revision_of(entry).stream_position {
                            anyhow::ensure!(
                                retired.revision == *revision_of(entry),
                                "retired current forked at the same stream position"
                            );
                            anyhow::ensure!(
                                pin_view_change || retired.digest == hash(entry)?,
                                "retired current changed at same revision"
                            );
                        }
                        if retired.revision.stream_position > revision_of(entry).stream_position {
                            continue;
                        }
                    }
                    if !write {
                        continue;
                    }
                    accepted.push(entry.clone());
                }
                plan.writes = accepted;
                if incoming.unavailable.is_some() {
                    writes.insert(
                        format!("{}refresh/{}/{suffix}", self.prefix, hash(realm)?),
                        serde_json::to_vec(&generation)?,
                    );
                }
                if plan.discard_frame {
                    incoming.current = None;
                    incoming.baseline = None;
                } else {
                    if let Some(current) = incoming.current.as_mut() {
                        // Keep the frame's authority coordinates; only the
                        // entry set is narrowed to what this install accepted.
                        current.entries = plan.writes.clone();
                    }
                    let coverage_key = snapshot.map(|s| s.snapshot_id.to_string()).or_else(|| {
                        plan.progress
                            .baseline
                            .as_ref()
                            .map(|b| b.snapshot_cursor.clone())
                    });
                    if let Some(coverage_key) = coverage_key {
                        for (selector, digest) in &plan.seen_selectors {
                            let selector: CurrentSelector = serde_json::from_str(selector)?;
                            writes.insert(
                                format!(
                                    "{}{suffix}",
                                    self.seen_prefix(coverage_key.as_str(), realm, &selector)?
                                ),
                                serde_json::to_vec(digest)?,
                            );
                        }
                    }
                    for entry in &plan.writes {
                        let selector = selector_of(entry);
                        let target = target_of(selector);
                        writes.insert(
                            format!("{}{suffix}", self.row_prefix(realm, selector)?),
                            serde_json::to_vec(entry)?,
                        );
                        unversioned.insert(
                            format!("{}prune/{}/{}", self.prefix, hash(realm)?, hash(selector)?),
                            serde_json::to_vec(&PruneTask {
                                realm: realm.clone(),
                                selector: selector.clone(),
                            })?,
                        );
                        unversioned.insert(
                            format!(
                                "{}target/{}/{}/{}",
                                self.prefix,
                                hash(realm)?,
                                target_key(&target)?,
                                hash(selector)?
                            ),
                            serde_json::to_vec(selector)?,
                        );
                    }
                    if let Some(cleanup) = &plan.cleanup {
                        let prefix = self.mark_prefix(realm)?;
                        let old = self
                            .latest::<CoverageMark>(&prefix, expected_generation)
                            .await?;
                        if old.as_ref().is_none_or(|old| old.generation <= generation) {
                            unversioned.insert(
                                self.gc_mark_key(
                                    gc.epoch,
                                    &snapshot_key(cleanup.snapshot_cursor.as_str())?,
                                ),
                                serde_json::to_vec(&true)?,
                            );
                            writes.insert(
                                format!("{prefix}{suffix}"),
                                serde_json::to_vec(&CoverageMark {
                                    snapshot: cleanup.snapshot_cursor.clone(),
                                    generation,
                                    started_generation: if snapshot.is_some() {
                                        generation
                                    } else {
                                        plan.progress
                                            .baseline_started_generation
                                            .ok_or_else(|| {
                                                anyhow::anyhow!(
                                                    "completed current baseline has no starting generation"
                                                )
                                            })?
                                    },
                                    stream_heads: incoming
                                        .current
                                        .as_ref()
                                        .map(|current| current.stream_heads.clone())
                                        .unwrap_or_default(),
                                })?,
                            );
                            writes.insert(
                                format!("{}cleanup/{suffix}/{}", self.prefix, hash(realm)?),
                                serde_json::to_vec(&CleanupTask {
                                    realm: realm.clone(),
                                    after: None,
                                    generation,
                                })?,
                            );
                        }
                    }
                }
                if !plan.discard_frame && incoming.unavailable.is_none() {
                    self.stage_search_rows(
                        incoming,
                        snapshot,
                        expected_generation,
                        &suffix,
                        &mut writes,
                        &mut unversioned,
                    )
                    .await?;
                    // Live installs contain only session-bound verified scan pages.
                    // Ordinary Account frame rows alone cannot prove continuity.
                    if bound.is_some()
                        && let Some(rows) = incoming.committed_events.as_deref()
                    {
                        for stream_rows in
                            rows.chunk_by(|a, b| a.commit().stream_ref == b.commit().stream_ref)
                        {
                            self.stage_search_suffix(
                                stream_rows,
                                expected_generation,
                                &suffix,
                                &mut writes,
                            )
                            .await?;
                        }
                    }
                }
                progress_updates.insert(realm.clone(), plan.progress.clone());
            }
        }
        // Recovery scans are independently admitted originals, even when the
        // Account crop does not repeat their Events. Index them at this same
        // durable pointer; they supply no current authority or Account cursor.
        if let Some(history) = verified_history {
            history.check_session()?;
            for page in history.own_pages() {
                self.stage_recovered_search_rows(
                    page.rows()?,
                    expected_generation,
                    &suffix,
                    &mut writes,
                    &mut unversioned,
                )
                .await?;
            }
            history.check_session()?;
        }
        for (realm, progress) in progress_updates {
            if let Some(cut) = &progress.signed_snapshot {
                unversioned.insert(
                    self.gc_mark_key(gc.epoch, &snapshot_key(cut.snapshot_id.as_str())?),
                    serde_json::to_vec(&true)?,
                );
            }
            if let Some(baseline) = &progress.baseline {
                unversioned.insert(
                    self.gc_mark_key(gc.epoch, &snapshot_key(baseline.snapshot_cursor.as_str())?),
                    serde_json::to_vec(&true)?,
                );
            }
            writes.insert(
                format!("{}{suffix}", self.progress_prefix(&realm)?),
                serde_json::to_vec(&progress)?,
            );
        }
        if gc.idle || !gc.dirty {
            let mut woken = gc.clone();
            woken.idle = false;
            woken.dirty = true;
            unversioned.insert(self.gc_state_key(), serde_json::to_vec(&woken)?);
        }
        let mut manifest = writes.keys().cloned().collect::<Vec<_>>();
        for key in unversioned.keys() {
            if deletes.contains(key) || self.backend.get(key).await?.is_none() {
                manifest.push(key.clone());
            }
        }
        writes.insert(manifest_key, serde_json::to_vec(&manifest)?);
        writes.extend(unversioned);
        let writes: Vec<_> = writes.into_iter().collect();
        let publication = AccountPublication {
            _lease: lease._cross.clone(),
            generation,
            deletes: Arc::new(deletes.clone()),
            writes: Arc::new(writes.clone()),
        };
        let stage = CurrentStage {
            index: self.clone(),
            previous_generation: expected_generation,
            generation,
            filtered,
            changed: true,
            _lease: lease,
            publication: Some(publication),
        };
        guard()?;
        let stage = complete_independently(async move {
            if let Some(bound) = &targeted_consent {
                bound.value()?;
            }
            if let Some((bound, _)) = &bound {
                bound.value()?;
            }
            Ok(stage)
        })
        .await?;
        guard()?;
        Ok(stage)
    }
}
