use super::*;

impl CurrentIndex {
    /// Member authoring reads a joined Realm member at a complete durable cut.
    #[cfg(test)]
    pub(crate) async fn read_parent_membership_revision_ready(
        &self,
        realm: &arkret_sdk::RealmId,
        member: &arkret_sdk::ActorId,
    ) -> anyhow::Result<arkret_wire::CurrentRevision> {
        self.read_parent_membership_revision_at_complete_cut(realm, member)
            .await?
            .ok_or_else(|| anyhow::anyhow!("membership requires a complete verified Realm cut"))
    }

    pub(crate) async fn read_parent_membership_revision_at_complete_cut(
        &self,
        realm: &arkret_sdk::RealmId,
        member: &arkret_sdk::ActorId,
    ) -> anyhow::Result<Option<arkret_wire::CurrentRevision>> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm.as_str(), generation).await?;
        if !progress_is_complete_cut(&progress, realm) {
            return Ok(None);
        }
        let selector = CurrentSelector::MemberState {
            actor_id: member.clone(),
        };
        self.ready_selector(realm.as_str(), &selector, generation)
            .await?
            .and_then(|entry| entry.active_realm_member_revision(realm, member))
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("the target has no verified current Realm join"))
    }

    /// Read only the requested navigation candidates at one frozen generation.
    /// Positive, product-ready current rows determine mode; missing rows never
    /// imply Chat. This avoids scanning message history for a sidebar update.
    pub(crate) async fn read_navigation_strands(
        &self,
        realm: &arkret_sdk::RealmId,
        ids: &[arkret_sdk::StrandId],
    ) -> anyhow::Result<Vec<CurrentState>> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let mut strands = Vec::new();
        for id in ids {
            if self
                .read_strand_at_generation(realm, id, generation)
                .await?
                .is_some()
                && let Some(row) = self
                    .ready_selector(
                        realm.as_str(),
                        &CurrentSelector::Strand {
                            strand_id: id.clone(),
                        },
                        generation,
                    )
                    .await?
            {
                strands.push(row);
            }
        }
        Ok(strands)
    }

    /// The installed complete verified cut, not a cached projection, binds a
    /// decrypted Signal's Strand to its current Realm.
    pub(crate) async fn read_strand_ready(
        &self,
        realm: &arkret_sdk::RealmId,
        strand_id: &arkret_sdk::StrandId,
    ) -> anyhow::Result<Option<arkret_sdk::Strand>> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm.as_str(), generation).await?;
        anyhow::ensure!(
            progress_is_complete_cut(&progress, realm),
            "Strand current requires a complete verified cut"
        );
        self.read_strand_at_generation(realm, strand_id, generation)
            .await
    }

    pub(super) async fn read_strand_at_generation(
        &self,
        realm: &arkret_sdk::RealmId,
        strand_id: &arkret_sdk::StrandId,
        generation: u64,
    ) -> anyhow::Result<Option<arkret_sdk::Strand>> {
        let selector = CurrentSelector::Strand {
            strand_id: strand_id.clone(),
        };
        match self
            .ready_selector(realm.as_str(), &selector, generation)
            .await?
        {
            None => Ok(None),
            Some(CurrentState::Value {
                selector: found,
                value,
                ..
            }) if found == selector => {
                let current: arkret_sdk::Strand = serde_json::from_value(value)?;
                anyhow::ensure!(
                    current.id.as_ref() == Some(strand_id)
                        && current.realm_id == *realm
                        && current.schema == arkret_wire::SchemaId::STRAND_V1,
                    "Strand current differs from its selected subject"
                );
                if current.encrypted_metadata.is_none() {
                    current.validate_title()?;
                }
                current.validate_profile_activation()?;
                current.validate_content_surfaces()?;
                Ok(Some(current))
            }
            Some(_) => anyhow::bail!("Strand current selector returned another family"),
        }
    }

    /// Typing requires both endpoints to remain effective members at the
    /// same complete cut as the decrypted target. This grants no action.
    pub(crate) async fn read_typing_strand_ready(
        &self,
        scope: &arkret_sdk::ScopeRef,
        strand_id: &arkret_sdk::StrandId,
        sender: &arkret_sdk::ActorId,
        recipient: &arkret_sdk::ActorId,
    ) -> anyhow::Result<Option<arkret_sdk::Strand>> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let realm = scope.require_realm_id()?;
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm.as_str(), generation).await?;
        anyhow::ensure!(
            progress_is_complete_cut(&progress, realm),
            "Typing requires a complete verified cut"
        );
        for actor in [sender, recipient] {
            let Some(parent) = self
                .ready_selector(
                    realm.as_str(),
                    &CurrentSelector::MemberState {
                        actor_id: actor.clone(),
                    },
                    generation,
                )
                .await?
            else {
                return Ok(None);
            };
            if parent.active_realm_member_revision(realm, actor).is_none() {
                return Ok(None);
            }
        }
        let current = self
            .read_strand_at_generation(realm, strand_id, generation)
            .await?;
        Ok(current.filter(|strand| {
            strand
                .tracks
                .get("discussion")
                .is_some_and(|track| track.enabled != Some(false))
        }))
    }

    /// A Call selector derives from its accepted create Event. Only the installed
    /// verified current cut may establish its existence and exact scope.
    pub(crate) async fn read_call_state_ready(
        &self,
        scope: &arkret_sdk::ScopeRef,
        call_id: &arkret_sdk::CallId,
    ) -> anyhow::Result<
        Option<arkret_models_collaboration::events_payloads::call::CallStateCurrentValue>,
    > {
        let arkret_sdk::ScopeRef::Realm { realm_id: realm } = scope else {
            anyhow::bail!("Call current requires an ordinary Realm scope");
        };
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm.as_str(), generation).await?;
        anyhow::ensure!(
            progress_is_complete_cut(&progress, realm),
            "Call current requires a complete verified cut"
        );
        let selector = CurrentSelector::CallState {
            call_id: call_id.clone(),
        };
        match self
            .ready_selector(realm.as_str(), &selector, generation)
            .await?
        {
            None => Ok(None),
            Some(CurrentState::Value {
                selector: found,
                value,
                ..
            }) if found == selector => {
                let current:arkret_models_collaboration::events_payloads::call::CallStateCurrentValue=serde_json::from_value(value)?;
                current.validate().map_err(anyhow::Error::msg)?;
                Ok(Some(current))
            }
            Some(_) => anyhow::bail!("Call current selector returned another family"),
        }
    }

    pub(super) async fn ready_selector(
        &self,
        realm: &str,
        selector: &CurrentSelector,
        generation: u64,
    ) -> anyhow::Result<Option<CurrentState>> {
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let Some(entry) = self.visible_selector(realm, selector, generation).await? else {
            return Ok(None);
        };
        let progress = self.progress_at(realm, generation).await?;
        let floor = self
            .latest::<u64>(
                &format!("{}refresh/{}/", self.prefix, hash(&realm)?),
                generation,
            )
            .await?
            .unwrap_or(0)
            .max(
                self.latest::<u64>(&format!("{}reset/", self.prefix), generation)
                    .await?
                    .unwrap_or(0),
            );
        let row_generation = self
            .latest_generation(&self.row_prefix(realm, selector)?, generation)
            .await?;
        if progress.needs_refresh
            || row_generation < floor
            || revision_of(&entry).stream_position < progress.invalidation_revision
        {
            let coverage_key = progress
                .signed_snapshot
                .as_ref()
                .map(|cut| cut.snapshot_id.to_string())
                .or_else(|| {
                    progress
                        .baseline
                        .as_ref()
                        .filter(|baseline| {
                            progress.invalidated_snapshot.as_deref()
                                != Some(baseline.snapshot_cursor.as_str())
                        })
                        .map(|baseline| baseline.snapshot_cursor.clone())
                });
            let seen = match coverage_key {
                Some(coverage_key) => {
                    let digest = self
                        .seen_digest(&coverage_key, realm, selector, generation)
                        .await?;
                    let seen = self
                        .latest_generation(
                            &self.seen_prefix(coverage_key.as_str(), realm, selector)?,
                            generation,
                        )
                        .await?;
                    digest.is_some() && seen > 0 && seen >= floor
                }
                _ => false,
            };
            if !seen {
                return Ok(None);
            }
        }
        Ok(Some(entry))
    }
    /// A frame cannot overrule a newer locally verified governance observation.
    pub(crate) async fn signal_product_cut_current(
        &self,
        material: &arkret_models_collaboration::RealmSignalProductAuthority,
    ) -> anyhow::Result<bool> {
        let _lease = self.acquire_lease().await?;
        if self.is_poisoned() {
            return Ok(false);
        }
        let realm = material.current_realm_head.stream_ref.require_realm_id()?;
        let progress = self
            .progress_at(realm.as_str(), self.generation.load(Ordering::Acquire))
            .await?;
        if !progress_is_complete_cut(&progress, realm) {
            return Ok(false);
        }
        let installed = progress
            .signed_snapshot
            .as_ref()
            .map(|c| &c.stream_heads)
            .or_else(|| progress.baseline.as_ref().map(|b| &b.coverage.stream_heads));
        let Some(installed) = installed else {
            return Ok(false);
        };
        let head = &material.current_realm_head;
        if !installed.contains(head) {
            return Ok(false);
        }
        for known in installed.iter().chain(&progress.observed_heads) {
            require_compatible_stream_coordinates(known, head)?;
            if known.stream_ref == head.stream_ref
                && (known.stream_position > head.stream_position
                    || (known.stream_position == head.stream_position
                        && known.commit_id != head.commit_id))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) async fn read_progress(&self, realm: &str) -> anyhow::Result<CurrentRealmProgress> {
        let _lease = self.acquire_lease().await?;
        self.progress_at(realm, self.generation.load(Ordering::Acquire))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn read_target_page(
        &self,
        realm: &str,
        target: &CurrentTarget,
        after: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<CurrentTargetPage> {
        let prefix = format!(
            "{}target/{}/{}/",
            self.prefix,
            hash(&realm)?,
            target_key(target)?
        );
        self.read_region_page(realm, prefix, after, limit).await
    }
    /// One bounded page of every product-ready current row of a Realm, in
    /// index order. `next_cursor` resumes the scan; `None` means the Realm's
    /// rows are exhausted.
    #[cfg(any(test, target_arch = "wasm32", feature = "spec-conformance"))]
    pub(crate) async fn read_realm_page(
        &self,
        realm: &str,
        after: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<CurrentTargetPage> {
        let prefix = format!("{}target/{}/", self.prefix, hash(&realm)?);
        self.read_region_page(realm, prefix, after, limit).await
    }
    pub(crate) async fn read_realm_cut(&self, realm: &str) -> anyhow::Result<CurrentRealmRead> {
        let lease = self.acquire_lease().await?;
        self.read_cut_under_lease(realm, self.generation.load(Ordering::Acquire), Some(lease))
            .await
    }

    pub(super) async fn read_cut_under_lease(
        &self,
        realm: &str,
        generation: u64,
        lease: Option<CurrentLease>,
    ) -> anyhow::Result<CurrentRealmRead> {
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let progress = self.progress_at(realm, generation).await?;
        let complete = progress_is_complete_cut(&progress, &arkret_sdk::RealmId::new(realm)?);
        let prefix = format!("{}target/{}/", self.prefix, hash(&realm)?);
        let mut after = None;
        let mut entries = Vec::new();
        let mut pending = self
            .preview
            .iter()
            .flat_map(|p| p.writes.iter())
            .filter(|(key, _)| key.starts_with(&prefix))
            .peekable();
        loop {
            let page = self
                .backend
                .scan(&prefix, None, after.as_deref(), PAGE_LIMIT)
                .await?;
            let count = page.len();
            after = page.last().map(|(key, _)| key.clone());
            let mut page = page.into_iter().peekable();
            // Merge in target order, preferring a staged key over its old value.
            while let Some((key, _)) = page.peek() {
                let bytes = if let Some((next, bytes)) = pending.next_if(|(next, _)| next <= key) {
                    if next == key {
                        page.next();
                    }
                    bytes.clone()
                } else if let Some((_, bytes)) = page.next() {
                    bytes
                } else {
                    break;
                };
                let selector: CurrentSelector = serde_json::from_slice(&bytes)?;
                if let Some(entry) = self.ready_selector(realm, &selector, generation).await? {
                    entries.push(entry);
                }
            }
            if count < PAGE_LIMIT {
                break;
            }
        }
        for (_, bytes) in pending {
            let selector: CurrentSelector = serde_json::from_slice(bytes)?;
            if let Some(entry) = self.ready_selector(realm, &selector, generation).await? {
                entries.push(entry);
            }
        }
        // Use the recipient's signed floor, not the Device's MLS Add or the
        // object's creation timestamp. An older snapshot cannot override a
        // later change to the Realm's disclosure policy.
        let since_join_floor = progress.signed_snapshot.as_ref()
            .and_then(|cut| cut.search_floor.as_ref())
            .filter(|floor| complete && floor.history_access == arkret_sdk::HistoryAccess::SinceJoin)
            .and_then(|floor| floor.stream_floors.iter().find(|row| matches!(
                &row.stream_ref, arkret_wire::StreamRef::Realm { realm_id } if realm_id.as_str() == realm
            )))
            .map(|row| row.oldest_position)
            .filter(|position| *position > 0 && entries.iter().any(|entry| matches!(
                entry, CurrentState::Value { selector: CurrentSelector::RealmSettings, value, .. }
                    if value["history_access"].as_str() == Some(arkret_sdk::HistoryAccess::SinceJoin.as_str())
            )));
        let realm_stream_position = progress.signed_snapshot.as_ref()
            .map(|cut| &cut.stream_heads)
            .or_else(|| progress.baseline.as_ref().map(|baseline| &baseline.coverage.stream_heads))
            .and_then(|heads| heads.iter().find(|head| matches!(
                &head.stream_ref, arkret_wire::StreamRef::Realm { realm_id } if realm_id.as_str() == realm
            )))
            .map(|head| head.stream_position);
        Ok(CurrentRealmRead {
            realm_stream_position,
            since_join_floor,
            generation,
            complete,
            entries,
            _lease: lease,
        })
    }
}
