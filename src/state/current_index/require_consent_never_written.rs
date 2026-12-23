use super::*;

impl CurrentIndex {
    pub(super) async fn require_consent_never_written(
        &self,
        realm: &str,
        selector: &CurrentSelector,
        generation: u64,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.raw_selector(realm, selector, generation)
                .await?
                .is_none()
                && self.retired(realm, selector, generation).await?.is_none(),
            "Consent present state cannot return to never_written"
        );
        Ok(())
    }
    pub(super) async fn visible_selector(
        &self,
        realm: &str,
        selector: &CurrentSelector,
        generation: u64,
    ) -> anyhow::Result<Option<CurrentState>> {
        let Some(entry) = self.raw_selector(realm, selector, generation).await? else {
            return Ok(None);
        };
        if !cached_typed_value_valid(&entry) {
            anyhow::bail!("cached MLS current value does not match its closed schema");
        }
        if let Some(mark) = self.strongest_mark(realm, generation).await? {
            let row_generation = self
                .latest_generation(&self.row_prefix(realm, selector)?, generation)
                .await?;
            let CurrentState::Value { revision, .. } = &entry;
            let realm_stream = arkret_wire::StreamRef::Realm {
                realm_id: arkret_sdk::RealmId::new(realm.to_owned())?,
            };
            let covering_head = mark
                .stream_heads
                .iter()
                .find(|head| head.stream_ref == realm_stream);
            if let Some(head) = covering_head {
                require_compatible_stream_coordinates(
                    head,
                    &arkret_wire::CommitStreamHead {
                        stream_ref: realm_stream,
                        commit_id: revision.commit_id.clone(),
                        stream_position: revision.stream_position,
                    },
                )?;
            }
            let newer_than_cut =
                covering_head.is_some_and(|head| revision.stream_position > head.stream_position);
            if row_generation <= mark.started_generation
                && !newer_than_cut
                && self
                    .seen_digest(&mark.snapshot, realm, selector, generation)
                    .await?
                    .is_none()
            {
                return Ok(None);
            }
        }
        Ok(Some(entry))
    }
    #[cfg(test)]
    pub(crate) async fn read_selector(
        &self,
        realm: &str,
        selector: &CurrentSelector,
    ) -> anyhow::Result<Option<CurrentState>> {
        let _lease = self.acquire_lease().await?;
        self.visible_selector(realm, selector, self.generation.load(Ordering::Acquire))
            .await
    }
    /// Read Realm-default activation at one committed account generation.
    /// Missing rows answer plaintext only at a complete verified cut.
    pub(crate) async fn read_realm_mls_activations(
        &self,
        account: &AccountId,
        realms: &[String],
    ) -> anyhow::Result<(u64, std::collections::BTreeMap<String, Option<bool>>)> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            self.prefix == format!("{}{}/", CURRENT_PREFIX, hash(account)?),
            "Realm security index account mismatch"
        );
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let mut states = std::collections::BTreeMap::new();
        for realm in realms {
            let realm_id = arkret_sdk::RealmId::new(realm.clone())?;
            let scope_ref = arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            };
            let selector = CurrentSelector::MlsGroup {
                scope_ref: scope_ref.clone(),
            };
            let row = self.ready_selector(realm, &selector, generation).await?;
            let state = match row {
                Some(CurrentState::Value { value, .. }) => {
                    let group: arkret_wire::MlsGroupValue = serde_json::from_value(value)?;
                    anyhow::ensure!(
                        group.effective_scope == scope_ref,
                        "MLS current belongs to another Realm"
                    );
                    Some(true)
                }
                None => {
                    let progress = self.progress_at(realm, generation).await?;
                    progress_is_complete_cut(&progress, &realm_id).then_some(false)
                }
            };
            states.insert(realm.clone(), state);
        }
        Ok((generation, states))
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn read_selector_ready(
        &self,
        realm: &str,
        selector: &CurrentSelector,
    ) -> anyhow::Result<Option<CurrentState>> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        self.ready_selector(realm, selector, generation).await
    }

    /// Resolve receipt disclosure from the accepted current index at one
    /// complete account cut. Missing delivery policy means the spec default
    /// only when this cut proves absence, never while synchronizing.
    pub(crate) async fn read_read_receipt_policy_ready(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<arkret_sdk::ReadReceiptPolicy> {
        let realm = scope
            .realm_id()
            .ok_or_else(|| anyhow::anyhow!("receipt scope has no Realm"))?;
        anyhow::ensure!(
            matches!(scope, arkret_sdk::ScopeRef::Realm { .. }),
            "unsupported receipt scope"
        );
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm.as_str(), generation).await?;
        anyhow::ensure!(
            progress_is_complete_cut(&progress, realm),
            "receipt policy requires a complete verified cut"
        );
        let covered = progress
            .signed_snapshot
            .as_ref()
            .map(|cut| &cut.stream_heads)
            .or_else(|| {
                progress
                    .baseline
                    .as_ref()
                    .map(|baseline| &baseline.coverage.stream_heads)
            });
        anyhow::ensure!(
            covered.is_some_and(|heads| heads
                .iter()
                .any(|head| head.stream_ref.scope_ref() == *scope)),
            "receipt policy scope is not covered by this authorized cut"
        );
        let selector = CurrentSelector::ScopeReadReceiptPolicy;
        let row = self
            .ready_selector(realm.as_str(), &selector, generation)
            .await?;
        crate::current_projection::read_receipt_policy_from_current(
            scope,
            &row.into_iter().collect::<Vec<_>>(),
            true,
        )
    }

    /// The durable generation at which `realm` holds a complete verified cut:
    /// an installed baseline covering every authorized stream, no pending
    /// refresh, and a verified governance generation. `None` while any of that
    /// is missing; a caller must then treat the Realm as not ready rather than
    /// read absence as an answer.
    pub(crate) async fn read_complete_cut(&self, realm: &str) -> anyhow::Result<Option<u64>> {
        let realm_id = arkret_sdk::RealmId::new(realm.trim().to_owned())?;
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm_id.as_str(), generation).await?;
        let complete = progress_is_complete_cut(&progress, &realm_id);
        if !complete {
            tracing::warn!(
                baseline_present = progress.baseline.is_some(),
                baseline_complete = progress.baseline.as_ref().is_some_and(|b| b.complete),
                streams_covered = progress
                    .baseline
                    .as_ref()
                    .is_some_and(|b| b.coverage.complete_for_authorized_streams),
                generation_known = progress.governance_generation.is_some(),
                needs_refresh = progress.needs_refresh,
                "verified current index has no complete Realm cut"
            );
        }
        Ok(complete.then_some(generation))
    }

    pub(crate) async fn read_realm_admission_ready(
        &self,
        realm: &arkret_sdk::RealmId,
    ) -> anyhow::Result<RealmAdmissionCurrent> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm.as_str(), generation).await?;
        anyhow::ensure!(
            progress_is_complete_cut(&progress, realm),
            "MLS admission requires a complete verified Realm current cut"
        );
        let prefix = format!("{}target/{}/", self.prefix, hash(&realm.as_str())?);
        let mut after = None::<String>;
        let mut joined = std::collections::BTreeMap::new();
        let mut direct_binding = None;
        loop {
            let rows = self
                .backend
                .scan(&prefix, None, after.as_deref(), PAGE_LIMIT)
                .await?;
            let count = rows.len();
            let next = rows.last().map(|(key, _)| key.clone());
            for (_, bytes) in rows {
                let selector: CurrentSelector = serde_json::from_slice(&bytes)?;
                if !matches!(
                    &selector,
                    CurrentSelector::MemberState { .. }
                        | CurrentSelector::DirectConversationBinding { .. }
                ) {
                    continue;
                }
                let Some(CurrentState::Value {
                    selector: found,
                    revision,
                    value,
                }) = self
                    .ready_selector(realm.as_str(), &selector, generation)
                    .await?
                else {
                    continue;
                };
                anyhow::ensure!(
                    found == selector,
                    "MLS admission member current belongs to another subject or stream"
                );
                match selector {
                    CurrentSelector::MemberState { actor_id } => {
                        let member: arkret_wire::MemberStateValue = serde_json::from_value(value)?;
                        if member.membership == arkret_wire::MembershipState::Join {
                            joined.insert(actor_id.to_string(), revision);
                        }
                    }
                    CurrentSelector::DirectConversationBinding { pair_key } => {
                        let binding: arkret_models_collaboration::events_payloads::DirectConversationBindingCurrentValue =
                            serde_json::from_value(value)?;
                        binding.validate_shape()?;
                        anyhow::ensure!(
                            binding.binding.pair_key == pair_key && direct_binding.is_none(),
                            "MLS admission Direct binding differs from its current selector"
                        );
                        direct_binding = Some(binding);
                    }
                    _ => unreachable!(),
                }
            }
            if count < PAGE_LIMIT {
                break;
            }
            anyhow::ensure!(
                next.is_some() && next != after,
                "current member pagination did not advance"
            );
            after = next;
        }
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let selector = CurrentSelector::MlsGroup {
            scope_ref: scope.clone(),
        };
        let mls_group = match self
            .ready_selector(realm.as_str(), &selector, generation)
            .await?
        {
            None => None,
            Some(CurrentState::Value {
                selector: found,
                value,
                ..
            }) => {
                anyhow::ensure!(
                    found == selector,
                    "MLS admission group current belongs to another subject or stream"
                );
                let group: arkret_wire::MlsGroupValue = serde_json::from_value(value)?;
                anyhow::ensure!(
                    group.effective_scope == scope,
                    "MLS admission group has another scope"
                );
                Some(group)
            }
        };
        Ok(RealmAdmissionCurrent {
            generation,
            governance_generation: progress.governance_generation.ok_or_else(|| {
                anyhow::anyhow!("verified Realm current lacks its governance generation")
            })?,
            joined,
            mls_group,
            direct_binding,
        })
    }

    /// Public coordinates of one complete durable cut, read under the same
    /// publication lease as its completeness check. A current cut is not
    /// evidence that the corresponding history has been installed.
    #[cfg(any(
        not(target_arch = "wasm32"),
        test,
        all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test")
    ))]
    pub(crate) async fn read_complete_cut_heads(
        &self,
        realm: &arkret_sdk::RealmId,
    ) -> anyhow::Result<Option<Vec<arkret_wire::CommitStreamHead>>> {
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let progress = self
            .progress_at(realm.as_str(), self.generation.load(Ordering::Acquire))
            .await?;
        if !progress_is_complete_cut(&progress, realm) {
            return Ok(None);
        }
        Ok(progress
            .signed_snapshot
            .map(|cut| cut.stream_heads)
            .or_else(|| progress.baseline.map(|cut| cut.coverage.stream_heads)))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn realm_history_matches_cut(
        &self,
        realm: &arkret_sdk::RealmId,
        checkpoint: Option<&arkret_wire::CommitStreamHead>,
    ) -> anyhow::Result<bool> {
        let heads = self.read_complete_cut_heads(realm).await?;
        Ok(checkpoint.is_some_and(|head| {
            matches!(&head.stream_ref, arkret_wire::StreamRef::Realm { realm_id } if realm_id == realm)
                && heads.as_ref().is_some_and(|heads| heads.contains(head))
        }))
    }

    /// Read the exact MLS group at the installed baseline cut after all
    /// authorized streams are covered. `None` is the answer of that complete
    /// cut: the scope has no accepted `ak.mls.genesis`. An incomplete cut is an
    /// error, never an absence.
    pub(crate) async fn read_mls_group_ready(
        &self,
        scope_ref: &arkret_sdk::ScopeRef,
    ) -> anyhow::Result<Option<arkret_wire::MlsGroupValue>> {
        let realm_id = scope_ref
            .realm_id()
            .ok_or_else(|| anyhow::anyhow!("MLS current scope has no Realm"))?;
        let _lease = self.acquire_lease().await?;
        anyhow::ensure!(
            !self.is_poisoned(),
            "current pointer durability is unresolved"
        );
        let generation = self.generation.load(Ordering::Acquire);
        let progress = self.progress_at(realm_id.as_str(), generation).await?;
        anyhow::ensure!(
            progress.baseline.is_some() || progress.signed_snapshot.is_some(),
            "MLS current read requires an installed Realm baseline"
        );
        anyhow::ensure!(
            progress_is_complete_cut(&progress, realm_id),
            "MLS current read requires complete authorized-stream coverage"
        );

        let selector = CurrentSelector::MlsGroup {
            scope_ref: scope_ref.clone(),
        };
        let entry = self
            .ready_selector(realm_id.as_str(), &selector, generation)
            .await?;
        match entry {
            None => Ok(None),
            Some(CurrentState::Value {
                selector: found,
                value,
                ..
            }) if found == selector => {
                let current: arkret_wire::MlsGroupValue = serde_json::from_value(value)?;
                anyhow::ensure!(
                    current.effective_scope == *scope_ref,
                    "MLS current result belongs to another scope"
                );
                Ok(Some(current))
            }
            Some(_) => anyhow::bail!("MLS current selector returned a mismatched result"),
        }
    }
}
