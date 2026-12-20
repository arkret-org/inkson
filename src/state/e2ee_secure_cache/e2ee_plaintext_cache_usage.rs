use super::*;

impl LocalStateStore {
    pub(crate) fn e2ee_plaintext_cache_usage(&self) -> E2eePlaintextCacheUsage {
        self.with_mls_receive_fields(E2eePlaintextCacheV1::from_receive_fields)
            .plaintext_usage()
    }

    /// Include all entries known only to the encrypted backend before clearing.
    /// Hydration applies pending clear fences and preserves newer live values.
    pub(crate) fn prepare_e2ee_plaintext_cache_clear_with_secure_store(
        &mut self,
        scope: &E2eePlaintextCacheClearScope,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> anyhow::Result<Option<PendingE2eePlaintextClear>> {
        self.ensure_e2ee_cache_clear_idle()?;
        self.hydrate_e2ee_plaintext_cache_with_secure_store(secure_store)?;
        self.prepare_e2ee_plaintext_cache_clear(scope)
    }

    /// Apply the in-memory clear and return the owned durable write. Callers
    /// using a shared state lock must release that lock before awaiting
    /// [`PendingE2eePlaintextClear::persist`].
    pub(crate) fn prepare_e2ee_plaintext_cache_clear(
        &mut self,
        scope: &E2eePlaintextCacheClearScope,
    ) -> anyhow::Result<Option<PendingE2eePlaintextClear>> {
        self.ensure_e2ee_cache_clear_idle()?;
        self.ensure_cached_loaded();
        self.absorb_mls_receive_overlay();

        let mut previous_private = self.cached.mls_private_plaintext.clone();
        let mut previous_decrypted = self.cached.mls_decrypted_plaintext.clone();
        let mut previous_encrypted_originals = self.cached.encrypted_originals.clone();
        let mut previous_identity_links = self.cached.authenticated_identity_links.clone();
        let mut previous_drafts = self.cached.composer_drafts.clone();
        let changed = match scope {
            E2eePlaintextCacheClearScope::All => {
                let changed = !self.cached.mls_private_plaintext.is_empty()
                    || !self.cached.mls_decrypted_plaintext.is_empty()
                    || !self.cached.encrypted_originals.is_empty()
                    || !self.cached.authenticated_identity_links.is_empty()
                    || !self.cached.composer_drafts.is_empty();
                self.cached.mls_private_plaintext.clear();
                self.cached.mls_decrypted_plaintext.clear();
                self.cached.encrypted_originals.clear();
                self.cached.authenticated_identity_links.clear();
                self.cached.composer_drafts.clear();
                changed
            }
            E2eePlaintextCacheClearScope::Realm(realm_id) => {
                let removed_private = self.cached.mls_private_plaintext.remove(realm_id).is_some();
                let removed_decrypted = self
                    .cached
                    .mls_decrypted_plaintext
                    .remove(realm_id)
                    .is_some();
                let removed_originals = self.cached.encrypted_originals.remove(realm_id).is_some();
                let retained = self.cached.authenticated_identity_links.len();
                self.cached
                    .authenticated_identity_links
                    .retain(|_, entry| entry.identity_link.realm_id.as_str() != realm_id);
                let mut removed_draft = false;
                self.cached.composer_drafts.for_each_mut(|_, realms| {
                    removed_draft |= realms.remove(realm_id).is_some();
                });
                removed_private
                    || removed_originals
                    || removed_draft
                    || removed_decrypted
                    || retained != self.cached.authenticated_identity_links.len()
            }
        };
        if !changed {
            return Ok(None);
        }

        let write = self.e2ee_plaintext_cache_secure_write();
        if !matches!(&write, Ok(Some(_))) {
            self.cached.mls_private_plaintext = previous_private;
            self.cached.mls_decrypted_plaintext = previous_decrypted;
            self.cached.encrypted_originals = previous_encrypted_originals;
            self.cached.authenticated_identity_links = previous_identity_links;
            self.cached.composer_drafts = previous_drafts;
            if let Err(error) = write {
                return Err(error);
            }
            anyhow::bail!("cannot clear E2EE plaintext cache without an active account");
        }
        let (key, json) = write?.context("checked secure-cache clear write")?;
        let id = crate::operation::uuid_v7();
        let mut fences = self
            .e2ee_cache_clears
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lifecycle_epoch = fences.lifecycle_epoch.clone();
        let Some(generation) = fences
            .generations
            .get(&key)
            .copied()
            .unwrap_or_default()
            .checked_add(1)
        else {
            drop(fences);
            self.cached.mls_private_plaintext = previous_private;
            self.cached.mls_decrypted_plaintext = previous_decrypted;
            self.cached.encrypted_originals = previous_encrypted_originals;
            self.cached.authenticated_identity_links = previous_identity_links;
            self.cached.composer_drafts = previous_drafts;
            anyhow::bail!("secure-cache clear generation exhausted");
        };
        fences.generations.insert(key.clone(), generation);
        // Keep a minimal encrypted empty object instead of deleting the entry.
        if let E2eePlaintextCacheClearScope::Realm(realm) = scope {
            previous_private.retain(|id, _| id == realm);
            previous_decrypted.retain(|id, _| id == realm);
            previous_encrypted_originals.retain(|id, _| id == realm);
            previous_identity_links
                .retain(|_, entry| entry.identity_link.realm_id.as_str() == realm);
            previous_drafts.for_each_mut(|_, realms| {
                realms.retain(|id, _| id == realm);
            });
        }
        let realm = match scope {
            E2eePlaintextCacheClearScope::All => None,
            E2eePlaintextCacheClearScope::Realm(realm) => Some(realm.clone()),
        };
        fences
            .cleared_scopes
            .entry(key.clone())
            .or_default()
            .insert(realm, generation);
        for record in fences
            .recoveries
            .values_mut()
            .filter(|record| record.key == key)
        {
            record.backup.exclude_clear_scope(scope);
        }
        self.e2ee_cache_clear_generations_seen
            .insert(key.clone(), generation);
        fences.active.insert(
            id.clone(),
            CacheClearLease {
                key: key.clone(),
                scope: scope.clone(),
                recovering: false,
            },
        );
        Ok(Some(PendingE2eePlaintextClear {
            key,
            json: json.unwrap_or_else(|| "{}".to_owned()),
            previous_private,
            previous_decrypted,
            previous_encrypted_originals,
            previous_identity_links,
            previous_drafts,
            hydration_fence: Arc::new(CacheClearFence {
                id,
                registry: Arc::downgrade(&self.e2ee_cache_clears),
            }),
            lifecycle_epoch,
            registry: self.e2ee_cache_clears.clone(),
        }))
    }

    pub(crate) fn rollback_e2ee_plaintext_cache_clear(
        &mut self,
        pending: PendingE2eePlaintextClear,
    ) {
        if self.active_e2ee_plaintext_cache_key().as_ref() != Some(&pending.key)
            || !Arc::ptr_eq(
                &self
                    .e2ee_cache_clears
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .lifecycle_epoch,
                &pending.lifecycle_epoch,
            )
        {
            // A settings waiter may outlive an account change. Its failed clear
            // must never merge the previous account's plaintext into the new one.
            return;
        }
        self.ensure_cached_loaded();
        let id = pending.hydration_fence.id.clone();
        // A mutation may already have absorbed the independently published
        // backup and then legitimately removed a field. Never restore twice.
        if self.e2ee_cache_reconciliations_seen.insert(id).is_none() {
            pending.recovery().backup.merge_into(
                &mut self.cached,
                &BTreeSet::new(),
                &BTreeSet::new(),
            );
        }
    }

    pub(super) fn ensure_e2ee_cache_clear_idle(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.active_authority().is_some(),
            "cannot clear an inactive account cache"
        );
        let Some(key) = self.active_e2ee_plaintext_cache_key() else {
            anyhow::bail!("cannot clear E2EE plaintext cache without an active account");
        };
        anyhow::ensure!(
            !self
                .e2ee_cache_clears
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .active
                .values()
                .any(|lease| lease.key == key),
            "an E2EE plaintext cache clear is already in progress for this account"
        );
        Ok(())
    }

    pub(in super::super) fn invalidate_e2ee_cache_clear_rollback(&self) {
        let mut fences = self
            .e2ee_cache_clears
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Pending writes retain the old allocation, preventing overflow or ABA
        // when a lifecycle change invalidates their rollback and provenance.
        fences.lifecycle_epoch = Arc::new(());
        let retired = std::mem::take(&mut fences.recoveries);
        drop(fences);
        drop(retired);
    }

    /// Convenience wrapper for callers that exclusively own the state value.
    #[cfg(test)]
    pub(crate) async fn clear_e2ee_plaintext_cache_with_secure_store(
        &mut self,
        scope: &E2eePlaintextCacheClearScope,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> anyhow::Result<bool> {
        let Some(pending) =
            self.prepare_e2ee_plaintext_cache_clear_with_secure_store(scope, secure_store)?
        else {
            return Ok(false);
        };
        if let Err(error) = pending.persist(secure_store).await {
            self.rollback_e2ee_plaintext_cache_clear(pending);
            return Err(error);
        }
        Ok(true)
    }

    pub(crate) fn hydrate_e2ee_plaintext_cache_with_secure_store(
        &mut self,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> anyhow::Result<bool> {
        let Some(key) = self.active_e2ee_plaintext_cache_key() else {
            return Ok(false);
        };
        let mut persisted: E2eePlaintextCacheV1 = match secure_store
            .get_secret(&key)
            .context("load E2EE plaintext cache from secure store")?
        {
            Some(json) => serde_json::from_str(&json).context("decode E2EE plaintext cache")?,
            None => E2eePlaintextCacheV1::default(),
        };
        for lease in self
            .e2ee_cache_clears
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active
            .values()
        {
            if lease.key == key {
                persisted.exclude_clear_scope(&lease.scope);
            }
        }

        self.ensure_cached_loaded();
        let (live_receive_snapshot_keys, overlay_recovery_snapshot_keys) = {
            let overlay = self.lock_mls_receive_overlay();
            (
                overlay.snapshots.keys().cloned().collect::<BTreeSet<_>>(),
                overlay
                    .recovery_snapshots
                    .keys()
                    .cloned()
                    .collect::<BTreeSet<_>>(),
            )
        };
        let mut recovery_snapshot_keys: BTreeSet<String> = self
            .cached
            .mls_receive_recovery_checkpoints
            .keys()
            .cloned()
            .collect();
        recovery_snapshot_keys.extend(overlay_recovery_snapshot_keys);
        self.absorb_mls_receive_overlay();
        let changed = persisted.clone().merge_into(
            &mut self.cached,
            &live_receive_snapshot_keys,
            &recovery_snapshot_keys,
        );
        let secure_snapshot_keys: BTreeSet<String> =
            persisted.mls_local_checkpoints.keys().cloned().collect();
        let mut changed = changed;
        for (realm_id, recovery_snapshot) in self.cached.mls_receive_recovery_checkpoints.clone() {
            if live_receive_snapshot_keys.contains(&realm_id)
                || secure_snapshot_keys.contains(&realm_id)
            {
                continue;
            }
            if self.cached.mls_local_checkpoints.get(&realm_id) != Some(&recovery_snapshot) {
                self.cached
                    .mls_local_checkpoints
                    .insert(realm_id, recovery_snapshot);
                changed = true;
            }
        }
        let merged = E2eePlaintextCacheV1::from_state(&self.cached);

        // Writes made before IndexedDB initialization stay in memory. If that
        // live cache contains newer or additional entries, persist the merged
        // result now without allowing the older stored value to overwrite it.
        if merged != persisted {
            #[cfg(target_arch = "wasm32")]
            self.persist_e2ee_plaintext_cache_if_ready();
            #[cfg(all(test, not(target_arch = "wasm32")))]
            self.persist_e2ee_plaintext_cache_with_secure_store(secure_store)?;
        }
        Ok(changed)
    }

    #[cfg(test)]
    pub(crate) fn clear_mls_receive_recovery_checkpoints(&mut self) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        self.absorb_mls_receive_overlay();
        if self.cached.mls_receive_recovery_checkpoints.is_empty() {
            return Ok(());
        }
        self.cached.mls_receive_recovery_checkpoints.clear();
        self.flush()
    }

    /// Clear only the exact recovery-checkpoint set covered by a completed
    /// durable cache write. A concurrent receive changes the encoded cache and
    /// therefore keeps every checkpoint for the next persistence pass instead
    /// of allowing an older background task to erase newer recovery state.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn clear_mls_receive_recovery_checkpoints_if_cache_unchanged(
        &mut self,
        persisted_key: &str,
        persisted_json: &str,
    ) -> anyhow::Result<bool> {
        self.ensure_cached_loaded();
        self.absorb_mls_receive_overlay();
        let current_write = self.e2ee_plaintext_cache_secure_write()?;
        if current_write
            .as_ref()
            .map(|(key, json)| (key.as_str(), json.as_deref()))
            != Some((persisted_key, Some(persisted_json)))
        {
            return Ok(false);
        }
        if self.cached.mls_receive_recovery_checkpoints.is_empty() {
            return Ok(true);
        }
        self.cached.mls_receive_recovery_checkpoints.clear();
        self.flush()?;
        Ok(true)
    }

    pub(in super::super) fn clear_e2ee_plaintext_from_memory(&mut self) {
        self.historical_content_rosters
            .idle_history_exchanges
            .clear();
        self.ensure_cached_loaded();
        self.absorb_mls_receive_overlay();
        self.cached.mls_private_plaintext.clear();
        self.cached.mls_decrypted_plaintext.clear();
        self.cached.encrypted_originals.clear();
        self.cached.authenticated_identity_links.clear();
        self.cached.composer_drafts.clear();
    }

    pub(in super::super) fn persist_e2ee_plaintext_cache_if_ready(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            if !crate::secure_key_store::wasm_secure_store_ready() {
                return;
            }
            let write = match self.capture_e2ee_plaintext_cache_secure_write() {
                Ok(Some(write)) => write,
                Ok(None) => return,
                Err(error) => {
                    tracing::warn!(?error, "E2EE plaintext cache encode failed");
                    return;
                }
            };
            cache_persist_driver::enqueue_captured_background(write);
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = self;
    }

    pub(in super::super) fn hydrate_e2ee_plaintext_cache_if_ready(&mut self) {
        #[cfg(target_arch = "wasm32")]
        {
            if !crate::secure_key_store::wasm_secure_store_ready() {
                return;
            }
            let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
            if let Err(error) =
                self.hydrate_e2ee_plaintext_cache_with_secure_store(secure_store.as_ref())
            {
                tracing::warn!(?error, "E2EE plaintext cache secure-store hydrate failed");
                return;
            }
            self.persist_e2ee_plaintext_cache_if_ready();
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = self;
    }
}
