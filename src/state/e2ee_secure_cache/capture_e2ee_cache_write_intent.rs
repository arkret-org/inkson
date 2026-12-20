use super::*;

impl LocalStateStore {
    pub(crate) fn capture_e2ee_cache_write_intent(
        &self,
        realm: &str,
    ) -> anyhow::Result<E2eeCacheWriteIntent> {
        let key = self
            .active_e2ee_plaintext_cache_key()
            .context("composer account cache is unavailable")?;
        let registry = self
            .e2ee_cache_clears
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        Ok(E2eeCacheWriteIntent {
            realm: realm.to_owned(),
            lifecycle_epoch: registry.lifecycle_epoch.clone(),
            generation: registry.generations.get(&key).copied().unwrap_or_default(),
            key,
            registry: self.e2ee_cache_clears.clone(),
        })
    }

    pub(crate) fn validate_e2ee_cache_write_intent(
        &self,
        intent: &E2eeCacheWriteIntent,
        realm: &str,
    ) -> anyhow::Result<()> {
        let registry = self
            .e2ee_cache_clears
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            Arc::ptr_eq(&self.e2ee_cache_clears, &intent.registry)
                && self.active_e2ee_plaintext_cache_key().as_ref() == Some(&intent.key)
                && Arc::ptr_eq(&registry.lifecycle_epoch, &intent.lifecycle_epoch)
                && intent.realm == realm
                && !registry
                    .cleared_scopes
                    .get(&intent.key)
                    .into_iter()
                    .flat_map(|scopes| scopes.iter())
                    .any(
                        |(cleared_realm, generation)| *generation > intent.generation
                            && (cleared_realm.is_none() || cleared_realm.as_deref() == Some(realm))
                    ),
            "composer intent predates a cache clear or account lifecycle change"
        );
        Ok(())
    }

    pub(in super::super) fn initialize_e2ee_cache_generation(&mut self) {
        // Fresh account loads are not old in-memory clones. Historical clears
        // cannot delete secure values written durably after those clears.
        if let Some(key) = self.active_e2ee_plaintext_cache_key() {
            let generation = self
                .e2ee_cache_clears
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .generations
                .get(&key)
                .copied()
                .unwrap_or_default();
            self.e2ee_cache_clear_generations_seen
                .insert(key, generation);
        }
    }

    pub(in super::super) fn absorb_e2ee_cache_recoveries(&mut self) {
        let Some(key) = self.active_e2ee_plaintext_cache_key() else {
            return;
        };
        let (generation, scopes, records) = {
            let registry = self
                .e2ee_cache_clears
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let generation = registry.generations.get(&key).copied().unwrap_or_default();
            let seen = self
                .e2ee_cache_clear_generations_seen
                .get(&key)
                .copied()
                .unwrap_or_default();
            let scopes = registry
                .cleared_scopes
                .get(&key)
                .into_iter()
                .flat_map(|scopes| scopes.iter())
                .filter(|(_, generation)| **generation > seen)
                .map(|(realm, _)| {
                    realm
                        .as_ref()
                        .map(|realm| E2eePlaintextCacheClearScope::Realm(realm.clone()))
                        .unwrap_or(E2eePlaintextCacheClearScope::All)
                })
                .collect::<Vec<_>>();
            let records = registry
                .recoveries
                .iter()
                .filter(|(id, record)| {
                    record.key == key
                        && Arc::ptr_eq(&record.lifecycle_epoch, &registry.lifecycle_epoch)
                        && !self.e2ee_cache_reconciliations_seen.contains(*id)
                })
                .map(|(id, record)| (id.clone(), record.backup.clone()))
                .collect::<Vec<_>>();
            (generation, scopes, records)
        };
        if !scopes.is_empty() {
            let mut cache = E2eePlaintextCacheV1::from_state(&self.cached);
            for scope in scopes {
                cache.exclude_clear_scope(&scope);
            }
            self.cached.mls_private_plaintext = cache.private_plaintext;
            self.cached.mls_decrypted_plaintext = cache.decrypted_plaintext;
            self.cached.encrypted_originals = cache.encrypted_originals;
            self.cached.authenticated_identity_links = cache.authenticated_identity_links;
            self.cached.composer_drafts = cache.composer_drafts;
        }
        self.e2ee_cache_clear_generations_seen
            .insert(key, generation);
        for (id, backup) in records {
            backup.merge_into(&mut self.cached, &BTreeSet::new(), &BTreeSet::new());
            self.e2ee_cache_reconciliations_seen.insert(id);
        }
    }

    pub(super) fn capture_cache_write(
        &self,
        key: String,
        json: Option<String>,
    ) -> anyhow::Result<CapturedE2eeCacheWrite> {
        let registry = self
            .e2ee_cache_clears
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(any(test, target_arch = "wasm32"))]
        let mut registry = registry;
        let seen = self
            .e2ee_cache_clear_generations_seen
            .get(&key)
            .copied()
            .unwrap_or_default();
        let scopes = registry
            .cleared_scopes
            .get(&key)
            .into_iter()
            .flat_map(|scopes| scopes.iter())
            .filter(|(_, generation)| **generation > seen)
            .map(|(realm, _)| {
                realm
                    .as_ref()
                    .map(|realm| E2eePlaintextCacheClearScope::Realm(realm.clone()))
                    .unwrap_or(E2eePlaintextCacheClearScope::All)
            })
            .collect::<Vec<_>>();
        let unseen = registry
            .recoveries
            .iter()
            .filter(|(id, record)| {
                record.key == key
                    && Arc::ptr_eq(&record.lifecycle_epoch, &registry.lifecycle_epoch)
                    && !self.e2ee_cache_reconciliations_seen.contains(*id)
            })
            .map(|(_, record)| record.backup.clone())
            .collect::<Vec<_>>();
        #[cfg(any(test, target_arch = "wasm32"))]
        {
            registry.capture_sequence = registry
                .capture_sequence
                .checked_add(1)
                .context("secure-cache capture sequence exhausted")?;
        }
        let provenance = CacheCaptureProvenance {
            key: key.clone(),
            registry: self.e2ee_cache_clears.clone(),
            lifecycle_epoch: registry.lifecycle_epoch.clone(),
            generation: registry.generations.get(&key).copied().unwrap_or_default(),
            pending_clear: registry
                .active
                .iter()
                .find(|(_, lease)| lease.key == key && !lease.recovering)
                .map(|(id, _)| id.clone()),
            #[cfg(any(test, target_arch = "wasm32"))]
            sequence: registry.capture_sequence,
        };
        drop(registry);
        let mut json = json;
        if !scopes.is_empty() {
            let cache = self.with_mls_receive_fields(|state, overlay| {
                let mut cache = E2eePlaintextCacheV1::from_state(state);
                for scope in &scopes {
                    cache.exclude_clear_scope(scope);
                }
                for backup in &unseen {
                    cache.fill_missing_from(backup);
                }
                cache.apply_receive_overlay(overlay);
                cache
            });
            json = Some(serde_json::to_string(&cache)?);
        } else if !unseen.is_empty() {
            let mut cache: E2eePlaintextCacheV1 = json
                .as_ref()
                .map(|json| serde_json::from_str(json))
                .transpose()?
                .unwrap_or_default();
            for backup in unseen {
                cache.fill_missing_from(&backup);
            }
            json = Some(serde_json::to_string(&cache)?);
        }
        Ok(CapturedE2eeCacheWrite {
            key,
            json,
            provenance,
        })
    }

    pub(crate) fn capture_e2ee_plaintext_cache_secure_write(
        &self,
    ) -> anyhow::Result<Option<CapturedE2eeCacheWrite>> {
        self.e2ee_plaintext_cache_secure_write()?
            .map(|(key, json)| self.capture_cache_write(key, json))
            .transpose()
    }

    pub(crate) fn prepare_composer_draft_write_captured(
        &mut self,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        realm: &str,
        strand: &str,
        draft: String,
    ) -> anyhow::Result<CapturedE2eeCacheWrite> {
        let (key, json) =
            self.prepare_composer_draft_write(authority, device, realm, strand, draft)?;
        self.capture_cache_write(key, json)
    }

    /// Commit this authored snapshot through the shared writer. Failed-clear
    /// reconciliation can add missing prior scoped fields before activation;
    /// it never changes authored values. The waiter observes that actual
    /// transaction, or an explicit stale/superseded error, not another write.
    pub(crate) async fn persist_captured_e2ee_cache_write_durable(
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
        write: CapturedE2eeCacheWrite,
    ) -> anyhow::Result<()> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = secure_store;
            cache_persist_driver::persist_captured(write).await
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let json = write
                .provenance
                .reconcile(&write.key, &write.json)
                .map_err(anyhow::Error::msg)?;
            Self::persist_e2ee_plaintext_cache_write_durable(
                secure_store,
                &write.key,
                json.as_deref(),
            )
            .await?;
            write.provenance.committed(&write.key, &json);
            Ok(())
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn clear_stored_composer_drafts(
        &self,
        secure: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> anyhow::Result<()> {
        let Some(key) = self.active_e2ee_plaintext_cache_key() else {
            return Ok(());
        };
        let Some(json) = secure.get_secret(&key)? else {
            return Ok(());
        };
        let mut cache: E2eePlaintextCacheV1 = serde_json::from_str(&json)?;
        if cache.composer_drafts.is_empty() {
            return Ok(());
        }
        cache.composer_drafts.clear();
        secure.store_secret(&key, &serde_json::to_string(&cache)?)?;
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(in super::super) fn clear_stored_composer_drafts_on_reset(&self) {
        #[cfg(not(test))]
        if let Err(error) = self.clear_stored_composer_drafts(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
        ) {
            tracing::warn!(
                ?error,
                "composer drafts could not be cleared from this device"
            );
        }
    }

    pub(crate) fn composer_draft(
        &mut self,
        device: &arkret_sdk::DeviceId,
        realm: &str,
        strand: &str,
    ) -> String {
        self.ensure_cached_loaded();
        self.cached
            .composer_drafts
            .get(device.as_str())
            .and_then(|realms| realms.get(realm))
            .and_then(|strands| strands.get(strand))
            .cloned()
            .unwrap_or_default()
    }

    /// The caller must bind the device and session to the authenticated context.
    pub(crate) fn prepare_composer_draft_write(
        &mut self,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        realm: &str,
        strand: &str,
        draft: String,
    ) -> anyhow::Result<(String, Option<String>)> {
        anyhow::ensure!(
            self.active_authority().as_ref() == Some(authority),
            "composer account is no longer active"
        );
        self.ensure_cached_loaded();
        self.cached_account_key_for_persist()?;
        anyhow::ensure!(
            !realm.is_empty() && !strand.is_empty(),
            "composer target is missing"
        );
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(
            stage = "composer_draft_write",
            realm_id = realm,
            strand_id = strand,
            draft_is_empty = draft.is_empty(),
            "composer draft target persistence observed"
        );
        // Empty strings are explicit clears. Keeping the entry prevents a late
        // secure-cache hydration from resurrecting text already sent or erased.
        self.cached
            .composer_drafts
            .entry(device.to_string())
            .or_default()
            .entry(realm.to_owned())
            .or_default()
            .insert(strand.to_owned(), draft);
        self.e2ee_plaintext_cache_secure_write()?
            .ok_or_else(|| anyhow::anyhow!("composer account cache is unavailable"))
    }

    pub(super) fn active_e2ee_plaintext_cache_key(&self) -> Option<String> {
        let root = self.read_root();
        let namespace = account_storage_scope(&root.active_entry()?.authority).ok()?;
        Some(crate::secure_key_store::e2ee_plaintext_cache_store_key(
            &namespace,
        ))
    }

    pub(crate) fn e2ee_plaintext_cache_secure_write(
        &self,
    ) -> anyhow::Result<Option<(String, Option<String>)>> {
        let Some(key) = self.active_e2ee_plaintext_cache_key() else {
            return Ok(None);
        };
        let cache = self.with_mls_receive_fields(E2eePlaintextCacheV1::from_receive_fields);
        let json = if cache.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&cache).context("encode E2EE plaintext cache")?)
        };
        Ok(Some((key, json)))
    }

    #[cfg(test)]
    pub(crate) fn persist_e2ee_plaintext_cache_with_secure_store(
        &self,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> anyhow::Result<bool> {
        let Some((key, json)) = self.e2ee_plaintext_cache_secure_write()? else {
            return Ok(false);
        };
        if let Some(json) = json {
            secure_store
                .store_secret(&key, &json)
                .context("persist E2EE plaintext cache in secure store")?;
        } else {
            secure_store
                .delete_secret(&key)
                .context("delete E2EE plaintext cache from secure store")?;
        }
        Ok(true)
    }

    /// Wait for this exact cache snapshot, including an explicit clear, to
    /// commit. Background snapshots share the same writer, but cannot replace
    /// an awaited snapshot or satisfy its barrier with different bytes.
    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub(crate) async fn persist_e2ee_plaintext_cache_write_durable(
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
        key: &str,
        json: Option<&str>,
    ) -> anyhow::Result<()> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = secure_store;
            cache_persist_driver::persist_exact(key.to_owned(), json.map(str::to_owned)).await
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            match json {
                Some(json) => secure_store.store_secret_durable(key, json).await?,
                None => secure_store.delete_secret_durable(key).await?,
            }
            Ok(())
        }
    }
}
