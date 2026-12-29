use super::*;

impl LocalStateStore {
    /// The single source of truth for the root index: ALWAYS read through from
    /// the backing store (it is small — a sync localStorage read on wasm, a tiny
    /// file on native — so this is cheap). There is no per-clone cache to go
    /// stale, so every `LocalStateStore` clone in the `Signal<_>` observes the
    /// same `active_profile_id` / `pending_login` / `known_profiles`.
    pub(super) fn read_root(&self) -> RootIndex {
        self.load_persisted_root()
    }

    /// Atomic read-modify-write of the root index. Reads the current persisted
    /// index, applies `f`, and writes the result straight back — no intermediate
    /// in-memory `self.root` to diverge across clones. Must NOT trigger anything
    /// that re-reads/re-writes the root (no `flush`) to avoid re-entrancy.
    pub(super) fn mutate_root<T>(&self, f: impl FnOnce(&mut RootIndex) -> T) -> T {
        let mut root = self.load_persisted_root();
        let result = f(&mut root);
        if let Err(error) = self.write_root(&root) {
            tracing::error!(%error, "persist root index failed");
            self.record_persist_result(&Err(error));
        }
        result
    }

    /// Read the root index, preserving malformed data before resetting.
    pub(super) fn load_persisted_root(&self) -> RootIndex {
        let Some(raw) = self.read_root_raw() else {
            return RootIndex::default();
        };
        match serde_json::from_str::<RootIndex>(&raw) {
            Ok(root) => root,
            Err(error) => {
                self.preserve_corrupt_root(&raw, &error.to_string());
                RootIndex::default()
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn read_root_raw(&self) -> Option<String> {
        let bytes = fs::read(&self.path).ok()?;
        String::from_utf8(bytes).ok()
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn read_root_raw(&self) -> Option<String> {
        crate::browser_storage::browser_storage()
            .and_then(|storage| storage.get_item(LOCAL_STATE_STORAGE_KEY).ok().flatten())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn preserve_corrupt_root(&self, _raw: &str, error: &str) {
        // A corrupt / truncated root file MUST NOT be silently reset.
        let corrupt_path = self.path.with_extension("corrupt");
        let _ = fs::rename(&self.path, &corrupt_path);
        let message = format!(
            "local state at {} was unreadable ({error}); preserved a copy at {} and started from defaults",
            self.path.display(),
            corrupt_path.display()
        );
        tracing::error!(error, "corrupt local state preserved, not silently reset");
        *self.lock_persist_health() = Some(message);
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn preserve_corrupt_root(&self, raw: &str, error: &str) {
        if let Some(storage) = crate::browser_storage::browser_storage() {
            let _ = storage.set_item(&format!("{LOCAL_STATE_STORAGE_KEY}.corrupt"), raw);
        }
        let message = format!(
            "local state in localStorage was unreadable ({error}); preserved a copy and started from defaults"
        );
        tracing::error!(error, "corrupt local state preserved, not silently reset");
        *self.lock_persist_health() = Some(message);
    }

    /// The namespace to which this cached account view is bound. A pending transaction
    /// always selects the anonymous namespace; otherwise the last committed
    /// account is selected. Reads the shared root on every call so no clone can
    /// route pending writes into the retained account.
    pub(super) fn effective_account_key(&self) -> String {
        let root = self.read_root();
        if root.pending_login.is_some() {
            ANONYMOUS_ACCOUNT_NAMESPACE.to_owned()
        } else {
            root.active_entry()
                .and_then(|entry| account_storage_scope(&entry.authority).ok())
                .unwrap_or_else(|| ANONYMOUS_ACCOUNT_NAMESPACE.to_owned())
        }
    }

    /// Read the ACTIVE account's `ClientLocalState`. Resolves the namespace
    /// (active authority, or the anonymous sentinel when signed out) from the
    /// root index, then reads that entry. `None` when the entry is
    /// absent.
    pub(super) fn read_persisted_state(&self) -> Option<ClientLocalState> {
        let root = self.read_root();
        let active_namespace = root
            .pending_login
            .is_none()
            .then(|| root.active_entry())
            .flatten()
            .and_then(|entry| account_storage_scope(&entry.authority).ok());
        let account_key = active_namespace
            .as_deref()
            .unwrap_or(ANONYMOUS_ACCOUNT_NAMESPACE);
        let state = self.read_account_state(account_key).unwrap_or_default();
        #[cfg(not(test))]
        {
            let mut state = state;
            // On wasm the grant lives in the IndexedDB tier; before its async
            // init completes the localStorage fallback refuses grant reads
            // (fail closed). Skip the restore quietly in that window instead
            // of warning on every persist-path read and overwriting the grant
            // with None; identity_session's deferred persist repopulates the
            // store once it is ready.
            #[cfg(target_arch = "wasm32")]
            let secure_store_ready = crate::secure_key_store::wasm_secure_store_ready();
            #[cfg(not(target_arch = "wasm32"))]
            let secure_store_ready = true;
            if secure_store_ready {
                // Restoring an account-local session requires the accepted
                // AccountId. The root retains only a DID,
                // so fail closed instead of guessing a secure-store scope from
                // a core/full string. Authority-scoped restore is wired only
                // after the root/profile context can be reconstructed.
                state.session_grant = None;
            }
            Some(state)
        }
        #[cfg(test)]
        Some(state)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn account_record_backend(
        &self,
    ) -> anyhow::Result<current_index::platform::Backend> {
        let mut backend = self
            .account_backend
            .lock()
            .map_err(|_| anyhow::anyhow!("account backend lock poisoned"))?;
        if let Some(backend) = &*backend {
            return Ok(backend.clone());
        }
        let opened = current_index::platform::Backend::open_sync(self.current_index_location())?;
        *backend = Some(opened.clone());
        Ok(opened)
    }

    pub(super) fn read_account_state(&self, scope: &str) -> Option<ClientLocalState> {
        #[cfg(not(target_arch = "wasm32"))]
        let backend = match self.account_record_backend() {
            Ok(backend) => backend,
            Err(error) => {
                *self.lock_persist_health() =
                    Some(format!("account storage temporarily unavailable: {error}"));
                return None;
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        let result = (|| -> anyhow::Result<_> {
            let checkpoint = account_store::load(&backend, scope)?;
            account_store::schedule_gc(
                backend,
                scope.to_owned(),
                self.path.to_string_lossy().to_string(),
            );
            Ok(checkpoint)
        })()
        .map(|checkpoint| account_store::CachedCheckpoint { checkpoint });
        #[cfg(target_arch = "wasm32")]
        let result: anyhow::Result<_> = match account_store::browser::cached_result(scope) {
            Ok(Some(cached)) => Ok(cached),
            Ok(None) => return None,
            Err(error) => Err(error),
        };
        match result {
            Ok(cached) => {
                let state = cached.checkpoint.state.clone();
                self.account_checkpoints
                    .lock()
                    .map_err(|_| {
                        *self.lock_persist_health() =
                            Some("account checkpoint or quarantine lock poisoned".into());
                    })
                    .ok()?
                    .insert(scope.to_owned(), Arc::new(cached));
                Some(state)
            }
            Err(error) => {
                self.corrupt_account_scopes
                    .lock()
                    .map_err(|_| {
                        *self.lock_persist_health() =
                            Some("account checkpoint or quarantine lock poisoned".into());
                    })
                    .ok()?
                    .insert(scope.to_owned());
                *self.lock_persist_health() = Some(format!(
                    "account records could not be authenticated; durable data retained: {error}"
                ));
                None
            }
        }
    }

    pub(crate) fn account_commit_state(&self) -> AccountCommitState {
        let scope = self.effective_account_key();
        if self
            .cached_account_key
            .as_ref()
            .is_some_and(|cached| cached != &scope)
        {
            return AccountCommitState::Unavailable;
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let Ok(checkpoint) = self.committed_account_checkpoint(&scope) else {
                return AccountCommitState::Unavailable;
            };
            AccountCommitState::for_generation(
                self.current_generation(),
                checkpoint.state.current_generation,
                None,
            )
        }
        #[cfg(target_arch = "wasm32")]
        {
            let Ok(Some(cached)) = account_store::browser::cached_result(&scope) else {
                return AccountCommitState::Unavailable;
            };
            if cached.failed.load(Ordering::Acquire) || cached.recovering.load(Ordering::Acquire) {
                return AccountCommitState::Unavailable;
            }
            let Ok(committed) = cached.last_committed.lock() else {
                return AccountCommitState::Unavailable;
            };
            let pending = cached
                .pending_result
                .as_ref()
                .filter(|result| result.borrow().is_none() && result.has_changed().is_ok())
                .map(|_| cached.checkpoint.state.current_generation);
            AccountCommitState::for_generation(
                self.current_generation(),
                committed.state.current_generation,
                pending,
            )
        }
    }

    pub(crate) fn capture_committed_account_read(&self) -> anyhow::Result<CommittedAccountRead> {
        let scope = self.effective_account_key();
        anyhow::ensure!(
            self.cached_account_key
                .as_ref()
                .is_none_or(|cached| cached == &scope),
            "account changed before committed read capture"
        );
        let expected = self.committed_account_checkpoint(&scope)?;
        anyhow::ensure!(
            expected.state.current_generation == self.current_generation(),
            "current generation has not reached its durable account checkpoint"
        );
        Ok(CommittedAccountRead {
            scope,
            expected,
            location: self.current_index_location(),
            account: self.active_authority(),
            generation: self.current_generation(),
            session_epoch: crate::identity::device_directory::session_cache_epoch(),
            device: crate::secure_key_store::active_device_seed_scope()
                .map(|scope| (scope.authority, scope.device_id)),
            grant: self.session_grant().map(|grant| grant.grant_ref),
            pending: self
                .pending_login()
                .map(|pending| (pending.device_id, pending.anonymous_storage_incarnation)),
        })
    }

    pub(super) fn reset_quarantined_anonymous_records(
        &self,
        incarnation: &str,
    ) -> anyhow::Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        let cached = {
            let checkpoint = account_store::reset_anonymous(
                &self.account_record_backend()?,
                incarnation,
                || {
                    self.read_root()
                        .pending_login
                        .as_ref()
                        .and_then(|pending| pending.anonymous_storage_incarnation.as_deref())
                        == Some(incarnation)
                },
            )?;
            self.corrupt_account_scopes
                .lock()
                .map_err(|_| anyhow::anyhow!("account checkpoint or quarantine lock poisoned"))?
                .remove(ANONYMOUS_ACCOUNT_NAMESPACE);
            account_store::notify_committed_account_change();
            account_store::CachedCheckpoint { checkpoint }
        };
        #[cfg(target_arch = "wasm32")]
        let cached = account_store::browser::enqueue_reset(
            incarnation.to_owned(),
            self.corrupt_account_scopes.clone(),
            self.persist_health.clone(),
        )?;
        self.account_checkpoints
            .lock()
            .map_err(|_| anyhow::anyhow!("account checkpoint or quarantine lock poisoned"))?
            .insert(ANONYMOUS_ACCOUNT_NAMESPACE.to_owned(), Arc::new(cached));
        Ok(())
    }

    pub(super) fn committed_account_checkpoint(
        &self,
        scope: &str,
    ) -> anyhow::Result<account_store::Checkpoint> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Some(cached) = self
                .account_checkpoints
                .lock()
                .map_err(|_| anyhow::anyhow!("account checkpoint or quarantine lock poisoned"))?
                .get(scope)
            {
                return Ok(cached.checkpoint.clone());
            }
            let checkpoint = account_store::load(&self.account_record_backend()?, scope)?;
            self.account_checkpoints
                .lock()
                .map_err(|_| anyhow::anyhow!("account checkpoint or quarantine lock poisoned"))?
                .insert(
                    scope.to_owned(),
                    Arc::new(account_store::CachedCheckpoint {
                        checkpoint: checkpoint.clone(),
                    }),
                );
            Ok(checkpoint)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let cached = account_store::browser::cached_result(scope)?
                .ok_or_else(|| anyhow::anyhow!("committed account records are not hydrated"))?;
            let checkpoint = cached
                .last_committed
                .lock()
                .map_err(|_| anyhow::anyhow!("account checkpoint or quarantine lock poisoned"))?
                .clone();
            Ok(checkpoint)
        }
    }

    pub(super) fn persist_account_records(
        &self,
        scope: &str,
        state: ClientLocalState,
    ) -> anyhow::Result<account_store::Barrier> {
        let mut checkpoints = self
            .account_checkpoints
            .lock()
            .map_err(|_| anyhow::anyhow!("account checkpoint lock poisoned"))?;
        #[cfg(not(target_arch = "wasm32"))]
        let backend = self.account_record_backend()?;
        if !checkpoints.contains_key(scope) {
            #[cfg(not(target_arch = "wasm32"))]
            let checkpoint = account_store::CachedCheckpoint {
                checkpoint: account_store::load(&backend, scope)?,
            };
            #[cfg(target_arch = "wasm32")]
            let checkpoint = account_store::browser::cached(scope).unwrap_or_default();
            checkpoints.insert(scope.to_owned(), Arc::new(checkpoint));
        }
        let cached = Arc::make_mut(
            checkpoints
                .get_mut(scope)
                .ok_or_else(|| anyhow::anyhow!("hydrated account checkpoint is missing"))?,
        );
        let publication = match self.active_authority() {
            Some(authority) => CurrentIndex::account_publication(
                self.current_index_location(),
                &authority,
                state.current_generation,
            )?,
            None => None,
        };
        if state.current_generation > cached.checkpoint.state.current_generation {
            #[cfg(not(test))]
            anyhow::ensure!(
                publication.is_some(),
                "account generation has no bound current publication"
            );
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let state_generation_advances =
                state.current_generation > cached.checkpoint.state.current_generation;
            let mut plan = account_store::plan(scope, &cached.checkpoint, state)?;
            if state_generation_advances && let Some(publication) = publication {
                plan.deletes.extend(publication.deletes.iter().cloned());
                plan.writes.extend(publication.writes.iter().cloned());
            }
            backend.apply_checked_sync(Some(plan.check), plan.deletes, plan.writes)?;
            cached.checkpoint = plan.checkpoint;
            account_store::notify_committed_account_change();
            account_store::schedule_gc(
                backend,
                scope.to_owned(),
                self.path.to_string_lossy().to_string(),
            );
            Ok(account_store::Barrier::ready())
        }
        #[cfg(target_arch = "wasm32")]
        account_store::browser::enqueue(
            scope.to_owned(),
            cached,
            state,
            publication,
            self.persist_health.clone(),
        )
    }

    pub(super) fn write_account_state(
        &self,
        scope: &str,
        state: ClientLocalState,
    ) -> anyhow::Result<()> {
        #[cfg(target_arch = "wasm32")]
        if !crate::secure_key_store::wasm_secure_store_ready() {
            return Ok(());
        }
        self.persist_account_records(scope, state).map(|_| ())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn write_root(&self, root: &RootIndex) -> anyhow::Result<()> {
        use std::io::Write;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(root)?;
        let tmp_path = self.path.with_extension("json.tmp");
        {
            let mut tmp = fs::File::create(&tmp_path)?;
            tmp.write_all(&bytes)?;
            tmp.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn write_root(&self, root: &RootIndex) -> anyhow::Result<()> {
        let Some(storage) = crate::browser_storage::browser_storage() else {
            return Ok(());
        };
        storage
            .set_item(LOCAL_STATE_STORAGE_KEY, &serde_json::to_string(root)?)
            .map_err(|error| anyhow::anyhow!("localStorage write failed: {error:?}"))?;
        Ok(())
    }

    /// Return the namespace that may receive this instance's cached snapshot.
    /// The shared root can change through another store instance while this
    /// instance is alive; fail closed instead of routing a stale snapshot to the
    /// newly-active account.
    pub(super) fn cached_account_key_for_persist(&self) -> anyhow::Result<String> {
        let active = self.effective_account_key();
        if self
            .corrupt_account_scopes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&active)
        {
            #[cfg(target_arch = "wasm32")]
            let repairing = self
                .account_checkpoints
                .lock()
                .map_err(|_| anyhow::anyhow!("account checkpoint lock poisoned"))?
                .get(&active)
                .is_some_and(|cached| cached.recovering.load(Ordering::Acquire));
            #[cfg(not(target_arch = "wasm32"))]
            let repairing = false;
            anyhow::ensure!(
                repairing,
                "refusing to persist account state after its durable records were quarantined as corrupt: {active}"
            );
        }
        match self.cached_account_key.as_deref() {
            Some(cached_scope) if cached_scope == active => Ok(active),
            Some(cached_scope) => anyhow::bail!(
                "refusing cross-account local-state persist: cached principal scope {cached_scope} is not active account scope {active}"
            ),
            None => anyhow::bail!(
                "refusing local-state persist before the active account namespace is hydrated"
            ),
        }
    }

    pub(super) fn ensure_cached_loaded(&mut self) {
        // Read the backing store at most once; afterwards `cached` is the
        // authoritative source so empty/default accounts stop re-reading disk /
        // localStorage on every mutation.
        let effective_account_key = self.effective_account_key();
        if self.loaded.load(Ordering::Relaxed)
            && self.cached_account_key.as_deref() == Some(effective_account_key.as_str())
        {
            self.absorb_e2ee_cache_recoveries();
            return;
        }
        // The root index is read through storage on demand (no `self.root`
        // field), so `effective_account_key` already reflects the persisted
        // active account; just hydrate `cached` from that account's entry.
        self.cached = self
            .read_account_state(&effective_account_key)
            .unwrap_or_default();
        self.cached_account_key = Some(effective_account_key);
        self.contact_remarks_restored_for = None;
        self.loaded.store(true, Ordering::Relaxed);
        self.e2ee_cache_reconciliations_seen.clear();
        self.e2ee_cache_clear_generations_seen.clear();
        self.initialize_e2ee_cache_generation();
        self.absorb_e2ee_cache_recoveries();
    }
}
