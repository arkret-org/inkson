use super::*;

impl LocalStateStore {
    pub(crate) fn set_device_authoring_authority(
        &mut self,
        authority: Option<PersistedDeviceAuthoringAuthority>,
    ) {
        self.ensure_cached_loaded();
        self.cached.device_authoring_authority = authority;
        let _ = self.flush();
    }

    pub(crate) fn apply_sidecar_view_state(
        &mut self,
        view_state: arkret_sdk::SidecarViewState,
    ) -> bool {
        self.sidecar_projection_fold.apply_view_state(view_state)
    }

    pub(crate) fn sidecar_view_state(
        &self,
        controller_account_id: &arkret_sdk::AccountId,
        realm_id: &arkret_sdk::RealmId,
        strand_id: &arkret_sdk::StrandId,
    ) -> Option<arkret_sdk::SidecarViewState> {
        self.sidecar_projection_fold
            .view_state(&controller_account_id.to_string(), realm_id, strand_id)
            .cloned()
    }

    pub(super) const SECURE_IDENTITY_KEY: &'static str = "identity.local.primary.v1";

    pub(crate) const SECURE_DPOP_DEVICE_KEY: &'static str = "auth.dpop.device_key.v1";

    pub(crate) const SECURE_SESSION_GRANT_KEY: &'static str = "auth.session_grant.v1";

    /// Holder-private metadata. Only drafts whose authoring path atomically
    /// freezes the owner key in the standard outbound vault use this marker.
    pub(crate) fn upsert_outbound_draft(
        &mut self,
        operation_id: impl Into<String>,
        realm_id: Option<String>,
        mut payload: Value,
    ) -> bool {
        payload["outbound_draft"] = Value::Bool(true);
        self.upsert_raw_operation(operation_id, realm_id, payload)
    }

    pub(crate) fn enqueue_local_projection_command(
        &mut self,
        operation_id: impl Into<String>,
        realm_id: Option<String>,
        payload: Value,
    ) {
        self.pending_projection_commands
            .push_back(LocalProjectionCommand::AppendRawOperation {
                operation_id: operation_id.into(),
                realm_id,
                payload,
            });
    }

    pub(super) fn drain_local_projection_commands(&mut self) -> Vec<LocalProjectionCommand> {
        self.pending_projection_commands.drain(..).collect()
    }

    pub(crate) fn project_pending_local_commands(&mut self) {
        for command in self.drain_local_projection_commands() {
            match command {
                LocalProjectionCommand::AppendRawOperation {
                    operation_id,
                    realm_id,
                    payload,
                } => {
                    self.upsert_outbound_draft(operation_id, realm_id, payload);
                }
            }
        }
    }

    pub(crate) fn has_pending_local_projection_commands(&self) -> bool {
        !self.pending_projection_commands.is_empty()
    }

    pub(super) fn lock_persist_health(&self) -> MutexGuard<'_, Option<String>> {
        self.persist_health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn lock_mls_receive_overlay(&self) -> MutexGuard<'_, MlsReceiveOverlay> {
        self.mls_receive_overlay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn lock_mls_decrypt_serial(&self) -> MutexGuard<'_, ()> {
        self.mls_decrypt_serial
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn load(&self) -> ClientLocalState {
        #[cfg(test)]
        FULL_STATE_READ_COPIES.with(|count| count.set(count.get() + 1));
        // This is an optimistic COW snapshot, never evidence of durability.
        // Committed consumers use the explicit backend read port.
        let effective_account_key = self.effective_account_key();
        let mut state = if self.loaded.load(Ordering::Relaxed)
            && self.cached_account_key.as_deref() == Some(effective_account_key.as_str())
        {
            self.cached.clone()
        } else {
            self.read_persisted_state().unwrap_or_default()
        };
        // Readers must observe receive-chain write-backs that the
        // decrypt paths recorded through the interior-mutable overlay.
        {
            let overlay = self.lock_mls_receive_overlay();
            if !overlay.is_empty() {
                overlay.apply_to(&mut state);
            }
        }
        state
    }

    pub fn save(&mut self, state: ClientLocalState) {
        self.ensure_cached_loaded();
        // Wholesale replacement: the incoming state is authoritative, so any
        // pending receive-chain overlay entries derived from the OLD state
        // must not survive to shadow it.
        *self.lock_mls_receive_overlay() = MlsReceiveOverlay::default();
        self.cached = state;
        self.loaded.store(true, Ordering::Relaxed);
        let _ = self.flush();
        self.persist_e2ee_plaintext_cache_if_ready();
    }

    pub fn flush(&self) -> anyhow::Result<()> {
        if self.flush_suspended > 0 {
            // Inside a batch — defer the persist and remember a write happened.
            self.flush_pending.store(true, Ordering::Relaxed);
            return Ok(());
        }
        let result = self
            .cached_account_key_for_persist()
            .and_then(|account_key| {
                self.write_account_state(&account_key, self.effective_state_for_persist())
            });
        self.record_persist_result(&result);
        result
    }

    /// Freeze one account delta into its single-writer transaction and return
    /// an exact barrier that resolves only after the backend has committed. Remote acknowledgements
    /// and post-accept actions must await this instead of treating a wasm enqueue
    /// as a completed IndexedDB write.
    pub(crate) fn begin_durable_flush(&self) -> anyhow::Result<LocalStatePersistBarrier> {
        if self.flush_suspended > 0 {
            anyhow::bail!("cannot begin a durable state barrier inside a state batch");
        }

        let account_key = self.cached_account_key_for_persist()?;
        let inner =
            self.persist_account_records(&account_key, self.effective_state_for_persist())?;

        Ok(LocalStatePersistBarrier {
            inner,
            persist_health: Arc::clone(&self.persist_health),
        })
    }

    /// The state every persist must write: `cached` with the
    /// receive-chain overlay merged over it. Without this, any unrelated
    /// setter's flush would clobber the on-disk receive-chain advancement
    /// that a decrypt recorded via the overlay (a §5.6 violation: the next
    /// boot would replay the ratchet from the stale snapshot).
    pub(super) fn effective_state_for_persist(&self) -> ClientLocalState {
        #[cfg(test)]
        FULL_STATE_READ_COPIES.with(|count| count.set(count.get() + 1));
        let mut state = self.cached.clone();
        {
            let overlay = self.lock_mls_receive_overlay();
            if !overlay.is_empty() {
                overlay.apply_to(&mut state);
            }
        }
        state
    }

    /// Drain the receive-chain overlay into `cached`. `&mut`
    /// writers that touch `mls_local_checkpoints` / `mls_decrypted_plaintext` call
    /// this FIRST so their own write is ordered after (and therefore
    /// supersedes) any decrypt write-backs recorded so far. Safe to call
    /// from any `&mut self` context; no flush of its own (the caller's
    /// flush persists the merged result).
    pub(super) fn absorb_mls_receive_overlay(&mut self) {
        self.ensure_cached_loaded();
        let mut overlay = self.lock_mls_receive_overlay();
        if overlay.is_empty() {
            return;
        }
        let drained = std::mem::take(&mut *overlay);
        drop(overlay);
        drained.apply_to(&mut self.cached);
    }

    /// Latch the outcome of a persist attempt so callers that
    /// (legitimately) drop the `Result` — the fire-and-forget setters — still
    /// leave a durable signal the UI can read via [`Self::persist_error`].
    pub(super) fn record_persist_result(&self, result: &anyhow::Result<()>) {
        match result {
            Ok(()) => {
                self.lock_persist_health().take();
            }
            Err(error) => {
                let message = error.to_string();
                tracing::error!(%error, "local state persist failed (latched for UI)");
                *self.lock_persist_health() = Some(message);
            }
        }
    }

    /// Current persistence-health message, if the last persist/boot-read
    /// failed (atomic write error, localStorage quota exceeded, or a corrupt
    /// backing store detected on load). `None` once a subsequent persist
    /// succeeds. UI surfaces this as a "changes are not being saved" banner.
    pub fn persist_error(&self) -> Option<String> {
        self.lock_persist_health().clone()
    }

    /// Perf: run `body` with flushing suspended, then persist at most once.
    ///
    /// Every flush-on-write setter (`save_realm_tree_projection`, `set_seal_view`,
    /// `set_notification_read`, …) becomes a no-op persist while the batch is
    /// open; the single trailing flush coalesces them. Batches nest safely —
    /// only the outermost one persists. Use this on hot paths that touch the
    /// store many times in a row (sync apply, "mark all read").
    pub fn batch<R>(&mut self, body: impl FnOnce(&mut Self) -> R) -> R {
        self.flush_suspended = self.flush_suspended.saturating_add(1);
        let result = body(self);
        self.flush_suspended = self.flush_suspended.saturating_sub(1);
        if self.flush_suspended == 0 && self.flush_pending.swap(false, Ordering::Relaxed) {
            let persisted = self
                .cached_account_key_for_persist()
                .and_then(|account_key| {
                    self.write_account_state(&account_key, self.effective_state_for_persist())
                });
            self.record_persist_result(&persisted);
        }
        result
    }

    /// Apply a fallible verified projection as one account-state write. A
    /// validation or index conflict restores the previous in-memory state;
    /// callers await `begin_durable_flush` before acknowledging its cursor.
    pub(crate) fn verified_projection_transaction<R>(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<R, String>,
    ) -> Result<R, String> {
        if self.flush_suspended != 0 {
            return Err("verified projection cannot nest inside a state batch".to_owned());
        }
        self.ensure_cached_loaded();
        let previous = self.cached.clone();
        let prior_flush_pending = self.flush_pending.load(Ordering::Relaxed);
        self.flush_suspended += 1;
        let result = body(self);
        self.flush_suspended -= 1;
        self.flush_pending
            .store(prior_flush_pending, Ordering::Relaxed);
        match result {
            Ok(value) => {
                if let Err(error) = self.flush() {
                    self.cached = previous;
                    return Err(error.to_string());
                }
                Ok(value)
            }
            Err(error) => {
                self.cached = previous;
                Err(error)
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            removal_observers: Default::default(),
            call_leases: Default::default(),
            cached: ClientLocalState::default(),
            account_checkpoints: Mutex::new(imbl::OrdMap::new()),
            #[cfg(not(target_arch = "wasm32"))]
            account_backend: Mutex::new(None),
            cached_account_key: None,
            contact_remarks_restored_for: None,
            dnd_repair_for: None,
            read_cursor_refresh_requested: false,
            product_current_demand: Arc::new(Mutex::new(None)),
            current_view: Arc::new(Mutex::new(None)),
            realm_security_view: Arc::new(Mutex::new(None)),
            historical_content_rosters: Default::default(),
            loaded: AtomicBool::new(false),
            flush_suspended: 0,
            flush_pending: AtomicBool::new(false),
            persist_health: Arc::new(Mutex::new(None)),
            corrupt_account_scopes: Arc::new(Mutex::new(std::collections::BTreeSet::new())),
            mls_receive_overlay: Arc::new(Mutex::new(MlsReceiveOverlay::default())),
            #[cfg(test)]
            test_checkpoint_secret: String::new(),
            live_read: Default::default(),
            sidecar_history_wakeup: tokio::sync::watch::channel(()).0,
            sidecar_replicas: Default::default(),
            e2ee_cache_clears: Arc::new(Mutex::new(Default::default())),
            e2ee_cache_reconciliations_seen: imbl::OrdSet::new(),
            e2ee_cache_clear_generations_seen: imbl::OrdMap::new(),
            mls_decrypt_serial: Arc::new(Mutex::new(())),
            sidecar_projection_fold: crate::sidecar::SidecarProjectionFold::default().into(),
            blocklist_projection_cache: Mutex::new(BlocklistProjectionCache::default()),
            blocklist_sync: Arc::new(Mutex::new(BlocklistSyncState::default())),
            pending_projection_commands: std::collections::VecDeque::new().into(),
            path: path.into(),
        }
    }

    // ── Account-aware persistence (per-account isolation) ────────────────
    //
    // Profile selection is a small control index. Per-account records,
    // cursors and current publications share the encrypted KV transaction.

    /// Native conformance inspects the same committed transaction as the product.
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "spec-conformance")))]
    pub fn conformance_committed_account_state(&self) -> anyhow::Result<ClientLocalState> {
        Ok(account_store::load(
            &self.account_record_backend()?,
            &self.effective_account_key(),
        )?
        .state)
    }
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "spec-conformance")))]
    pub fn conformance_account_database_path(&self) -> PathBuf {
        self.current_index_location().path
    }
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "spec-conformance")))]
    pub fn conformance_account_checkpoint_token(&self) -> anyhow::Result<Option<Vec<u8>>> {
        self.account_record_backend()?
            .get_raw_sync(&account_store::root_key(&self.effective_account_key()))
    }
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "spec-conformance")))]
    pub fn conformance_fail_account_commit(&self, enabled: bool) -> anyhow::Result<()> {
        let backend = self.account_record_backend()?;
        if enabled {
            let key = account_store::root_key(&self.effective_account_key());
            anyhow::ensure!(!key.contains('\''), "unsafe conformance storage scope");
            backend.execute_for_test(&format!("CREATE TRIGGER IF NOT EXISTS conformance_fail_account_commit BEFORE INSERT ON current_entries WHEN NEW.key='{key}' BEGIN SELECT RAISE(ABORT,'injected client account commit failure'); END;"))
        } else {
            backend.execute_for_test("DROP TRIGGER IF EXISTS conformance_fail_account_commit")
        }
    }

    /// Reopen the normal native root to exercise process-restart restoration.
    #[cfg(all(not(target_arch = "wasm32"), feature = "spec-conformance"))]
    pub fn conformance_reopen(&self) -> Self {
        Self::with_path(self.path.clone())
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn commit_current_stage_for_test(
        &mut self,
        mut stage: current_index::CurrentStage,
    ) -> anyhow::Result<()> {
        stage.arm_account_commit();
        self.verified_projection_transaction(|store| {
            store.set_current_generation(stage.generation());
            Ok(())
        })
        .map_err(anyhow::Error::msg)?;
        stage.finish();
        Ok(())
    }

    /// Signal nonce reservations retain their independent durable namespace.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn signal_sequence_store_path(&self, namespace: &str) -> PathBuf {
        let stem = self
            .path
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or("state");
        let extension = self
            .path
            .extension()
            .and_then(|name| name.to_str())
            .unwrap_or("json");
        self.path.with_file_name(format!(
            "{stem}.account.{namespace}.{extension}.signal-sequences.jsonl"
        ))
    }

    /// Pin the sender's account and physical storage from one root snapshot.
    /// A pending login or a different active account must not reserve sequences
    /// for a stale sender, including from a process-local reservation block.
    pub(crate) fn signal_sequence_store_context(
        &self,
        sender_actor_id: &arkret_sdk::ActorId,
    ) -> anyhow::Result<SignalSequenceStoreContext> {
        let authority = sender_actor_id
            .as_account_id()
            .ok_or_else(|| anyhow::anyhow!("Signal sender requires an active account"))?;
        let root = self.read_root();
        if root.pending_login.is_some()
            || root.active_entry().map(|entry| &entry.authority) != Some(authority)
        {
            anyhow::bail!("Signal sender does not match the active account");
        }
        let namespace = account_storage_scope(authority)?;
        Ok(SignalSequenceStoreContext {
            #[cfg(not(target_arch = "wasm32"))]
            path: self.signal_sequence_store_path(&namespace),
            namespace,
        })
    }
}
