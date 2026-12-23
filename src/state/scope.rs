use super::*;

impl LocalStateStore {
    /// A pending login can outlive the browser cache for the previous account.
    /// Hydrate only a cold scope, never replace live writes or a quarantined record.
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn prepare_retained_account(
        &self,
    ) -> impl Future<Output = anyhow::Result<()>> + use<> {
        let root = self.read_root();
        let scope = root
            .active_entry()
            .filter(|_| root.pending_login.is_some())
            .map(|entry| account_storage_scope(&entry.authority))
            .transpose();
        async move {
            if let Some(scope) = scope?
                && account_store::browser::cached_result(&scope)?.is_none()
            {
                account_store::browser::hydrate(&scope).await?;
            }
            Ok(())
        }
    }

    /// Read the last accepted account even while a new authentication owns the
    /// foreground namespace. This is candidate evidence, never session authority.
    pub(crate) fn retained_account_state(
        &self,
    ) -> anyhow::Result<Option<(arkret_sdk::AccountId, ClientLocalState)>> {
        let root = self.read_root();
        let Some(entry) = root.active_entry() else {
            return Ok(None);
        };
        let state = if root.pending_login.is_none() {
            self.load()
        } else {
            let namespace = account_storage_scope(&entry.authority)?;
            self.read_account_state(&namespace)
                .ok_or_else(|| anyhow::anyhow!("retained accepted account state is unavailable"))?
        };
        if let Some(error) = self.persist_error() {
            anyhow::bail!("retained accepted account storage failed: {error}");
        }
        Ok(Some((entry.authority.clone(), state)))
    }

    /// The authenticated foreground principal core id.
    pub fn active_principal_id(&self) -> Option<String> {
        let root = self.read_root();
        root.pending_login
            .is_none()
            .then(|| {
                root.active_entry()
                    .map(|entry| entry.authority.principal_id.to_string())
            })
            .flatten()
    }

    pub fn active_authority(&self) -> Option<arkret_sdk::AccountId> {
        let root = self.read_root();
        root.pending_login
            .is_none()
            .then(|| root.active_entry().map(|entry| entry.authority.clone()))
            .flatten()
    }

    /// Whether `principal` is the foreground identity. Equality is based on
    /// the stable DID core id, so a legitimate DID resolution update does
    /// not create a second local account namespace.
    pub fn active_account_matches(&self, principal: &arkret_sdk::DidCoreId) -> bool {
        self.active_authority()
            .is_some_and(|authority| authority.principal_id == *principal)
    }

    pub fn known_profile_id_for_authority(
        &self,
        authority: &arkret_sdk::AccountId,
    ) -> Option<String> {
        self.read_root()
            .known_profiles
            .into_iter()
            .find(|entry| &entry.authority == authority)
            .map(|entry| entry.profile_id)
    }

    /// Read a cross-account UI device preference (theme/locale/...), shared by
    /// every account on this browser. `None` when unset.
    pub fn device_pref(&self, key: &str) -> Option<String> {
        self.read_root().device_prefs.values.get(key).cloned()
    }

    /// Set a cross-account UI device preference. Lives in the root index, not
    /// any account entry; written through storage so it is visible to every
    /// clone immediately.
    pub fn set_device_pref(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        self.mutate_root(|root| {
            root.device_prefs.values.insert(key, value);
        });
    }

    /// Record the active account's primary personal handle (e.g. `david`). The
    /// per-account entry is the single source of truth for the account
    /// selector's display label.
    pub fn set_primary_handle(&mut self, handle: &str) {
        self.ensure_cached_loaded();
        let handle = handle.trim();
        if self.cached.primary_handle != handle {
            self.cached.primary_handle = handle.to_owned();
            let _ = self.flush();
        }
    }

    /// Record one specific account's primary handle without relying on which
    /// account happens to be active when an asynchronous lookup completes.
    pub fn set_primary_handle_for_principal_id(&mut self, principal_id: &str, handle: &str) {
        let Ok(principal_id) = arkret_sdk::DidCoreId::new(principal_id.trim().to_owned()) else {
            return;
        };
        if self.active_account_matches(&principal_id) {
            self.set_primary_handle(handle);
        }
    }

    /// Read a SPECIFIC account's persisted primary handle by principal id, without making
    /// that account active. Returns `None` for the active account's in-memory
    /// value too (prefers the live `cached` copy when the principal is active so an
    /// unflushed set is observed). Empty string is normalised to `None`.
    pub fn primary_handle_for_principal_id(&self, principal_id: &str) -> Option<String> {
        let Ok(principal_id) = arkret_sdk::DidCoreId::new(principal_id.trim().to_owned()) else {
            return None;
        };
        if !self.active_account_matches(&principal_id) {
            return None;
        }
        let handle = self.load().primary_handle;
        (!handle.trim().is_empty()).then_some(handle)
    }

    /// Wipe every account-scoped projection field of the ACTIVE account while
    /// keeping that account's own device-level state (`local_identity`,
    /// `push_registration`, `dpop_device_key`) and session
    /// grant. Called on a same-account server switch or soft cache reset —
    /// anything that means the cached *projection* is stale but the account
    /// itself is unchanged.
    ///
    /// With per-account isolation the preserved device fields belong to THIS
    /// account's own entry (no cross-account bleed), so keeping them is safe and
    /// keeps a re-sync on the same server/account cheap. Switching to a
    /// *different* account goes through [`Self::switch_active_account`], not
    /// this helper.
    ///
    /// The session grant is deliberately preserved here because the caller
    /// usually has its own opinion (a fresh-login flow has just written the
    /// grant; a logout flow follows up with explicit `set_session_grant(None)`).
    pub fn clear_account_scoped(&mut self) {
        self.invalidate_e2ee_cache_clear_rollback();
        self.ensure_cached_loaded();
        // Authored drafts belong to the same Account/Device and actual Strand,
        // not to its projection cache. A soft reset must keep them recoverable.
        let preserved_drafts = self.cached.composer_drafts.clone();
        let preserved_identity = self.cached.local_identity.clone();
        let preserved_push = self.cached.push_registration.clone();
        let preserved_grant = self.cached.session_grant.clone();
        let preserved_dpop = self.cached.dpop_device_key.clone();
        let preserved_recovery_material = self.cached.recovery_material_evidence.clone();
        // Verified recovery and roster work belongs to the device, not a
        // disposable projection. In particular, clearing cached projections
        // must never lift a durable roster conflict or replace a frozen intent.
        let preserved_recovery_intents = self.cached.recovery_scope_intents.clone();
        let preserved_roster_conflicts = self.cached.mls_roster_conflicts.clone();
        // The MLS receive-chain overlay is account-scoped state —
        // wipe it so a stale decrypt write-back can't resurrect old snapshots.
        *self.lock_mls_receive_overlay() = MlsReceiveOverlay::default();
        // E7: reset the account-scoped cursor overlay alongside the receive
        // overlay so a stale cursor never leaks across account scope changes.
        self.cached = ClientLocalState {
            local_identity: preserved_identity,
            push_registration: preserved_push,
            session_grant: preserved_grant,
            dpop_device_key: preserved_dpop,
            recovery_material_evidence: preserved_recovery_material,
            recovery_scope_intents: preserved_recovery_intents,
            mls_roster_conflicts: preserved_roster_conflicts,
            composer_drafts: preserved_drafts,
            ..ClientLocalState::default()
        };
        let _ = self.flush();
        self.persist_e2ee_plaintext_cache_if_ready();
    }

    /// Activate an already accepted account context. This is the sole boundary
    /// that can create an account-local namespace.
    pub fn switch_active_account(
        &mut self,
        account: &crate::config::ActiveAccountContext,
    ) -> anyhow::Result<bool> {
        self.activate_account_scope(account, true)
    }

    /// Select an existing profile without promoting an unfinished login's keys.
    pub(crate) fn switch_saved_account(
        &mut self,
        account: &crate::config::ActiveAccountContext,
    ) -> anyhow::Result<bool> {
        let old_root = self.read_root();
        let old_store = self.clone();
        match self.activate_account_scope(account, false) {
            Ok(changed) => Ok(changed),
            Err(error) => {
                let rollback = self.write_root(&old_root);
                *self = old_store;
                rollback.map_err(|rollback| {
                    anyhow::anyhow!(
                        "account activation failed: {error}; root rollback failed: {rollback}"
                    )
                })?;
                Err(error)
            }
        }
    }

    pub(crate) async fn prepare_saved_account(
        &self,
        account: &crate::config::ActiveAccountContext,
    ) -> anyhow::Result<()> {
        let namespace = account_storage_scope(&account.authority)?;
        #[cfg(target_arch = "wasm32")]
        account_store::browser::hydrate(&namespace).await?;
        let _ = self.read_account_state(&namespace);
        anyhow::ensure!(
            !self
                .corrupt_account_scopes
                .lock()
                .map_err(|_| anyhow::anyhow!("account quarantine lock poisoned"))?
                .contains(&namespace),
            "selected account storage is quarantined"
        );
        Ok(())
    }

    /// Only an explicit account transition may leave a quarantined source.
    /// Its unreadable checkpoint stays untouched. All other outgoing accounts
    /// must still commit their live writes before the owner changes.
    pub(crate) fn active_account_quarantined(&self) -> anyhow::Result<bool> {
        let scope = self.effective_account_key();
        Ok(self
            .corrupt_account_scopes
            .lock()
            .map_err(|_| anyhow::anyhow!("account quarantine lock poisoned"))?
            .contains(&scope))
    }

    fn activate_account_scope(
        &mut self,
        account: &crate::config::ActiveAccountContext,
        promote_pending_login: bool,
    ) -> anyhow::Result<bool> {
        self.ensure_cached_loaded();
        let namespace = account_storage_scope(&account.authority)?;
        let incoming = self.read_account_state(&namespace);
        anyhow::ensure!(
            !self
                .corrupt_account_scopes
                .lock()
                .map_err(|_| anyhow::anyhow!("account quarantine lock poisoned"))?
                .contains(&namespace),
            "selected account storage is quarantined"
        );
        let mut root = self.read_root();
        let same_authority = root
            .active_entry()
            .is_some_and(|entry| entry.authority == account.authority);
        if same_authority && root.pending_login.is_none() {
            root.active_profile_id = Some(account.profile_id.clone());
            root.note_known_profile(AccountIndexEntry {
                profile_id: account.profile_id.clone(),
                authority: account.authority.clone(),
            });
            self.write_root(&root)?;
            return Ok(false);
        }

        self.invalidate_e2ee_cache_clear_rollback();
        let leaving_quarantine = self.active_account_quarantined()?;
        if leaving_quarantine {
            anyhow::ensure!(
                incoming.is_some(),
                "destination account records are unavailable"
            );
            anyhow::ensure!(
                !promote_pending_login || root.pending_login.is_none(),
                "cannot promote an unreadable pending login"
            );
        }
        let pending =
            (promote_pending_login && root.pending_login.is_some()).then(|| self.cached.clone());
        if !leaving_quarantine {
            self.flush()?;
        }
        *self.lock_mls_receive_overlay() = MlsReceiveOverlay::default();
        root.pending_login = None;
        root.active_profile_id = Some(account.profile_id.clone());
        root.note_known_profile(AccountIndexEntry {
            profile_id: account.profile_id.clone(),
            authority: account.authority.clone(),
        });
        self.write_root(&root)?;

        self.clear_current_product_view();
        let mut incoming = incoming.unwrap_or_default();
        if let Some(mut staged) = pending {
            incoming.session_grant = staged.session_grant.take().or(incoming.session_grant);
            incoming.dpop_device_key = staged.dpop_device_key.take().or(incoming.dpop_device_key);
            incoming.local_identity = staged.local_identity.take().or(incoming.local_identity);
            incoming.pending_account_handoff = staged.pending_account_handoff.take();
            incoming.pending_principal_registration = staged.pending_principal_registration.take();
            incoming.recovery_material_evidence = staged
                .recovery_material_evidence
                .take()
                .or(incoming.recovery_material_evidence);
            if !staged.primary_handle.trim().is_empty() {
                incoming.primary_handle = staged.primary_handle;
            }
        }
        self.cached = incoming;
        self.cached_account_key = Some(namespace);
        self.loaded.store(true, Ordering::Relaxed);
        self.hydrate_e2ee_plaintext_cache_if_ready();
        self.flush()?;
        Ok(true)
    }

    /// Start a fresh pre-DID login. Any onboarding checkpoint owned by the
    /// previously-active account stays with that account and the anonymous
    /// login namespace is reset before the new callback can write into it.
    pub fn begin_pending_login(
        &mut self,
        device_id: &arkret_sdk::DeviceId,
        dpop_jkt: Option<&str>,
    ) {
        let result = self.begin_pending_login_inner(device_id, dpop_jkt, false);
        self.record_persist_result(&result);
    }

    /// A menu-driven account transition must be able to refuse persistence
    /// failures without replacing the retained account with anonymous state.
    pub(crate) fn begin_account_switch_login(
        &mut self,
        device_id: &arkret_sdk::DeviceId,
    ) -> anyhow::Result<()> {
        let old_root = self.read_root();
        let old_store = self.clone();
        if let Err(error) = self.begin_pending_login_inner(device_id, None, false) {
            let rollback = self.write_root(&old_root);
            *self = old_store;
            rollback.map_err(|rollback| {
                anyhow::anyhow!("pending login failed: {error}; root rollback failed: {rollback}")
            })?;
            return Err(error);
        }
        Ok(())
    }

    /// Whether this exact pending device still holds its authentication key.
    /// A server may have acquired a lease even when its handoff response was
    /// lost before the client could persist the checkpoint.
    pub fn can_resume_pending_login(&self, device_id: &arkret_sdk::DeviceId) -> bool {
        let state = self.load();
        let Some(dpop) = state
            .dpop_device_key
            .as_ref()
            .filter(|key| !key.jkt.trim().is_empty())
        else {
            return false;
        };
        match state.pending_account_handoff.as_ref() {
            Some(handoff) => {
                handoff.device_id == device_id.as_str() && handoff.holder_jkt == dpop.jkt
            }
            None => self.pending_login().is_some_and(|pending| {
                pending.device_id == *device_id
                    && pending
                        .dpop_jkt
                        .as_ref()
                        .is_none_or(|holder| holder == &dpop.jkt)
            }),
        }
    }

    /// Move a verified unfinished handoff into the anonymous pre-DID namespace.
    /// Returns `true` when the checkpoint was preserved. A failed match starts
    /// a fresh isolated login instead, so foreign onboarding state cannot leak
    /// into the next Account Authority callback.
    pub fn resume_pending_login(&mut self, device_id: &arkret_sdk::DeviceId) -> bool {
        self.ensure_cached_loaded();
        let resume_matches = self.can_resume_pending_login(device_id);
        let pending_jkt = if resume_matches {
            self.cached
                .dpop_device_key
                .as_ref()
                .map(|record| record.jkt.clone())
        } else {
            None
        };
        let can_resume = pending_jkt.is_some();
        let result = self.begin_pending_login_inner(device_id, pending_jkt.as_deref(), can_resume);
        self.record_persist_result(&result);
        can_resume && result.is_ok()
    }

    /// Record the pre-DID owner and pin the pending secure-store namespace.
    /// Onboarding fields cross the account boundary only for an explicitly
    /// verified resume; fresh login and registration always start empty.
    fn begin_pending_login_inner(
        &mut self,
        device_id: &arkret_sdk::DeviceId,
        dpop_jkt: Option<&str>,
        preserve_onboarding: bool,
    ) -> anyhow::Result<()> {
        self.invalidate_e2ee_cache_clear_rollback();
        self.ensure_cached_loaded();

        let (pending_account_handoff, pending_principal_registration) = if preserve_onboarding {
            (
                self.cached.pending_account_handoff.take(),
                self.cached.pending_principal_registration.take(),
            )
        } else {
            (None, None)
        };
        // Persist the outgoing account before changing the root owner. On a
        // fresh login its checkpoint remains account-scoped; on a verified
        // resume the two fields were intentionally removed for re-homing.
        let leaving_quarantine = !preserve_onboarding && self.active_account_quarantined()?;
        if leaving_quarantine && self.effective_account_key() != ANONYMOUS_ACCOUNT_NAMESPACE {
            // Inspect the destination before starting a fresh login. It may
            // need its own, independently quarantined scratch incarnation.
            let _ = self.read_account_state(ANONYMOUS_ACCOUNT_NAMESPACE);
        }
        let anonymous_was_quarantined = !preserve_onboarding
            && self
                .corrupt_account_scopes
                .lock()
                .map_err(|_| anyhow::anyhow!("account quarantine lock poisoned"))?
                .contains(ANONYMOUS_ACCOUNT_NAMESPACE);
        if !leaving_quarantine {
            self.flush()?;
        }

        *self.lock_mls_receive_overlay() = MlsReceiveOverlay::default();
        let anonymous = ClientLocalState {
            pending_account_handoff,
            pending_principal_registration,
            ..ClientLocalState::default()
        };

        crate::secure_key_store::set_pending_login_device_id(Some(device_id));
        // A pre-DID transaction must not inherit the process-wide signer from
        // the account that was active before this login. The onboarding path
        // rehydrates the exact pending signer from durable storage before it
        // signs or resumes a prepared registration request.
        crate::event_signer::clear_active_device_signer();
        let reset_incarnation = anonymous_was_quarantined.then(crate::operation::uuid_v7);
        let pending = PendingLogin {
            oidc_state: None,
            anonymous_storage_incarnation: reset_incarnation.clone(),
            device_id: device_id.clone(),
            dpop_jkt: dpop_jkt
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned),
        };
        // Publish the transaction marker before flushing its anonymous state.
        // The last-selected account remains intact; effective_account_key()
        // gives pending_login precedence and prevents cross-account writes.
        let mut root = self.read_root();
        root.pending_login = Some(pending);
        self.write_root(&root)?;
        self.cached = anonymous;
        self.cached_account_key = Some(self.effective_account_key());
        self.loaded.store(true, Ordering::Relaxed);
        if let Some(incarnation) = reset_incarnation {
            self.reset_quarantined_anonymous_records(&incarnation)?;
        } else {
            self.flush()?;
        }
        Ok(())
    }

    /// Bind the redirect to the current pending device before leaving the app.
    pub(crate) fn bind_login_redirect(
        &mut self,
        device: &str,
        state: String,
    ) -> anyhow::Result<()> {
        let mut root = self.read_root();
        let pending = root
            .pending_login
            .as_mut()
            .filter(|pending| pending.device_id.as_str() == device)
            .ok_or_else(|| anyhow::anyhow!("Pending sign-in has changed"))?;
        pending.oidc_state = Some(state);
        self.write_root(&root)
    }

    pub(crate) fn owns_login_redirect(&self, device: &str, state: &str) -> bool {
        self.pending_login().is_some_and(|pending| {
            pending.device_id.as_str() == device
                && pending
                    .oidc_state
                    .as_deref()
                    .is_none_or(|owner| owner == state)
        })
    }

    /// Read through storage so every handle observes the current login owner.
    pub fn pending_login(&self) -> Option<PendingLogin> {
        self.read_root().pending_login
    }

    #[cfg(test)]
    pub fn active_authority_namespace_for_test(&self) -> String {
        account_storage_scope(&self.active_authority().unwrap()).unwrap()
    }

    #[cfg(test)]
    pub fn promote_accepted_context_for_test(&mut self, principal_did: &arkret_sdk::Did) -> bool {
        self.switch_active_account(&crate::state::tests::test_account_context(principal_did))
            .unwrap()
    }

    pub fn pending_principal_registration(&self) -> Option<PendingPrincipalRegistration> {
        self.load().pending_principal_registration
    }

    pub fn recovery_material_evidence(&self) -> Option<RecoveryMaterialEvidence> {
        self.load().recovery_material_evidence
    }

    pub fn set_recovery_material_evidence(
        &mut self,
        evidence: Option<RecoveryMaterialEvidence>,
    ) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        self.cached.recovery_material_evidence = evidence;
        self.flush()
    }

    pub fn pending_account_handoff(&self) -> Option<PendingAccountHandoff> {
        self.load().pending_account_handoff
    }

    pub fn set_pending_account_handoff(
        &mut self,
        handoff: Option<PendingAccountHandoff>,
    ) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        self.cached.pending_account_handoff = handoff;
        self.flush()
    }

    pub fn set_pending_principal_registration(
        &mut self,
        registration: Option<PendingPrincipalRegistration>,
    ) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        self.cached.pending_principal_registration = registration;
        self.flush()
    }

    /// Clear state after this device is explicitly revoked or reset.
    ///
    /// Distinct from `clear_account_scoped` (which is the soft path —
    /// session expired, server-switch, account-change). The split is
    /// the public surface for the G3.Y0 soft-vs-hard logout contract:
    /// soft keeps device material so the user can re-authenticate; this path
    /// deletes the revoked Event-signing identity and the independent DPoP key.
    pub fn clear_device_scoped(&mut self) {
        #[cfg(not(test))]
        {
            let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
            self.clear_device_scoped_with_secure_store(secure_store.as_ref());
        }
        #[cfg(test)]
        self.clear_device_scoped_state();
    }

    pub fn clear_device_scoped_with_secure_store(
        &mut self,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) {
        if let (Some(authority), Some(scope)) = (
            self.active_authority(),
            crate::secure_key_store::active_device_seed_scope(),
        ) && scope.authority == authority
            && let Ok(user_store) =
                crate::secure_key_store::UserLocalStore::new(authority, scope.device_id)
        {
            let _ = user_store.delete_secret(secure_store, Self::SECURE_DPOP_DEVICE_KEY);
            let _ = user_store.delete_secret(secure_store, Self::SECURE_IDENTITY_KEY);
            let _ = user_store.delete_device_identity(secure_store);
        }
        crate::event_signer::clear_active_device_signer();
        self.clear_device_scoped_state();
    }

    fn clear_device_scoped_state(&mut self) {
        self.invalidate_e2ee_cache_clear_rollback();
        self.ensure_cached_loaded();
        #[cfg(not(target_arch = "wasm32"))]
        self.clear_stored_composer_drafts_on_reset();
        *self.lock_mls_receive_overlay() = MlsReceiveOverlay::default();
        // E7: reset the account-scoped cursor overlay alongside the receive
        // overlay so a stale cursor never leaks across account scope changes.
        self.cached = ClientLocalState::default();
        let _ = self.flush();
        self.persist_e2ee_plaintext_cache_if_ready();
    }

    /// G3.Y0 — read the persisted device DPoP key, if any.
    pub fn dpop_device_key(&self) -> Option<DpopDeviceKeyRecord> {
        self.load().dpop_device_key
    }

    /// G3.Y0 — persist (or clear via `None`) the device DPoP key.
    pub fn set_dpop_device_key(&mut self, record: Option<DpopDeviceKeyRecord>) {
        #[cfg(not(test))]
        if record.is_none() {
            let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
            if let Err(error) = active_user_local_store().and_then(|user_store| {
                user_store.delete_secret(secure_store.as_ref(), Self::SECURE_DPOP_DEVICE_KEY)
            }) {
                tracing::debug!(
                    ?error,
                    "secure_key_store DPoP key delete on clear failed (likely already missing)",
                );
            }
        }
        self.ensure_cached_loaded();
        self.cached.dpop_device_key = record;
        let _ = self.flush();
    }

    /// Persist the DPoP key through `SecureKeyStore`. The private seed
    /// is written to the secure backend; `state.json` keeps only the
    /// public diagnostics (`jkt`, `created_at`) with an empty seed.
    pub fn set_dpop_device_key_with_secure_store(
        &mut self,
        record: Option<DpopDeviceKeyRecord>,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> Result<Option<DpopDeviceKeyRecord>, crate::secure_key_store::SecureKeyStoreError> {
        let public_record = match record {
            Some(record) => {
                store_dpop_device_key_in_secure_store(secure_store, &record)?;
                let mut public_record = record;
                public_record.seed_b64.clear();
                Some(public_record)
            }
            None => {
                active_user_local_store()?
                    .delete_secret(secure_store, Self::SECURE_DPOP_DEVICE_KEY)?;
                None
            }
        };
        self.ensure_cached_loaded();
        self.cached.dpop_device_key = public_record.clone();
        let _ = self.flush();
        Ok(public_record)
    }

    /// Persist a pre-principal DPoP key in the transaction-scoped pending
    /// store. The pending namespace is explicit and can only be promoted to a
    /// user namespace after the Account Authority returns a principal.
    pub fn set_pending_dpop_device_key_with_secure_store(
        &mut self,
        record: Option<DpopDeviceKeyRecord>,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
        pending_store: &crate::secure_key_store::PendingLocalStore,
    ) -> Result<Option<DpopDeviceKeyRecord>, crate::secure_key_store::SecureKeyStoreError> {
        let public_record = match record {
            Some(record) => {
                let json = serde_json::to_string(&record).map_err(|error| {
                    crate::secure_key_store::SecureKeyStoreError::Backend(format!(
                        "serialize pending DPoP device key record: {error}"
                    ))
                })?;
                pending_store.save_secret(secure_store, Self::SECURE_DPOP_DEVICE_KEY, &json)?;
                let mut public_record = record;
                public_record.seed_b64.clear();
                Some(public_record)
            }
            None => {
                pending_store.delete_secret(secure_store, Self::SECURE_DPOP_DEVICE_KEY)?;
                None
            }
        };
        self.ensure_cached_loaded();
        self.cached.dpop_device_key = public_record.clone();
        let _ = self.flush();
        Ok(public_record)
    }

    /// Load the DPoP key from `SecureKeyStore`.
    pub fn load_dpop_device_key_with_secure_store(
        &self,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> Result<Option<DpopDeviceKeyRecord>, crate::secure_key_store::SecureKeyStoreError> {
        load_dpop_device_key_from_secure_store(secure_store)
    }

    /// Load a pre-principal DPoP key from the explicitly selected pending
    /// transaction. This must not consult the active user scope: no principal
    /// core id exists until the Account Authority completes the binding.
    pub fn load_pending_dpop_device_key_with_secure_store(
        &self,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
        pending_store: &crate::secure_key_store::PendingLocalStore,
    ) -> Result<Option<DpopDeviceKeyRecord>, crate::secure_key_store::SecureKeyStoreError> {
        let Some(json) = pending_store.load_secret(secure_store, Self::SECURE_DPOP_DEVICE_KEY)?
        else {
            return Ok(None);
        };
        serde_json::from_str(&json).map(Some).map_err(|error| {
            crate::secure_key_store::SecureKeyStoreError::Backend(format!(
                "deserialize pending DPoP device key record: {error}"
            ))
        })
    }

    pub fn stage_saved_account_data_item(
        &mut self,
        item: &crate::account_data::SavedAccountDataItem,
    ) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        self.cached.saved_account_data.insert(
            item.account_data_key.clone(),
            crate::account_data::saved_item_account_data_value(&item.value)?,
        );
        let _ = self.flush();
        Ok(())
    }

    pub fn stage_saved_account_data_entry(
        &mut self,
        account_data_key: impl Into<String>,
        value: Value,
    ) {
        self.ensure_cached_loaded();
        self.cached
            .saved_account_data
            .insert(account_data_key.into(), value);
        let _ = self.flush();
    }

    /// Stage one scheduled-send plan entry content (encrypted envelope) from
    /// the local writer or the account-data sync projection.
    pub fn stage_scheduled_send_account_data_entry(
        &mut self,
        account_data_key: impl Into<String>,
        value: Value,
    ) {
        self.ensure_cached_loaded();
        self.cached
            .scheduled_send_account_data
            .insert(account_data_key.into(), value);
        let _ = self.flush();
    }

    pub fn remove_scheduled_send_account_data_entry(&mut self, account_data_key: &str) {
        self.ensure_cached_loaded();
        self.cached
            .scheduled_send_account_data
            .remove(account_data_key);
        if let Some(scheduled_send_id) = account_data_key
            .strip_prefix(arkret_sdk::AccountDataKey::SCHEDULED_SEND)
            .and_then(|rest| rest.strip_prefix('.'))
        {
            self.cached
                .scheduled_send_target_realms
                .remove(scheduled_send_id);
        }
        let _ = self.flush();
    }

    pub fn set_scheduled_send_target_realm(
        &mut self,
        scheduled_send_id: impl Into<String>,
        realm_id: impl Into<String>,
    ) {
        self.ensure_cached_loaded();
        self.cached
            .scheduled_send_target_realms
            .insert(scheduled_send_id.into(), realm_id.into());
        let _ = self.flush();
    }

    pub fn scheduled_send_target_realm(&self, scheduled_send_id: &str) -> Option<String> {
        self.load()
            .scheduled_send_target_realms
            .get(scheduled_send_id)
            .cloned()
    }
}
