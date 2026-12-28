use super::*;

impl LocalStateStore {
    /// Load or create the device identity in the active secure store.
    pub fn ensure_local_identity(&mut self) -> anyhow::Result<LocalIdentity> {
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        self.ensure_local_identity_with_secure_store(secure_store.as_ref())
    }

    pub fn ensure_local_identity_with_secure_store(
        &mut self,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> anyhow::Result<LocalIdentity> {
        if let Some(record) = load_identity_record_from_secure_store(secure_store)? {
            return LocalIdentity::from_record(&record);
        }
        let identity = LocalIdentity::generate()?;
        store_identity_record_in_secure_store(secure_store, &identity.to_record())?;
        Ok(identity)
    }

    /// Read the persisted coauth `session_grant` if any.
    pub fn session_grant(&self) -> Option<PersistedSessionGrant> {
        self.with_unoverlaid_account_fields(|state| state.session_grant.clone())
    }

    /// Publish (or clear via `None`) the live coauth `session_grant`.
    ///
    /// Account-state snapshots intentionally strip credentials. Callers that
    /// install a grant must durably write it to an explicit `UserLocalStore`
    /// before calling this setter; this method never guesses a secure-store
    /// target from process-global scope.
    pub fn set_session_grant(&mut self, grant: Option<PersistedSessionGrant>) {
        self.ensure_cached_loaded();
        self.cached.session_grant = grant;
        let _ = self.flush();
    }

    pub(crate) fn clear_session_memory_for_logout(&mut self) {
        self.invalidate_e2ee_cache_clear_rollback();
        self.ensure_cached_loaded();
        self.cached.session_grant = None;
        self.cached.dpop_device_key = None;
        self.cached.push_registration = None;
        self.clear_e2ee_plaintext_from_memory();
        let _ = self.flush();
    }

    pub fn push_registration(&self) -> Option<PushRegistrationState> {
        self.load().push_registration
    }

    pub fn save_push_registration(&mut self, state: PushRegistrationState) {
        self.ensure_cached_loaded();
        self.cached.push_registration = Some(state);
        let _ = self.flush();
    }

    pub fn clear_push_registration(&mut self) {
        self.ensure_cached_loaded();
        self.cached.push_registration = None;
        let _ = self.flush();
    }

    /// Save one **plaintext, non-secret** device-local record into the active
    /// account namespace: UI preferences (theme, avatar blob ref, sidebar
    /// width), prompt-dismissal markers, public Recovery Key metadata, and
    /// in-flight Sidecar ceremony requests. Values are stored exactly as
    /// given, with no at-rest protection whatsoever.
    ///
    /// Secret material (seeds, private keys, session credentials) MUST go to
    /// the OS keychain / non-extractable SubtleCrypto tier through
    /// [`crate::secure_key_store`] instead — never here.
    pub fn save_plain_local_data(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.ensure_cached_loaded();
        self.cached
            .plain_local_data
            .insert(key.into(), value.into());
        let _ = self.flush();
    }

    /// Load one plaintext device-local record.
    pub fn load_plain_local_data(&self, key: &str) -> Option<String> {
        self.with_unoverlaid_account_fields(|state| state.plain_local_data.get(key).cloned())
    }

    /// Remove one plaintext device-local record.
    pub fn remove_plain_local_data(&mut self, key: &str) {
        self.ensure_cached_loaded();
        self.cached.plain_local_data.remove(key);
        let _ = self.flush();
    }

    /// List every plaintext device-local record key.
    pub fn plain_local_data_keys(&self) -> Vec<String> {
        self.with_unoverlaid_account_fields(|state| {
            state.plain_local_data.keys().cloned().collect()
        })
    }
}
