use anyhow::Context as _;

use super::*;

const BROWSER_STORAGE_WARNING_RATIO: f64 = 0.8;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct E2eePlaintextCacheRealmUsage {
    pub(crate) plaintext_bytes: usize,
    pub(crate) authored_entries: usize,
    pub(crate) received_entries: usize,
}

impl E2eePlaintextCacheRealmUsage {
    pub(crate) fn entry_count(&self) -> usize {
        self.authored_entries + self.received_entries
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct E2eePlaintextCacheUsage {
    pub(crate) realms: BTreeMap<String, E2eePlaintextCacheRealmUsage>,
    pub(crate) plaintext_bytes: usize,
    pub(crate) authored_entries: usize,
    pub(crate) received_entries: usize,
}

pub(crate) struct PendingE2eePlaintextClear {
    key: String,
    json: String,
    previous_private: imbl::OrdMap<String, imbl::OrdMap<String, imbl::OrdMap<String, String>>>,
    previous_decrypted: imbl::OrdMap<String, imbl::OrdMap<String, String>>,
    previous_encrypted_originals: imbl::OrdMap<String, imbl::OrdMap<arkret_sdk::EventId, String>>,
    previous_identity_links: imbl::OrdMap<String, LocallyAuthenticatedIdentityLink>,
    previous_drafts: imbl::OrdMap<String, imbl::OrdMap<String, imbl::OrdMap<String, String>>>,
    hydration_fence: Arc<CacheClearFence>,
    lifecycle_epoch: Arc<()>,
    registry: Arc<Mutex<CacheClearFences>>,
}

#[derive(Debug, Default)]
pub(super) struct CacheClearFences {
    active: BTreeMap<String, CacheClearLease>,
    lifecycle_epoch: Arc<()>,
    generations: BTreeMap<String, u64>,
    recoveries: BTreeMap<String, CacheRecoveryRecord>,
    #[cfg(any(test, target_arch = "wasm32"))]
    capture_sequence: u64,
    cleared_scopes: BTreeMap<String, BTreeMap<Option<String>, u64>>,
}

#[derive(Debug)]
struct CacheClearLease {
    key: String,
    scope: E2eePlaintextCacheClearScope,
    recovering: bool,
}

#[derive(Clone, Debug)]
struct CacheRecoveryRecord {
    key: String,
    lifecycle_epoch: Arc<()>,
    backup: E2eePlaintextCacheV1,
    fence: Option<Arc<CacheClearFence>>,
}

#[derive(Clone)]
struct CacheCaptureProvenance {
    key: String,
    registry: Arc<Mutex<CacheClearFences>>,
    lifecycle_epoch: Arc<()>,
    generation: u64,
    pending_clear: Option<String>,
    #[cfg(any(test, target_arch = "wasm32"))]
    sequence: u64,
}

/// The provenance of an authored UI intent before it waits behind another
/// durable write. A clear in the same session must not re-label old input.
#[derive(Clone)]
pub(crate) struct E2eeCacheWriteIntent {
    key: String,
    realm: String,
    lifecycle_epoch: Arc<()>,
    generation: u64,
    registry: Arc<Mutex<CacheClearFences>>,
}

pub(crate) struct CapturedE2eeCacheWrite {
    pub(crate) key: String,
    pub(crate) json: Option<String>,
    provenance: CacheCaptureProvenance,
}

#[derive(Debug)]
struct CacheClearFence {
    id: String,
    registry: std::sync::Weak<Mutex<CacheClearFences>>,
}

impl Drop for CacheClearFence {
    fn drop(&mut self) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active
            .remove(&self.id);
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
async fn complete_cache_clear(
    committed: tokio::sync::oneshot::Receiver<Result<(), String>>,
    fence: Arc<CacheClearFence>,
    reply: tokio::sync::oneshot::Sender<Result<(), String>>,
) {
    let result = committed
        .await
        .map_err(|error| error.to_string())
        .and_then(|result| result);
    drop(fence);
    let _ = reply.send(result);
}

impl PendingE2eePlaintextClear {
    fn recovery(&self) -> CacheClearRecovery {
        CacheClearRecovery {
            key: self.key.clone(),
            #[cfg(any(test, target_arch = "wasm32"))]
            cleared_json: self.json.clone(),
            backup: E2eePlaintextCacheV1 {
                private_plaintext: self.previous_private.clone(),
                decrypted_plaintext: self.previous_decrypted.clone(),
                encrypted_originals: self.previous_encrypted_originals.clone(),
                authenticated_identity_links: self.previous_identity_links.clone(),
                composer_drafts: self.previous_drafts.clone(),
                ..Default::default()
            },
            lifecycle_epoch: self.lifecycle_epoch.clone(),
            registry: self.registry.clone(),
            clear_id: self.hydration_fence.id.clone(),
            fence: Some(self.hydration_fence.clone()),
        }
    }

    pub(crate) async fn persist(
        &self,
        secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    ) -> anyhow::Result<()> {
        #[cfg(target_arch = "wasm32")]
        {
            // A page navigation can cancel the UI waiter. Keep the hydration
            // fence until the shared writer commits, independently of that scope.
            // Enqueue before spawning the waiter so later authored input is
            // always persisted after this exact clear snapshot.
            let committed = cache_persist_driver::enqueue_clear_exact(
                self.key.clone(),
                Some(self.json.clone()),
                self.recovery(),
            );
            let fence = self.hydration_fence.clone();
            let (reply, wait) = tokio::sync::oneshot::channel();
            wasm_bindgen_futures::spawn_local(complete_cache_clear(committed, fence, reply));
            let _ = secure_store;
            wait.await
                .context("secure-cache clear writer stopped")?
                .map_err(anyhow::Error::msg)
                .context("persist cleared E2EE plaintext cache")
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let result = LocalStateStore::persist_e2ee_plaintext_cache_write_durable(
                secure_store,
                &self.key,
                Some(&self.json),
            )
            .await
            .context("persist cleared E2EE plaintext cache");
            if result.is_err() {
                let owner = self.recovery();
                owner.publish();
                if owner.current(&self.key) {
                    // Native default writes are synchronous Keyring operations.
                    // Re-read the backend so any newer input wins over the backup.
                    let recovery = secure_store
                        .get_secret(&self.key)
                        .map_err(|error| error.to_string())
                        .and_then(|current| owner.reconcile(&current).map(|json| (current, json)));
                    if let Ok((current, json)) = recovery
                        && (current == json
                            || LocalStateStore::persist_e2ee_plaintext_cache_write_durable(
                                secure_store,
                                &self.key,
                                json.as_deref(),
                            )
                            .await
                            .is_ok())
                    {
                        owner.release_recovery_lease();
                    }
                }
            }
            result
        }
    }
}

impl E2eePlaintextCacheUsage {
    pub(crate) fn entry_count(&self) -> usize {
        self.authored_entries + self.received_entries
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum E2eePlaintextCacheClearScope {
    All,
    Realm(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BrowserStorageEstimate {
    pub(crate) usage_bytes: u64,
    pub(crate) quota_bytes: u64,
}

impl BrowserStorageEstimate {
    pub(crate) fn usage_ratio(&self) -> Option<f64> {
        (self.quota_bytes != 0).then(|| self.usage_bytes as f64 / self.quota_bytes as f64)
    }

    pub(crate) fn is_near_quota(&self) -> bool {
        self.usage_ratio()
            .is_some_and(|ratio| ratio >= BROWSER_STORAGE_WARNING_RATIO)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct E2eePlaintextCacheV1 {
    // Persisted key, unchanged: this entry is already written in every
    // device's secure store, and an at-rest key is not a wire name.
    #[serde(default, rename = "mls_snapshots")]
    mls_local_checkpoints: imbl::OrdMap<String, garth::mls::checkpoint::MlsLocalCheckpointEnvelope>,
    #[serde(default)]
    private_plaintext: imbl::OrdMap<String, imbl::OrdMap<String, imbl::OrdMap<String, String>>>,
    #[serde(default)]
    decrypted_plaintext: imbl::OrdMap<String, imbl::OrdMap<String, String>>,
    #[serde(default)]
    encrypted_originals: imbl::OrdMap<String, imbl::OrdMap<arkret_sdk::EventId, String>>,
    #[serde(default)]
    authenticated_identity_links: imbl::OrdMap<String, LocallyAuthenticatedIdentityLink>,
    #[serde(default)]
    composer_drafts: imbl::OrdMap<String, imbl::OrdMap<String, imbl::OrdMap<String, String>>>,
}

impl E2eePlaintextCacheV1 {
    fn retain_committed_fields(&mut self, current: &Self) {
        fn nested(
            old: &mut imbl::OrdMap<String, imbl::OrdMap<String, imbl::OrdMap<String, String>>>,
            current: &imbl::OrdMap<String, imbl::OrdMap<String, imbl::OrdMap<String, String>>>,
        ) {
            old.retain(|outer, middle| {
                let Some(now) = current.get(outer) else {
                    return false;
                };
                middle.retain(|key, fields| {
                    let Some(now) = now.get(key) else {
                        return false;
                    };
                    fields.retain(|field, value| {
                        if let Some(latest) = now.get(field) {
                            *value = latest.clone();
                            true
                        } else {
                            false
                        }
                    });
                    !fields.is_empty()
                });
                !middle.is_empty()
            });
        }
        nested(&mut self.private_plaintext, &current.private_plaintext);
        nested(&mut self.composer_drafts, &current.composer_drafts);
        self.decrypted_plaintext.retain(|realm, entries| {
            let Some(now) = current.decrypted_plaintext.get(realm) else {
                return false;
            };
            entries.retain(|key, value| {
                if let Some(latest) = now.get(key) {
                    *value = latest.clone();
                    true
                } else {
                    false
                }
            });
            !entries.is_empty()
        });
        self.encrypted_originals.retain(|realm, entries| {
            let Some(now) = current.encrypted_originals.get(realm) else {
                return false;
            };
            entries.retain(|id, original| {
                if let Some(latest) = now.get(id) {
                    *original = latest.clone();
                    true
                } else {
                    false
                }
            });
            !entries.is_empty()
        });
        self.authenticated_identity_links.retain(|key, value| {
            if let Some(latest) = current.authenticated_identity_links.get(key) {
                *value = latest.clone();
                true
            } else {
                false
            }
        });
    }

    fn fill_missing_from(&mut self, backup: &Self) {
        for (realm, strands) in &backup.private_plaintext {
            for (strand, fields) in strands {
                let current = self
                    .private_plaintext
                    .entry(realm.clone())
                    .or_default()
                    .entry(strand.clone())
                    .or_default();
                for (field, body) in fields {
                    current.entry(field.clone()).or_insert_with(|| body.clone());
                }
            }
        }
        for (realm, entries) in &backup.decrypted_plaintext {
            let current = self.decrypted_plaintext.entry(realm.clone()).or_default();
            for (event, body) in entries {
                current.entry(event.clone()).or_insert_with(|| body.clone());
            }
        }
        for (realm, entries) in &backup.encrypted_originals {
            let current = self.encrypted_originals.entry(realm.clone()).or_default();
            for (id, original) in entries {
                current
                    .entry(id.clone())
                    .or_insert_with(|| original.clone());
            }
        }
        for (id, link) in &backup.authenticated_identity_links {
            self.authenticated_identity_links
                .entry(id.clone())
                .or_insert_with(|| link.clone());
        }
        for (device, realms) in &backup.composer_drafts {
            for (realm, strands) in realms {
                let current = self
                    .composer_drafts
                    .entry(device.clone())
                    .or_default()
                    .entry(realm.clone())
                    .or_default();
                for (strand, body) in strands {
                    current
                        .entry(strand.clone())
                        .or_insert_with(|| body.clone());
                }
            }
        }
    }

    fn exclude_clear_scope(&mut self, scope: &E2eePlaintextCacheClearScope) {
        match scope {
            E2eePlaintextCacheClearScope::All => {
                self.private_plaintext.clear();
                self.decrypted_plaintext.clear();
                self.encrypted_originals.clear();
                self.authenticated_identity_links.clear();
                self.composer_drafts.clear();
            }
            E2eePlaintextCacheClearScope::Realm(realm) => {
                self.private_plaintext.remove(realm);
                self.decrypted_plaintext.remove(realm);
                self.encrypted_originals.remove(realm);
                self.authenticated_identity_links
                    .retain(|_, entry| entry.identity_link.realm_id.as_str() != realm);
                self.composer_drafts.for_each_mut(|_, realms| {
                    realms.remove(realm);
                });
            }
        }
    }

    fn from_state(state: &ClientLocalState) -> Self {
        Self {
            mls_local_checkpoints: state.mls_local_checkpoints.clone(),
            private_plaintext: state.mls_private_plaintext.clone(),
            decrypted_plaintext: state.mls_decrypted_plaintext.clone(),
            encrypted_originals: state.encrypted_originals.clone(),
            authenticated_identity_links: state.authenticated_identity_links.clone(),
            composer_drafts: state.composer_drafts.clone(),
        }
    }

    /// Copy only this secure entry's fields, with the same receive-overlay
    /// precedence as the complete state used by durable account persistence.
    fn from_receive_fields(state: &ClientLocalState, overlay: &MlsReceiveOverlay) -> Self {
        let mut cache = Self::from_state(state);
        cache.apply_receive_overlay(overlay);
        cache
    }

    fn apply_receive_overlay(&mut self, overlay: &MlsReceiveOverlay) {
        for (key, checkpoint) in &overlay.snapshots {
            self.mls_local_checkpoints
                .insert(key.clone(), checkpoint.clone());
        }
        for (realm, entries) in &overlay.plaintexts {
            self.decrypted_plaintext
                .entry(realm.clone())
                .or_default()
                .extend(entries.clone());
        }
        for (realm, entries) in &overlay.encrypted_originals {
            self.encrypted_originals
                .entry(realm.clone())
                .or_default()
                .extend(entries.clone());
        }
        self.authenticated_identity_links
            .extend(overlay.identity_links.clone());
    }

    fn is_empty(&self) -> bool {
        self.mls_local_checkpoints.is_empty()
            && self.private_plaintext.is_empty()
            && self.decrypted_plaintext.is_empty()
            && self.encrypted_originals.is_empty()
            && self.authenticated_identity_links.is_empty()
            && self.composer_drafts.is_empty()
    }

    fn plaintext_usage(&self) -> E2eePlaintextCacheUsage {
        let mut usage = E2eePlaintextCacheUsage::default();
        for (realm_id, strands) in &self.private_plaintext {
            let realm = usage.realms.entry(realm_id.clone()).or_default();
            for fields in strands.values() {
                realm.authored_entries += fields.len();
                realm.plaintext_bytes += fields.values().map(|value| value.len()).sum::<usize>();
            }
        }
        for (realm_id, entries) in &self.decrypted_plaintext {
            let realm = usage.realms.entry(realm_id.clone()).or_default();
            realm.received_entries += entries.len();
            realm.plaintext_bytes += entries.values().map(|value| value.len()).sum::<usize>();
        }
        for realms in self.composer_drafts.values() {
            for (realm_id, strands) in realms {
                let realm = usage.realms.entry(realm_id.clone()).or_default();
                realm.authored_entries +=
                    strands.values().filter(|draft| !draft.is_empty()).count();
                realm.plaintext_bytes += strands.values().map(String::len).sum::<usize>();
            }
        }
        for realm in usage.realms.values() {
            usage.plaintext_bytes += realm.plaintext_bytes;
            usage.authored_entries += realm.authored_entries;
            usage.received_entries += realm.received_entries;
        }
        usage
    }

    fn merge_into(
        self,
        state: &mut ClientLocalState,
        live_receive_snapshot_keys: &BTreeSet<String>,
        recovery_snapshot_keys: &BTreeSet<String>,
    ) -> bool {
        let mut changed = false;
        for (realm_id, snapshot) in self.mls_local_checkpoints {
            match state.mls_local_checkpoints.entry(realm_id.clone()) {
                imbl::ordmap::Entry::Vacant(entry) => {
                    entry.insert(snapshot);
                    changed = true;
                }
                imbl::ordmap::Entry::Occupied(mut entry) => {
                    let current = entry.get();
                    let keep_live = live_receive_snapshot_keys.contains(&realm_id);
                    let secure_checkpoint_is_authoritative =
                        recovery_snapshot_keys.contains(&realm_id);
                    // The secure cache may still hold an earlier creator
                    // attempt at the same epoch. Never replace an accepted
                    // private checkpoint with unbound or differently bound
                    // bytes merely because its epoch matches.
                    let accepted_checkpoint_conflicts = current.epoch == snapshot.epoch
                        && current.group_state_event_id.is_some()
                        && (current.group_id != snapshot.group_id
                            || current.group_state_event_id != snapshot.group_state_event_id);
                    if !keep_live
                        && !accepted_checkpoint_conflicts
                        && (secure_checkpoint_is_authoritative || snapshot.epoch >= current.epoch)
                        && snapshot != *current
                    {
                        entry.insert(snapshot);
                        changed = true;
                    }
                }
            }
        }
        for (realm_id, strands) in self.private_plaintext {
            let local_strands = state.mls_private_plaintext.entry(realm_id).or_default();
            for (strand_id, fields) in strands {
                let local_fields = local_strands.entry(strand_id).or_default();
                for (field_path, plaintext) in fields {
                    if plaintext.is_empty() {
                        continue;
                    }
                    local_fields.entry(field_path).or_insert_with(|| {
                        changed = true;
                        plaintext
                    });
                }
            }
        }
        for (realm_id, entries) in self.decrypted_plaintext {
            let local_entries = state.mls_decrypted_plaintext.entry(realm_id).or_default();
            for (payload_digest, plaintext) in entries {
                if plaintext.is_empty() {
                    continue;
                }
                local_entries.entry(payload_digest).or_insert_with(|| {
                    changed = true;
                    plaintext
                });
            }
        }
        for (realm, entries) in self.encrypted_originals {
            let local = state.encrypted_originals.entry(realm).or_default();
            for (id, original) in entries {
                local.entry(id).or_insert_with(|| {
                    changed = true;
                    original
                });
            }
        }
        for (device, realms) in self.composer_drafts {
            for (realm, strands) in realms {
                let current = state
                    .composer_drafts
                    .entry(device.clone())
                    .or_default()
                    .entry(realm)
                    .or_default();
                for (strand, draft) in strands {
                    current.entry(strand).or_insert_with(|| {
                        changed = true;
                        draft
                    });
                }
            }
        }
        for (key, identity_link) in self.authenticated_identity_links {
            state
                .authenticated_identity_links
                .entry(key)
                .or_insert_with(|| {
                    changed = true;
                    identity_link
                });
        }
        changed
    }
}

mod capture_e2ee_cache_write_intent;
mod e2ee_plaintext_cache_usage;

#[cfg(any(test, target_arch = "wasm32"))]
type CachePersistReply = tokio::sync::oneshot::Sender<Result<(), String>>;

struct CacheClearRecovery {
    key: String,
    #[cfg(any(test, target_arch = "wasm32"))]
    cleared_json: String,
    backup: E2eePlaintextCacheV1,
    lifecycle_epoch: Arc<()>,
    registry: Arc<Mutex<CacheClearFences>>,
    clear_id: String,
    fence: Option<Arc<CacheClearFence>>,
}

impl CacheClearRecovery {
    #[cfg(any(test, target_arch = "wasm32"))]
    fn recovery_provenance(&self) -> CacheCaptureProvenance {
        let registry = self.registry.lock().unwrap_or_else(|p| p.into_inner());
        CacheCaptureProvenance {
            key: self.key.clone(),
            registry: self.registry.clone(),
            lifecycle_epoch: self.lifecycle_epoch.clone(),
            generation: registry
                .generations
                .get(&self.key)
                .copied()
                .unwrap_or_default(),
            pending_clear: Some(self.clear_id.clone()),
            // Synthetic recovery is not an authored capture. It still obeys
            // key/epoch/generation validation, but has no supersession order.
            sequence: 0,
        }
    }
    fn publish(&self) {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !Arc::ptr_eq(&registry.lifecycle_epoch, &self.lifecycle_epoch) {
            return;
        }
        registry.recoveries.insert(
            self.clear_id.clone(),
            CacheRecoveryRecord {
                key: self.key.clone(),
                lifecycle_epoch: self.lifecycle_epoch.clone(),
                backup: self.backup.clone(),
                fence: self.fence.clone(),
            },
        );
        if let Some(lease) = registry.active.get_mut(&self.clear_id) {
            lease.recovering = true;
        }
    }

    fn release_recovery_lease(&self) {
        let lease = {
            let mut registry = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            registry
                .recoveries
                .get_mut(&self.clear_id)
                .and_then(|record| record.fence.take())
        };
        drop(lease);
    }
    fn current(&self, key: &str) -> bool {
        self.key == key
            && Arc::ptr_eq(
                &self
                    .registry
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .lifecycle_epoch,
                &self.lifecycle_epoch,
            )
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn reconcile(&self, json: &Option<String>) -> Result<Option<String>, String> {
        // A later draft or an explicit empty-string tombstone wins. Restore
        // only fields removed by the failed clear, never MLS checkpoints.
        let mut cache: E2eePlaintextCacheV1 = match json {
            Some(json) => serde_json::from_str(json).map_err(|error| error.to_string())?,
            None => E2eePlaintextCacheV1::default(),
        };
        cache.fill_missing_from(&self.backup);
        serde_json::to_string(&cache)
            .map(Some)
            .map_err(|error| error.to_string())
    }
}

impl CacheCaptureProvenance {
    fn committed(&self, key: &str, json: &Option<String>) {
        let Ok(current) = json
            .as_ref()
            .map(|json| serde_json::from_str::<E2eePlaintextCacheV1>(json))
            .transpose()
        else {
            return;
        };
        let current = current.unwrap_or_default();
        let leases = {
            let mut registry = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.key != key || !Arc::ptr_eq(&registry.lifecycle_epoch, &self.lifecycle_epoch) {
                return;
            }
            registry
                .recoveries
                .values_mut()
                .filter(|record| {
                    record.key == key && Arc::ptr_eq(&record.lifecycle_epoch, &self.lifecycle_epoch)
                })
                .filter_map(|record| {
                    // Keep only surviving original fields, with their latest
                    // committed values. An unseen clone must not restore a
                    // field that a later normal mutation durably removed.
                    record.backup.retain_committed_fields(&current);
                    record.fence.take()
                })
                .collect::<Vec<_>>()
        };
        drop(leases);
    }
    fn reconcile(&self, key: &str, json: &Option<String>) -> Result<Option<String>, String> {
        let registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.key != key
            || !Arc::ptr_eq(&registry.lifecycle_epoch, &self.lifecycle_epoch)
            || registry.generations.get(key).copied().unwrap_or_default() != self.generation
        {
            return Err("secure-cache snapshot was captured before a clear or lifecycle change; capture current state again".into());
        }
        let Some(record) = self
            .pending_clear
            .as_ref()
            .and_then(|id| registry.recoveries.get(id))
        else {
            return Ok(json.clone());
        };
        if record.key != key || !Arc::ptr_eq(&record.lifecycle_epoch, &self.lifecycle_epoch) {
            return Ok(json.clone());
        }
        let mut cache: E2eePlaintextCacheV1 = json
            .as_ref()
            .map(|json| serde_json::from_str(json))
            .transpose()
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        cache.fill_missing_from(&record.backup);
        serde_json::to_string(&cache)
            .map(Some)
            .map_err(|error| error.to_string())
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
#[derive(Default)]
struct CachePersistLane {
    active: Option<CachePersistWrite>,
    pending: std::collections::VecDeque<CachePersistWrite>,
    committed: Option<Option<[u8; 32]>>,
    recovery_attempted: bool,
    // Retains the lease only until a recovery really commits. Snapshot repair
    // provenance lives in the account registry, independently of UI scopes.
    recovery: Option<CacheClearRecovery>,
    newest_enqueued_capture: u64,
}

#[cfg(any(test, target_arch = "wasm32"))]
struct CachePersistWrite {
    json: Option<String>,
    replies: Vec<CachePersistReply>,
    clear: Option<CacheClearRecovery>,
    provenance: Option<CacheCaptureProvenance>,
}

#[cfg(any(test, target_arch = "wasm32"))]
#[derive(Default)]
struct CachePersistQueue {
    lanes: BTreeMap<String, CachePersistLane>,
}

#[cfg(any(test, target_arch = "wasm32"))]
impl CachePersistQueue {
    fn digest(json: &Option<String>) -> Option<[u8; 32]> {
        use sha2::{Digest as _, Sha256};
        json.as_ref()
            .map(|json| Sha256::digest(json.as_bytes()).into())
    }

    /// Coalesce only background tail writes. Captured writes retain their
    /// authored fields and provenance; failed-clear recovery may fill missing
    /// old fields before activation. A newer capture never satisfies an older
    /// waiter, and stale provenance is rejected instead of reporting success.
    #[cfg(test)]
    fn enqueue(
        &mut self,
        key: String,
        json: Option<String>,
        reply: Option<CachePersistReply>,
        durable_matches: bool,
    ) -> bool {
        self.enqueue_captured(key, json, reply, durable_matches, None)
    }

    fn enqueue_captured(
        &mut self,
        key: String,
        json: Option<String>,
        reply: Option<CachePersistReply>,
        durable_matches: bool,
        provenance: Option<CacheCaptureProvenance>,
    ) -> bool {
        let lane = self.lanes.entry(key).or_default();
        if let Some(provenance) = &provenance {
            if provenance.sequence != 0 && provenance.sequence < lane.newest_enqueued_capture {
                if let Some(reply) = reply {
                    let _ = reply.send(Err(
                        "secure-cache snapshot was superseded by a newer capture".into(),
                    ));
                }
                return false;
            }
            lane.newest_enqueued_capture = lane.newest_enqueued_capture.max(provenance.sequence);
            if lane
                .pending
                .back()
                .is_some_and(|tail| tail.replies.is_empty() && tail.clear.is_none())
            {
                lane.pending.pop_back();
            }
        }
        if lane.active.is_none()
            && lane.pending.is_empty()
            && lane.committed == Some(Self::digest(&json))
            && durable_matches
            && lane.recovery.is_none()
            && provenance.is_none()
        {
            if let Some(reply) = reply {
                let _ = reply.send(Ok(()));
            }
            return false;
        }
        if provenance.is_none()
            && let Some(tail) = lane.pending.back_mut()
        {
            if tail.json == json {
                tail.replies.extend(reply);
                return false;
            }
            if tail.replies.is_empty() {
                lane.pending.pop_back();
            }
        } else if provenance.is_none()
            && let Some(active) = &mut lane.active
            && active.json == json
        {
            active.replies.extend(reply);
            return false;
        }
        let start = lane.active.is_none() && lane.pending.is_empty();
        lane.pending.push_back(CachePersistWrite {
            json,
            replies: reply.into_iter().collect(),
            clear: None,
            provenance,
        });
        start
    }

    fn enqueue_clear(
        &mut self,
        key: String,
        json: Option<String>,
        clear: CacheClearRecovery,
        reply: CachePersistReply,
    ) -> bool {
        let lane = self.lanes.entry(key).or_default();
        let start = lane.active.is_none() && lane.pending.is_empty();
        // Never coalesce a clear with an ordinary identical snapshot: its
        // failure owns a distinct recovery transaction and scope backup.
        lane.pending.push_back(CachePersistWrite {
            json,
            replies: vec![reply],
            clear: Some(clear),
            provenance: None,
        });
        start
    }

    fn take_next(&mut self, key: &str) -> Option<Option<String>> {
        let lane = self.lanes.get_mut(key)?;
        assert!(lane.active.is_none());
        loop {
            let mut next = if let Some(next) = lane.pending.pop_front() {
                next
            } else if !lane.recovery_attempted {
                let Some(clear) = lane.recovery.as_ref().filter(|clear| clear.current(key)) else {
                    lane.recovery = None;
                    break;
                };
                lane.recovery_attempted = true;
                CachePersistWrite {
                    json: Some(clear.cleared_json.clone()),
                    replies: Vec::new(),
                    clear: None,
                    provenance: Some(clear.recovery_provenance()),
                }
            } else {
                break;
            };
            if next.clear.is_some()
                || lane
                    .recovery
                    .as_ref()
                    .is_some_and(|clear| !clear.current(key))
            {
                lane.recovery = None;
            }
            if let Some(provenance) = &next.provenance {
                // Admission rejects a late older capture. Once admitted, each
                // authored snapshot keeps its FIFO position and exact receipt,
                // even while a held clear lets newer background captures queue.
                match provenance.reconcile(key, &next.json) {
                    Ok(json) => next.json = json,
                    Err(error) => {
                        for reply in next.replies {
                            let _ = reply.send(Err(error.clone()));
                        }
                        continue;
                    }
                }
            }
            lane.active = Some(next);
            break;
        }
        lane.active.as_ref().map(|write| write.json.clone())
    }

    fn complete(&mut self, key: &str, result: Result<(), String>) {
        let Some((write, lane)) = self
            .lanes
            .get_mut(key)
            .and_then(|lane| Some((lane.active.take()?, lane)))
        else {
            tracing::error!("cache write completion without an active write");
            return;
        };
        // A failed write invalidates the byte shortcut. The next publication
        // must retry rather than claiming the previous cache entry is durable.
        lane.committed = if result.is_ok() {
            Some(Self::digest(&write.json))
        } else {
            None
        };
        if result.is_err()
            && let Some(clear) = write.clear
        {
            if clear.current(key) {
                clear.publish();
                lane.recovery = Some(clear);
                lane.recovery_attempted = false;
            }
        } else if result.is_ok()
            && let Some(clear) = &mut lane.recovery
        {
            clear.release_recovery_lease();
            clear.fence.take();
            lane.recovery = None;
        }
        if result.is_ok()
            && let Some(provenance) = &write.provenance
        {
            provenance.committed(key, &write.json);
        }
        for reply in write.replies {
            let _ = reply.send(result.clone());
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn browser_storage_estimate() -> anyhow::Result<Option<BrowserStorageEstimate>> {
    use js_sys::Reflect;
    use wasm_bindgen::JsValue;
    use wasm_bindgen_futures::JsFuture;

    let window = web_sys::window().context("browser window is unavailable")?;
    let promise = window
        .navigator()
        .storage()
        .estimate()
        .map_err(|error| anyhow::anyhow!("browser storage estimate failed: {error:?}"))?;
    let estimate = JsFuture::from(promise)
        .await
        .map_err(|error| anyhow::anyhow!("browser storage estimate rejected: {error:?}"))?;
    let read_bytes = |field: &str| -> anyhow::Result<u64> {
        let value = Reflect::get(&estimate, &JsValue::from_str(field))
            .map_err(|error| anyhow::anyhow!("browser storage {field} read failed: {error:?}"))?
            .as_f64()
            .with_context(|| format!("browser storage {field} is missing"))?;
        anyhow::ensure!(
            value.is_finite() && value >= 0.0,
            "browser storage {field} is invalid"
        );
        Ok(value as u64)
    };
    Ok(Some(BrowserStorageEstimate {
        usage_bytes: read_bytes("usage")?,
        quota_bytes: read_bytes("quota")?,
    }))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn browser_storage_estimate() -> anyhow::Result<Option<BrowserStorageEstimate>> {
    Ok(None)
}

#[cfg(target_arch = "wasm32")]
mod cache_persist_driver {
    use std::sync::{Mutex, OnceLock};

    use anyhow::Context as _;

    use super::CachePersistQueue;

    fn queue() -> &'static Mutex<CachePersistQueue> {
        static QUEUE: OnceLock<Mutex<CachePersistQueue>> = OnceLock::new();
        QUEUE.get_or_init(|| Mutex::new(CachePersistQueue::default()))
    }

    fn enqueue_captured(
        key: String,
        json: Option<String>,
        reply: Option<super::CachePersistReply>,
        provenance: Option<super::CacheCaptureProvenance>,
    ) {
        let store = crate::secure_key_store::default_secure_key_store("inkson");
        let durable_matches = store.get_secret(&key).ok().as_ref() == Some(&json);
        schedule(key, |queue, key| {
            queue.enqueue_captured(key, json, reply, durable_matches, provenance)
        });
    }

    fn schedule(key: String, enqueue: impl FnOnce(&mut CachePersistQueue, String) -> bool) {
        let next = {
            let mut queue = queue()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !enqueue(&mut queue, key.clone()) {
                return;
            }
            queue.take_next(&key)
        };
        if let Some(next) = next {
            wasm_bindgen_futures::spawn_local(drain(key, next));
        }
    }

    pub(super) fn enqueue_captured_background(write: super::CapturedE2eeCacheWrite) {
        enqueue_captured(write.key, write.json, None, Some(write.provenance));
    }

    pub(super) fn enqueue_clear_exact(
        key: String,
        json: Option<String>,
        clear: super::CacheClearRecovery,
    ) -> tokio::sync::oneshot::Receiver<Result<(), String>> {
        let (reply, wait) = tokio::sync::oneshot::channel();
        schedule(key, |queue, key| {
            queue.enqueue_clear(key, json, clear, reply)
        });
        wait
    }

    pub(super) async fn persist_captured(
        write: super::CapturedE2eeCacheWrite,
    ) -> anyhow::Result<()> {
        let (reply, wait) = tokio::sync::oneshot::channel();
        enqueue_captured(write.key, write.json, Some(reply), Some(write.provenance));
        wait.await
            .context("E2EE cache durable writer stopped")?
            .map_err(anyhow::Error::msg)
    }

    #[cfg(test)]
    pub(super) fn enqueue_exact(
        key: String,
        json: Option<String>,
    ) -> tokio::sync::oneshot::Receiver<Result<(), String>> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        enqueue_captured(key, json, Some(sender), None);
        receiver
    }

    #[cfg(test)]
    pub(super) async fn persist_exact(key: String, json: Option<String>) -> anyhow::Result<()> {
        let receiver = enqueue_exact(key, json);
        receiver
            .await
            .context("E2EE cache durable writer stopped")?
            .map_err(|error| anyhow::anyhow!(error))
    }

    async fn drain(key: String, mut json: Option<String>) {
        loop {
            let store = crate::secure_key_store::default_secure_key_store("inkson");
            let result = match &json {
                Some(json) => store.store_secret_durable(&key, json).await,
                None => store.delete_secret_durable(&key).await,
            }
            .map_err(|error| error.to_string());
            if let Err(error) = &result {
                tracing::warn!(%error, "E2EE plaintext cache durable IndexedDB persist failed");
            }
            let next = {
                let mut queue = queue()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                queue.complete(&key, result);
                queue.take_next(&key)
            };
            let Some(next) = next else { return };
            json = next;
        }
    }
}

#[cfg(test)]
mod cache_persist_tests;
