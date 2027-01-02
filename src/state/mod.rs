use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
#[cfg(not(target_arch = "wasm32"))]
use std::{
    fs,
    path::{Path, PathBuf},
};

use arkret_canonical::Timestamp;
use chime::PushRegistrationState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::notification_rules::WatchLevel;

/// Small profile-selection index. Account cursors and records live in the
/// encrypted transaction store, independently of this public control index.
#[cfg(target_arch = "wasm32")]
const LOCAL_STATE_STORAGE_KEY: &str = "inkson.local_state.v1";

/// Reserved namespace for the pre-login (signed-out) account entry. Local state
/// exists before any DID is known — drafts, UI scratch, the boot-time device
/// material the secure store mirrors — and must survive a reload. The root
/// index retains the last-selected account independently from `pending_login`;
/// while a transaction is pending this namespace takes precedence without
/// erasing that account pointer. It is not a real account and never appears in
/// `known_profiles`.
const ANONYMOUS_ACCOUNT_NAMESPACE: &str = "anonymous";

/// Canonical physical namespace for an accepted account authority pair.
fn account_storage_scope(authority: &arkret_sdk::AccountId) -> anyhow::Result<String> {
    crate::identity::active_account::authority_namespace(authority)
}

/// Retain a bounded local audit window. Entries are independent records;
/// the cap also bounds explicit callers requesting the complete audit view.
const RAW_OPERATIONS_MAX: usize = 512;
const TO_DEVICE_INBOX_MAX: usize = 512;
const TO_DEVICE_RECEIPTS_MAX: usize = 4096;

/// Runtime-only lookup cache for the actor side of the holder-private
/// blocklist. The durable list remains the source of truth; this cache is
/// discarded whenever its accepted Account Data revision changes (and on any
/// local edit before that edit obtains a revision).
#[derive(Debug, Default)]
struct BlocklistProjectionCache {
    revision: Option<u64>,
    by_actor: BTreeMap<
        String,
        Vec<arkret_models_collaboration::objects::productivity::AccountBlocklistEntry>,
    >,
}

const BLOCKLIST_PROJECTION_CACHE_MAX_ACTORS: usize = 256;

type ProductCurrentDemand = (
    arkret_sdk::AccountId,
    String,
    Vec<arkret_sdk::StrandId>,
    Vec<arkret_wire::CurrentSelector>,
);

// Structural split: client-state data types (RawOperationRecord,
// ClientLocalState, MlsReceiveOverlay, the persisted-record structs, ...)
// moved out of this file into `types` (move only). The glob re-export keeps
// the `crate::state::*` public paths and the `impl LocalStateStore` /
// tests `use super::*` resolution unchanged.
mod types;
pub use types::*;

mod mls_sidecar;

pub(crate) mod archived_identity_link;
#[cfg(test)]
mod identity_links;

mod agent_evidence;
mod direct_conversation;
mod mls_governance;
mod poll_commits;
mod sidecar_commits;
pub(crate) use direct_conversation::DirectMessageContext;
pub(crate) mod current_index;
pub(crate) mod realm_membership;
pub(crate) use current_index::CurrentIndex;
#[cfg(target_arch = "wasm32")]
pub(crate) use current_index::CurrentIndexLocation;

mod e2ee_secure_cache;
#[cfg(test)]
mod projection_read_tests;
#[cfg(test)]
pub(crate) use projection_read_tests::install_private_cut;

#[cfg(test)]
thread_local! {
    static FULL_STATE_READ_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
pub(crate) use account_store::run_browser_account_record_corruption_contract;
pub(crate) use e2ee_secure_cache::{
    BrowserStorageEstimate, E2eeCacheWriteIntent, E2eePlaintextCacheClearScope,
    browser_storage_estimate,
};
pub mod account_items;
use account_items::MapExt as _;
mod account_persist;
mod account_store;
#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
pub(crate) use account_store::run_browser_account_persist_fault_contract;
pub(crate) use account_store::{
    CommittedAccountRead, notify_current_change, subscribe_committed_account_changes,
    subscribe_current_changes,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountCommitState {
    Ready,
    Pending,
    Unavailable,
}

impl AccountCommitState {
    fn for_generation(current: u64, durable: u64, pending: Option<u64>) -> Self {
        if durable == current {
            Self::Ready
        } else if durable < current && pending == Some(current) {
            Self::Pending
        } else {
            Self::Unavailable
        }
    }
}

#[test]
fn only_an_outstanding_write_for_the_current_generation_is_pending() {
    use AccountCommitState::*;
    assert_eq!(AccountCommitState::for_generation(7, 6, Some(7)), Pending);
    assert_eq!(AccountCommitState::for_generation(7, 7, None), Ready);
    assert_eq!(AccountCommitState::for_generation(7, 6, None), Unavailable);
    assert_eq!(
        AccountCommitState::for_generation(7, 6, Some(8)),
        Unavailable
    );
    assert_eq!(
        AccountCommitState::for_generation(7, 8, Some(7)),
        Unavailable
    );
}

mod move_tracking;
mod removal_observation;
pub(crate) use removal_observation::RemovalObservation;

// Storage / path / at-rest-crypto utility free functions moved out
// of this file into `storage_util` (move only). The glob re-export keeps the
// parent `impl LocalStateStore` call sites and `local_state_tests.rs`
// `use super::*` resolution unchanged.
mod storage_util;
pub(crate) use storage_util::*;

// Structural split: the giant `impl LocalStateStore` was carved by theme
// into sibling child modules. Each holds one `impl LocalStateStore` block
// (an inherent impl may span files) and opens with `use super::*;` so it
// sees this module's items (private parent items are visible to child
// modules, so no visibility widening is needed).
mod demand_sync;
pub(crate) use demand_sync::RealmListReadFence;
mod identity_session;
pub(crate) mod invite_credentials;
mod member_identity;
mod notifications_cursors;
mod realm_tree_snapshot;
mod redaction;
mod remarks_blocklist;
pub(crate) use remarks_blocklist::BlocklistCatchup;
use remarks_blocklist::BlocklistSyncState;
mod scope;
mod to_device_raw;
pub use to_device_raw::RecipientJournalError;

#[derive(Clone, Debug, PartialEq)]
enum LocalProjectionCommand {
    AppendRawOperation {
        operation_id: String,
        realm_id: Option<String>,
        payload: Value,
    },
}

#[derive(Debug)]
pub struct LocalStateStore {
    /// Account-local read-your-writes view. Persistent collections make a
    /// snapshot clone independent of the number of loaded Realms or members.
    /// The durable backend owns the committed cut; a stale writer must pass
    /// its exact root CAS before any record or cursor becomes durable.
    ///
    /// NOTE: the root index is deliberately NOT a struct field. `LocalStateStore`
    /// is `#[derive(Clone)]` and held in a widely-cloned `Signal<_>`; a cached
    /// `root` field would diverge per clone (one clone adopting an account while
    /// a stale clone's later flush rewrites the index back), which is exactly the
    /// "login leaves active_profile_id = null / pending_login uncleared" race. Instead
    /// the root index is the small localStorage/root-file blob itself — read
    /// through [`Self::read_root`] and updated atomically through
    /// [`Self::mutate_root`] so every clone observes one shared source of truth.
    removal_observers: removal_observation::RemovalObservers,
    pub(crate) call_leases: Arc<Mutex<garth::call_media_lease::MediaLeases>>,
    cached: ClientLocalState,
    account_checkpoints: Mutex<imbl::OrdMap<String, Arc<account_store::CachedCheckpoint>>>,
    #[cfg(not(target_arch = "wasm32"))]
    account_backend: Mutex<Option<current_index::platform::Backend>>,
    /// Principal storage scope bound to `cached`. The root index is shared by every
    /// store instance, while `cached` is instance-local; without this fence a
    /// store loaded for Alice can observe Bob becoming active and flush Alice's
    /// snapshot into Bob's entry. `None` means this instance has not hydrated a
    /// namespace yet.
    cached_account_key: Option<String>,
    /// Process-only fence for rebuilding the non-serialized private Contact
    /// projection once per hydrated Account. Never persisted or sent on wire.
    contact_remarks_restored_for: Option<arkret_sdk::AccountId>,
    /// Account-scoped repair notice. Never persist rejected plaintext.
    pub(crate) dnd_repair_for: Option<arkret_sdk::AccountId>,
    pub(crate) read_cursor_refresh_requested: bool,
    /// Ephemeral UI demand, not a second current-state or head cache.
    product_current_demand: Arc<Mutex<Option<ProductCurrentDemand>>>,
    /// Bounded in-memory product view of the selected Realm's typed current
    /// results, read page by page from the durable [`CurrentIndex`]. It is
    /// never persisted: the index owns durable current state, and the account
    /// blob carries no copy of it.
    current_view: Arc<Mutex<Option<CurrentProductView>>>,
    realm_security_view: Arc<Mutex<Option<RealmSecurityView>>>,
    /// Non-portable public epoch proofs, fenced by their live source session.
    pub(crate) historical_content_rosters: crate::mls::historical_content::HistoricalContentRosters,
    /// Perf: whether `cached` has been reconciled with the persistence layer at
    /// least once. Before this flag existed, an empty/default account (where
    /// `cached == ClientLocalState::default()`) re-read the backing store (disk
    /// on native, localStorage on wasm) AND did a full-state `!= default`
    /// comparison on EVERY `load()` / mutation. Once loaded, `cached` is the
    /// authoritative single-process source of truth, so we skip both.
    loaded: AtomicBool,
    /// Perf (P0 sync-apply / notifications bulk): when `> 0`, [`Self::flush`]
    /// defers the (potentially synchronous, blocking) persist and only records
    /// that a write is pending. A batch guard performs exactly one flush when
    /// the outermost batch closes. This collapses the dozens of full-state
    /// serializations a single sync/bulk mutation used to trigger into one.
    flush_suspended: u32,
    /// Set by [`Self::flush`] while suspended; consumed by the batch guard so
    /// it only persists when at least one mutation actually requested a flush.
    flush_pending: AtomicBool,
    /// Shared persistence-health latch. `None` = healthy;
    /// `Some(message)` records the last persist/read failure (atomic write
    /// failed, localStorage quota exceeded, or a corrupt backing store was
    /// found on boot). Shared via `Arc<Mutex<_>>` so every `Clone` of the store
    /// (`SharedStateStore` wraps `LocalStateStore` across views) observes the same
    /// latch, letting the UI surface "your changes aren't being saved"
    /// instead of silently diverging from disk. Must be thread-safe because the
    /// store is shared with key-storage and UI workers (`KeyStore: Send + Sync`).
    persist_health: Arc<Mutex<Option<String>>>,
    corrupt_account_scopes: Arc<Mutex<std::collections::BTreeSet<String>>>,
    /// Shared receive-chain write-back overlay (see
    /// [`MlsReceiveOverlay`]). Shared across clones like `persist_health` so
    /// a decrypt recorded through any handle is visible to every reader.
    mls_receive_overlay: Arc<Mutex<MlsReceiveOverlay>>,
    #[cfg(test)]
    pub(crate) test_checkpoint_secret: String,
    pub(crate) live_read: std::sync::Arc<crate::realm_events_engine::LiveRead>,
    // Reuse only the authenticated prefix admitted by this live account session.
    // Never serialize these capabilities or recreate them from stored cursor bytes.
    pub(crate) sidecar_history_wakeup: tokio::sync::watch::Sender<()>,
    sidecar_replicas: sidecar_commits::LivePrivateReplicas,
    /// Process-only hydration fences for in-flight secure-cache clears.
    /// Shared by clones and bound to the exact account cache key.
    e2ee_cache_clears: Arc<Mutex<e2ee_secure_cache::CacheClearFences>>,
    /// Per-clone reconciliation already absorbed into this live cache.
    e2ee_cache_reconciliations_seen: imbl::OrdSet<String>,
    e2ee_cache_clear_generations_seen: imbl::OrdMap<String, u64>,
    /// Serialization lock for the MLS "decrypt → state
    /// write-back" critical section. Multiple views (chat / kanban) can
    /// trigger decrypt-on-read for the same realm; holding this
    /// for the whole restore→decrypt→export→persist sequence guarantees the
    /// receive chain only ever advances from the latest persisted snapshot
    /// (never replays the ratchet from a stale clone of it). Distinct from
    /// the overlay data mutex so the short data-access sections never nest
    /// inside it in both orders (no deadlock).
    mls_decrypt_serial: Arc<Mutex<()>>,
    /// Runtime-only unified Sidecar projection. Its inputs come exclusively
    /// from decrypted Account Data and deterministic accepted private-history
    /// folds; persisted caches remain rebuildable accelerators.
    sidecar_projection_fold: account_items::Shared<crate::sidecar::SidecarProjectionFold>,
    blocklist_projection_cache: Mutex<BlocklistProjectionCache>,
    blocklist_sync: Arc<Mutex<BlocklistSyncState>>,
    pending_projection_commands:
        account_items::Shared<std::collections::VecDeque<LocalProjectionCommand>>,
    #[cfg(not(target_arch = "wasm32"))]
    path: PathBuf,
}

/// The typed current results of one Realm as the product reads them, taken
/// from the durable index for the account namespace that installed them.
#[derive(Clone, Debug)]
pub(crate) struct CurrentProductView {
    /// Matching read grants and display rows while a newer cut is being flushed.
    /// Never used to authorize writes or to assert a new durable stream head.
    display_generation: Option<u64>,
    read_grants: Option<Arc<current_index::search::MemberReadGrantCut>>,
    /// The account namespace of the store that installed the view; a clone
    /// hydrated for another account never reads it.
    account_key: Option<String>,
    /// Committed account generation from which this in-memory view was read.
    generation: u64,
    view: crate::current_projection::RealmCurrentView,
    required_ready: bool,
}

#[derive(Clone, Debug)]
struct RealmSecurityView {
    account_key: String,
    generation: u64,
    states: std::collections::BTreeMap<String, Option<bool>>,
}

impl Clone for LocalStateStore {
    #[cfg_attr(
        not(test),
        expect(
            clippy::unwrap_used,
            reason = "Clone cannot report a poisoned account-cache invariant; never reuse partial authority state."
        )
    )]
    fn clone(&self) -> Self {
        Self {
            removal_observers: self.removal_observers.clone(),
            call_leases: self.call_leases.clone(),
            cached: self.cached.clone(),
            account_checkpoints: Mutex::new(self.account_checkpoints.lock().unwrap().clone()),
            #[cfg(not(target_arch = "wasm32"))]
            account_backend: Mutex::new(self.account_backend.lock().unwrap().clone()),
            cached_account_key: self.cached_account_key.clone(),
            contact_remarks_restored_for: self.contact_remarks_restored_for.clone(),
            dnd_repair_for: self.dnd_repair_for.clone(),
            read_cursor_refresh_requested: self.read_cursor_refresh_requested,
            product_current_demand: Arc::clone(&self.product_current_demand),
            current_view: Arc::clone(&self.current_view),
            realm_security_view: Arc::clone(&self.realm_security_view),
            historical_content_rosters: self.historical_content_rosters.clone(),
            loaded: AtomicBool::new(self.loaded.load(Ordering::Acquire)),
            flush_suspended: self.flush_suspended,
            flush_pending: AtomicBool::new(self.flush_pending.load(Ordering::Acquire)),
            persist_health: Arc::clone(&self.persist_health),
            corrupt_account_scopes: Arc::clone(&self.corrupt_account_scopes),
            mls_receive_overlay: Arc::clone(&self.mls_receive_overlay),
            #[cfg(test)]
            test_checkpoint_secret: self.test_checkpoint_secret.clone(),
            live_read: self.live_read.clone(),
            sidecar_history_wakeup: self.sidecar_history_wakeup.clone(),
            sidecar_replicas: self.sidecar_replicas.clone(),
            e2ee_cache_clears: Arc::clone(&self.e2ee_cache_clears),
            e2ee_cache_reconciliations_seen: self.e2ee_cache_reconciliations_seen.clone(),
            e2ee_cache_clear_generations_seen: self.e2ee_cache_clear_generations_seen.clone(),
            mls_decrypt_serial: Arc::clone(&self.mls_decrypt_serial),
            sidecar_projection_fold: self.sidecar_projection_fold.clone(),
            // A clone may hold a different unaccepted local edit. Never share
            // or copy an acceleration cache across that state boundary.
            blocklist_projection_cache: Mutex::new(BlocklistProjectionCache::default()),
            blocklist_sync: Arc::clone(&self.blocklist_sync),
            pending_projection_commands: self.pending_projection_commands.clone(),
            #[cfg(not(target_arch = "wasm32"))]
            path: self.path.clone(),
        }
    }
}

pub(crate) struct LocalStatePersistBarrier {
    inner: account_store::Barrier,
    persist_health: Arc<Mutex<Option<String>>>,
}

pub(crate) struct SignalSequenceStoreContext {
    pub namespace: String,
    #[cfg(not(target_arch = "wasm32"))]
    pub path: PathBuf,
}

impl LocalStatePersistBarrier {
    pub(crate) async fn wait(self) -> anyhow::Result<()> {
        let result = self.inner.wait().await;
        let mut health = self
            .persist_health
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match &result {
            Ok(()) => {
                health.take();
            }
            Err(error) => {
                *health = Some(error.to_string());
            }
        }
        result
    }
}

impl Default for LocalStateStore {
    fn default() -> Self {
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
            #[cfg(not(target_arch = "wasm32"))]
            path: default_state_path(),
        }
    }
}

/// Cache key for one subject's Directory handle evidence in one display
/// context. The subject half is the canonical JCS form of the exact
/// `AccountId`, so the same principal at two Stations can never share an
/// entry.
fn member_handle_cache_key(
    subject_account_id: &arkret_sdk::AccountId,
    realm_id: Option<&str>,
) -> String {
    let realm = realm_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("*");
    format!("{realm}\u{1f}{subject_account_id}")
}

mod read_root;
mod set_device_authoring_authority;
mod timeline_inputs;
pub(crate) use timeline_inputs::TimelineJournals;

#[cfg(test)]
fn e2ee_safe_persist_state(state: &ClientLocalState) -> ClientLocalState {
    e2ee_safe_persist_state_owned(state.clone())
}

fn e2ee_safe_persist_state_owned(stripped: ClientLocalState) -> ClientLocalState {
    e2ee_safe_persist_state_owned_with_policy(stripped, !cfg!(test))
}

#[cfg(test)]
fn e2ee_safe_persist_state_with_policy(
    state: &ClientLocalState,
    strip_credentials: bool,
) -> ClientLocalState {
    e2ee_safe_persist_state_owned_with_policy(state.clone(), strip_credentials)
}

fn e2ee_safe_persist_state_owned_with_policy(
    mut stripped: ClientLocalState,
    strip_credentials: bool,
) -> ClientLocalState {
    // Credentials and private signing material are secure-store-only. Keep
    // them in the live cache, never in cursor/projection/account JSON.
    if strip_credentials {
        stripped.session_grant = None;
    }
    stripped.mls_private_plaintext.clear();
    stripped.mls_decrypted_plaintext.clear();
    stripped.encrypted_originals.clear();
    stripped.authenticated_identity_links.clear();
    stripped.composer_drafts.clear();
    stripped
}

pub mod projection;
pub mod projection_views;
#[cfg(test)]
mod tests;

#[cfg(target_arch = "wasm32")]
impl LocalStateStore {
    pub(crate) fn account_record_scopes_for_boot(&self) -> Vec<String> {
        let mut scopes = vec![ANONYMOUS_ACCOUNT_NAMESPACE.to_owned()];
        scopes.extend(
            self.read_root()
                .known_profiles
                .iter()
                .filter_map(|entry| account_storage_scope(&entry.authority).ok()),
        );
        scopes.sort();
        scopes.dedup();
        scopes
    }
    pub(crate) async fn prepare_account_records(scopes: Vec<String>) -> anyhow::Result<()> {
        if let Some(incarnation) = Self::default()
            .read_root()
            .pending_login
            .and_then(|pending| pending.anonymous_storage_incarnation)
        {
            account_store::browser::resume_reset(&incarnation).await?;
        }
        let active = Self::default().effective_account_key();
        let mut scopes = scopes;
        scopes.extend(account_store::browser::persisted_scopes().await?);
        scopes.sort();
        scopes.dedup();
        let mut active_result = Ok(());
        for scope in scopes {
            if let Err(error) = account_store::browser::hydrate(&scope).await {
                if scope == active {
                    active_result = Err(error);
                } else {
                    tracing::warn!(%error,"inactive account records remain quarantined");
                }
            }
        }
        active_result
    }
    pub(crate) fn account_records_boot_failed(&self, error: &anyhow::Error) {
        match self.corrupt_account_scopes.lock() {
            Ok(mut scopes) => {
                scopes.insert(self.effective_account_key());
            }
            Err(_) => {
                *self.lock_persist_health() = Some(format!(
                    "account record hydration failed; quarantine lock poisoned; durable data retained: {error}"
                ));
                return;
            }
        }
        *self.lock_persist_health() = Some(format!(
            "account record hydration failed; durable data retained: {error}"
        ));
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl LocalStateStore {
    fn persisted_account_records_for_test(&self, scope: &str) -> String {
        account_store::decoded_records_for_test(&self.account_record_backend().unwrap(), scope)
            .unwrap()
    }
}
