//! Demand-loaded current selectors published with the account record transaction.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use arkret_sdk::AccountId;
use arkret_sdk::sync::{AccountSubscribeFrame, RealmDetailBaseline};
use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState};
use serde::{Deserialize, Serialize};

/// A competing local publisher committed while this reader was verifying its cut.
#[derive(Debug, thiserror::Error)]
#[error("current generation changed")]
pub(crate) struct CurrentGenerationChanged;

pub(crate) fn current_stage_error(error: anyhow::Error) -> garth::Error {
    if error.is::<CurrentGenerationChanged>() || error.is::<CurrentCutSuperseded>() {
        garth::Error::AuthorityCutBehind
    } else {
        garth::Error::Protocol(error.to_string())
    }
}
use tokio::sync::{Mutex, OwnedMutexGuard};

#[cfg(not(target_arch = "wasm32"))]
#[path = "current_index/native.rs"]
pub(super) mod platform;

#[cfg(target_arch = "wasm32")]
#[path = "current_index/wasm.rs"]
pub(super) mod platform;
pub(super) mod publication_lock;
pub(crate) mod search;

// The browser regressions of this index are an integration test target, which
// cannot reach a crate-private type; this is their only entry point.
#[cfg(target_arch = "wasm32")]
pub mod wasm_harness;

pub(crate) const CURRENT_PREFIX: &str = "inkson.current.v1/";

/// Holder-private blob parts share the authenticated on-demand KV backend.
/// Their namespace is outside account current stages and the secret-cache scan.
#[derive(Clone)]
pub(crate) struct AttachmentChunkStore {
    backend: platform::Backend,
    prefix: String,
}

impl AttachmentChunkStore {
    pub(crate) async fn open(
        location: CurrentIndexLocation,
        authority: &AccountId,
        device: &arkret_sdk::DeviceId,
        object_id: &str,
    ) -> anyhow::Result<Self> {
        let identity = arkret_sdk::canonical::canonical_sha256(&(authority, device, object_id))?;
        Ok(Self {
            backend: platform::Backend::open(location).await?,
            prefix: format!("{CURRENT_PREFIX}attachment_objects/{identity}/"),
        })
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) async fn for_test(path: std::path::PathBuf) -> anyhow::Result<Self> {
        Ok(Self {
            backend: platform::Backend::open_test(path).await?,
            prefix: format!("{CURRENT_PREFIX}attachment_objects/test/"),
        })
    }

    fn key(&self, kind: &str, index: u32) -> anyhow::Result<String> {
        anyhow::ensure!(
            matches!(kind, "input" | "ciphertext"),
            "invalid attachment part domain"
        );
        Ok(format!("{}{kind}/{index:08x}", self.prefix))
    }

    pub(crate) async fn write_part(
        &self,
        kind: &str,
        index: u32,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            bytes.len() <= arkret_models_crypto::MAX_SEGMENT_SIZE as usize + 16,
            "attachment part exceeds v1 bound"
        );
        let key = self.key(kind, index)?;
        let encoded = arkret_sdk::canonical::base64url_encode(bytes).into_bytes();
        if let Some(existing) = self.backend.get(&key).await? {
            anyhow::ensure!(
                existing == encoded,
                "frozen attachment part cannot be replaced"
            );
            return Ok(());
        }
        self.backend.apply(Vec::new(), vec![(key, encoded)]).await
    }

    pub(crate) async fn read_part(
        &self,
        kind: &str,
        index: u32,
    ) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
        let key = self.key(kind, index)?;
        let encoded = self
            .backend
            .get(&key)
            .await?
            .ok_or_else(|| anyhow::anyhow!("frozen attachment part is missing"))?;
        let encoded = std::str::from_utf8(&encoded)?;
        let bytes = arkret_sdk::canonical::base64url_decode(encoded)?;
        anyhow::ensure!(
            bytes.len() <= arkret_models_crypto::MAX_SEGMENT_SIZE as usize + 16
                && arkret_sdk::canonical::base64url_encode(&bytes) == encoded,
            "attachment part is malformed"
        );
        Ok(zeroize::Zeroizing::new(bytes))
    }

    pub(crate) async fn clear(&self, kind: &str) -> anyhow::Result<()> {
        let prefix = format!("{}{kind}/", self.prefix);
        loop {
            let keys = self.backend.keys(&prefix, None, None, 100).await?;
            if keys.is_empty() {
                return Ok(());
            }
            self.backend.apply(keys, Vec::new()).await?;
        }
    }
}
const PAGE_LIMIT: usize = 100;

/// Index grouping of one typed current selector.
///
/// The wire selector union is closed and already names its domain coordinate;
/// this is only the paging bucket the local index stores rows under, so a
/// product view can read "every member row of this Realm" without scanning
/// every selector. It is host state and never reaches the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum CurrentTarget {
    Realm,
    Policy {
        policy_id: arkret_sdk::PolicyId,
    },
    PolicyAction {
        subject: arkret_wire::PolicyActionSelector,
    },
    Device {
        device_id: arkret_sdk::DeviceId,
    },
    Strand {
        strand_id: arkret_sdk::StrandId,
    },
    Member {
        actor_id: arkret_sdk::ActorId,
    },
    AgentKey {
        agent_id: arkret_sdk::DidCoreId,
        agent_key_id: arkret_wire::AgentKeyId,
    },
    AgentStatus {
        agent_id: arkret_sdk::DidCoreId,
    },
    Event {
        event_id: arkret_sdk::EventId,
    },
    MlsGroup {
        scope_ref: arkret_sdk::ScopeRef,
    },
    /// Closed selectors without a dedicated product paging region still get
    /// an exact, bounded local region keyed by their SDK wire selector.
    Selector {
        selector: CurrentSelector,
    },
}

fn target_of(selector: &CurrentSelector) -> CurrentTarget {
    match selector {
        CurrentSelector::RealmProfile | CurrentSelector::DeviceGeneration => CurrentTarget::Realm,
        CurrentSelector::Policy { policy_id } => CurrentTarget::Policy {
            policy_id: policy_id.clone(),
        },
        CurrentSelector::PolicyAction { subject } => CurrentTarget::PolicyAction {
            subject: subject.clone(),
        },
        CurrentSelector::DeviceAuthorization { device_id } => CurrentTarget::Device {
            device_id: device_id.clone(),
        },
        CurrentSelector::MemberState { actor_id } => CurrentTarget::Member {
            actor_id: actor_id.clone(),
        },
        CurrentSelector::AgentKey {
            agent_id,
            agent_key_id,
        } => CurrentTarget::AgentKey {
            agent_id: agent_id.clone(),
            agent_key_id: agent_key_id.clone(),
        },
        CurrentSelector::AgentStatus { agent_id } => CurrentTarget::AgentStatus {
            agent_id: agent_id.clone(),
        },
        CurrentSelector::Strand { strand_id }
        | CurrentSelector::CalendarScheduleSource { strand_id } => CurrentTarget::Strand {
            strand_id: strand_id.clone(),
        },
        CurrentSelector::CallState { call_id }
        | CurrentSelector::CallFocus { call_id }
        | CurrentSelector::CallRoster { call_id }
        | CurrentSelector::CallModeration { call_id } => {
            match arkret_sdk::EventId::from_token_bytes(call_id.token_bytes()) {
                Ok(event_id) => CurrentTarget::Event { event_id },
                Err(_) => CurrentTarget::Selector {
                    selector: selector.clone(),
                },
            }
        }
        CurrentSelector::MlsGroup { scope_ref } => CurrentTarget::MlsGroup {
            scope_ref: scope_ref.clone(),
        },
        selector => CurrentTarget::Selector {
            selector: selector.clone(),
        },
    }
}

fn selector_of(entry: &CurrentState) -> &CurrentSelector {
    match entry {
        CurrentState::Value { selector, .. } => selector,
    }
}

fn revision_of(entry: &CurrentState) -> &CurrentRevision {
    match entry {
        CurrentState::Value { revision, .. } => revision,
    }
}

fn selector_key(selector: &CurrentSelector) -> anyhow::Result<String> {
    Ok(String::from_utf8(
        arkret_sdk::canonical::canonical_json_bytes(selector)?,
    )?)
}

/// Small durable per-Realm metadata, independent of the number of selectors.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct CurrentRealmProgress {
    #[serde(default)]
    pub governance_generation: Option<u64>,
    pub baseline: Option<RealmDetailBaseline>,
    #[serde(default)]
    pub baseline_started_generation: Option<u64>,
    pub invalidated_snapshot: Option<String>,
    pub invalidation_revision: u64,
    pub has_invalidation: bool,
    pub needs_refresh: bool,
    #[serde(default)]
    pub signed_snapshot: Option<SignedSnapshotCoverage>,
    #[serde(default)]
    pub observed_heads: Vec<arkret_wire::CommitStreamHead>,
    #[serde(default)]
    pub observed_governance_generation: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
#[error("MLS admission requires a complete verified Realm current cut")]
pub(crate) struct AdmissionCutPending;

/// Admission inputs from one complete, leased local current cut. These are
/// existing SDK current values, not a second membership or authorization ledger.
#[derive(Clone, Debug, Default)]
pub(crate) struct RealmAdmissionCurrent {
    pub generation: u64,
    pub governance_generation: u64,
    pub joined: std::collections::BTreeMap<String, arkret_wire::CurrentRevision>,
    pub mls_group: Option<arkret_wire::MlsGroupValue>,
    pub direct_binding:
        Option<arkret_models_collaboration::events_payloads::DirectConversationBindingFacts>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SignedSnapshotCoverage {
    snapshot_id: arkret_wire::RealmSnapshotId,
    stream_heads: Vec<arkret_wire::CommitStreamHead>,
    #[serde(default)]
    original_digest: Option<String>,
    #[serde(default)]
    search_floor: Option<arkret_sdk::RetentionAndHistoryFloor>,
    #[serde(default)]
    search_policies: Option<Vec<arkret_sdk::PolicyId>>,
    #[serde(default)]
    search_grants: Option<Vec<arkret_wire::GrantId>>,
}

/// A concurrent own-Station read can install a newer cut while an Account
/// frame is in flight. Reject the older cut without terminating subscription;
/// a new request must still meet every retained authority watermark.
#[derive(Debug, thiserror::Error)]
#[error("current cut was superseded by a newer observed stream head")]
pub(crate) struct CurrentCutSuperseded;

/// Whether `progress` is a complete verified cut of `realm_id`.
fn progress_is_complete_cut(
    progress: &CurrentRealmProgress,
    realm_id: &arkret_sdk::RealmId,
) -> bool {
    if !progress.needs_refresh
        && progress.governance_generation.is_some()
        && progress.signed_snapshot.as_ref().is_some_and(|cut| {
            !cut.stream_heads.is_empty()
                && cut
                    .stream_heads
                    .iter()
                    .all(|head| head.stream_ref.realm_id() == Some(realm_id))
        })
    {
        return true;
    }
    progress.baseline.as_ref().is_some_and(|baseline| {
        !progress.needs_refresh
            && baseline.complete
            && baseline.coverage.complete_for_authorized_streams
            && baseline.coverage.realm_id == *realm_id
            && progress.governance_generation.is_some()
    })
}

fn require_compatible_stream_coordinates(
    previous: &arkret_wire::CommitStreamHead,
    incoming: &arkret_wire::CommitStreamHead,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        previous.stream_ref != incoming.stream_ref
            || (previous.commit_id == incoming.commit_id)
                == (previous.stream_position == incoming.stream_position),
        "current native stream coordinates conflict"
    );
    Ok(())
}

impl CurrentRealmProgress {
    pub(crate) fn exact_current_governance_generation(
        &self,
        realm_id: &arkret_sdk::RealmId,
    ) -> anyhow::Result<u64> {
        anyhow::ensure!(
            progress_is_complete_cut(self, realm_id),
            "exact current read requires a complete verified Realm current cut"
        );
        self.governance_generation.ok_or_else(|| {
            anyhow::anyhow!("exact current read lacks a verified governance generation")
        })
    }

    /// Keep independent authority watermarks when withdrawing a complete cut.
    fn remember_current_watermarks(&mut self) -> anyhow::Result<()> {
        let held_heads = self
            .signed_snapshot
            .as_ref()
            .map(|cut| cut.stream_heads.clone())
            .or_else(|| {
                self.baseline
                    .as_ref()
                    .map(|baseline| baseline.coverage.stream_heads.clone())
            })
            .unwrap_or_default();
        let mut observed_heads = self.observed_heads.clone();
        for held in held_heads {
            if let Some(old) = observed_heads
                .iter()
                .find(|old| old.stream_ref == held.stream_ref)
            {
                require_compatible_stream_coordinates(old, &held)?;
            }
            match observed_heads
                .iter_mut()
                .find(|old| old.stream_ref == held.stream_ref)
            {
                Some(old) if held.stream_position > old.stream_position => *old = held,
                Some(old) if held.stream_position == old.stream_position => {
                    anyhow::ensure!(
                        old.commit_id == held.commit_id,
                        "held current watermark forks its stream"
                    );
                }
                Some(_) => {}
                None => observed_heads.push(held),
            }
        }
        self.observed_heads = observed_heads;
        if let Some(held) = self.governance_generation {
            self.observed_governance_generation = Some(
                self.observed_governance_generation
                    .unwrap_or(held)
                    .max(held),
            );
        }
        Ok(())
    }

    fn invalidate(&mut self, revision: u64) {
        if self.has_invalidation && revision <= self.invalidation_revision {
            return;
        }
        self.has_invalidation = true;
        self.signed_snapshot = None;
        self.invalidation_revision = revision;
        self.needs_refresh = true;
        self.invalidated_snapshot = self
            .baseline
            .as_ref()
            .map(|baseline| baseline.snapshot_cursor.clone());
    }

    fn reset(&mut self) {
        self.signed_snapshot = None;
        self.needs_refresh = true;
        self.invalidated_snapshot = self
            .baseline
            .as_ref()
            .map(|baseline| baseline.snapshot_cursor.clone());
    }

    fn begin_governance_generation(&mut self, generation: u64) {
        self.signed_snapshot = None;
        self.invalidated_snapshot = self
            .baseline
            .as_ref()
            .map(|baseline| baseline.snapshot_cursor.clone());
        self.baseline = None;
        self.needs_refresh = true;
        self.governance_generation = Some(generation);
    }
}

/// A sweep predicate, never a list of every covered selector.
#[derive(Clone, Debug)]
struct CurrentCoverageCleanup {
    snapshot_cursor: String,
}

#[derive(Clone, Debug)]
struct CurrentInstallPlan {
    progress: CurrentRealmProgress,
    writes: Vec<CurrentState>,
    seen_selectors: Vec<(String, arkret_wire::Hash)>,
    cleanup: Option<CurrentCoverageCleanup>,
    /// An invalidated snapshot must not reach secondary product projections.
    discard_frame: bool,
}

/// Validate one replacement while the caller holds only this selector's old
/// row. Returns `(write, seen)`.
fn plan_current_entry(
    previous: &CurrentRealmProgress,
    baseline: Option<&RealmDetailBaseline>,
    entry: &CurrentState,
    old: Option<&CurrentState>,
    verified_snapshot: bool,
) -> anyhow::Result<(bool, bool)> {
    let complete = baseline.is_some_and(|segment| {
        previous
            .baseline
            .as_ref()
            .is_some_and(|old| old.snapshot_cursor == segment.snapshot_cursor && old.complete)
    });
    let seen = baseline.is_some() && !complete;
    anyhow::ensure!(
        !complete || old.is_some(),
        "completed frozen baseline added an unknown selector"
    );
    if let Some(old) = old {
        anyhow::ensure!(
            selector_of(old) == selector_of(entry),
            "current row changed its selector"
        );
        let old_revision = revision_of(old);
        let new_revision = revision_of(entry);
        anyhow::ensure!(
            old_revision.commit_id != new_revision.commit_id
                || old_revision.stream_position == new_revision.stream_position,
            "one current Commit changed its native stream position"
        );
        if old_revision.stream_position == new_revision.stream_position {
            anyhow::ensure!(
                old_revision == new_revision,
                "current result forked at the same stream position"
            );
            if arkret_sdk::canonical::canonical_json_bytes(old)?
                != arkret_sdk::canonical::canonical_json_bytes(entry)?
            {
                // Only a fresh verified complete cut may rebuild a malformed
                // local typed value. Valid evidence still rejects contradictions.
                if verified_snapshot
                    && !cached_typed_value_valid(old)
                    && cached_typed_value_valid(entry)
                {
                    return Ok((true, seen));
                }
                anyhow::bail!(
                    "current result changed at the same revision: selector={}, commit_id={}, stream_position={}",
                    selector_key(selector_of(entry))?,
                    new_revision.commit_id,
                    new_revision.stream_position
                );
            }
            return Ok((false, seen));
        }
        if old_revision.stream_position > new_revision.stream_position {
            return Ok((false, seen));
        }
    }
    Ok((!complete, seen))
}

fn cached_typed_value_valid(entry: &CurrentState) -> bool {
    let CurrentState::Value {
        selector, value, ..
    } = entry;
    match selector {
        CurrentSelector::MlsGroup { scope_ref } => {
            serde_json::from_value::<arkret_wire::MlsGroupValue>(value.clone())
                .is_ok_and(|group| group.effective_scope == *scope_ref)
        }
        CurrentSelector::Pin { .. } => serde_json::from_value::<
            arkret_models_collaboration::objects::productivity::PinCurrentValue,
        >(value.clone())
        .is_ok(),
        _ => true,
    }
}

pub(crate) fn current_reads_isolated_stream(
    entry: &arkret_sdk::sync::RealmSyncEntry,
    blocked: &std::collections::BTreeSet<arkret_sdk::StreamRef>,
) -> bool {
    current_reads_any_stream(entry, &blocked.iter().collect())
}

/// Whether the entry's current cut, any current row, or its baseline
/// coverage reads one of `streams`.
pub(crate) fn current_reads_any_stream(
    entry: &arkret_sdk::sync::RealmSyncEntry,
    preview: &std::collections::BTreeSet<&arkret_sdk::StreamRef>,
) -> bool {
    if preview.is_empty() {
        return false;
    }
    let current = entry.current.as_ref().is_some_and(|current| {
        current
            .stream_heads
            .iter()
            .any(|head| preview.contains(&head.stream_ref))
            || (!current.entries.is_empty()
                && preview.contains(&arkret_sdk::StreamRef::Realm {
                    realm_id: current.realm_id.clone(),
                }))
    });
    let baseline = entry.baseline.as_ref().is_some_and(|baseline| {
        baseline
            .coverage
            .stream_heads
            .iter()
            .any(|head| preview.contains(&head.stream_ref))
    });
    current || baseline
}

fn plan_current_install(
    previous: &CurrentRealmProgress,
    incoming: &arkret_sdk::sync::RealmSyncEntry,
) -> anyhow::Result<CurrentInstallPlan> {
    let mut plan = CurrentInstallPlan {
        progress: previous.clone(),
        writes: Vec::new(),
        seen_selectors: Vec::new(),
        cleanup: None,
        discard_frame: false,
    };
    if incoming.unavailable.is_some() {
        plan.progress.reset();
        return Ok(plan);
    }
    let mut already_complete = false;
    if let Some(segment) = &incoming.baseline {
        segment
            .coverage
            .validate()
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        if previous.invalidated_snapshot.as_deref() == Some(segment.snapshot_cursor.as_str())
            || segment.cut_revision < previous.invalidation_revision
        {
            plan.discard_frame = true;
            return Ok(plan);
        }
        if let Some(old) = &previous.baseline
            && old.snapshot_cursor == segment.snapshot_cursor
        {
            anyhow::ensure!(
                old.cut_revision == segment.cut_revision && old.coverage == segment.coverage,
                "current baseline changed its cut or coverage"
            );
            already_complete = old.complete;
        }
        if !already_complete {
            plan.progress.baseline = Some(segment.clone());
            plan.progress.needs_refresh = !segment.complete;
        }
        if segment.complete && segment.coverage.complete_for_authorized_streams && !already_complete
        {
            plan.cleanup = Some(CurrentCoverageCleanup {
                snapshot_cursor: segment.snapshot_cursor.clone(),
            });
        }
    }
    Ok(plan)
}

// Dropping the caller must not release a lease while a platform transaction
// continues running. The independent job owns its lease until all IO completes.
#[cfg(not(target_arch = "wasm32"))]
async fn complete_independently<T: Send + 'static>(
    job: impl std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
) -> anyhow::Result<T> {
    tokio::spawn(job).await?
}

#[cfg(target_arch = "wasm32")]
async fn complete_independently<T: 'static>(
    job: impl std::future::Future<Output = anyhow::Result<T>> + 'static,
) -> anyhow::Result<T> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    wasm_bindgen_futures::spawn_local(async move {
        let _ = sender.send(job.await);
    });
    receiver
        .await
        .map_err(|_| anyhow::anyhow!("current index task ended before completion"))?
}

#[derive(Clone)]
pub(crate) struct CurrentIndex {
    // Only a private clone under the stage lease may see the pending writes.
    preview: Option<AccountPublication>,
    backend: platform::Backend,
    location: CurrentIndexLocation,
    account_scope: Option<String>,
    prefix: String,
    generation: Arc<AtomicU64>,
    lease: Arc<Mutex<()>>,
    _shared: Arc<SharedGeneration>,
}

struct SharedGeneration {
    generation: Arc<AtomicU64>,
    lease: Arc<Mutex<()>>,
    poisoned: AtomicBool,
    pending: AtomicU64,
    publication: std::sync::Mutex<Option<AccountPublication>>,
}
static SHARED_INDICES: OnceLock<std::sync::Mutex<BTreeMap<String, Arc<SharedGeneration>>>> =
    OnceLock::new();

struct CurrentLease {
    _local: OwnedMutexGuard<()>,
    _cross: Arc<publication_lock::PublicationLock>,
}

#[derive(Clone)]
pub(super) struct AccountPublication {
    pub _lease: Arc<publication_lock::PublicationLock>,
    pub generation: u64,
    pub deletes: Arc<Vec<String>>,
    pub writes: Arc<Vec<(String, Vec<u8>)>>,
}

pub(crate) struct CurrentStage {
    index: CurrentIndex,
    previous_generation: u64,
    generation: u64,
    filtered: Option<AccountSubscribeFrame>,
    changed: bool,
    _lease: CurrentLease,
    publication: Option<AccountPublication>,
}

/// A complete view checked against all the writes of the pending transaction.
/// Only display rows with unchanged access may survive the durable flush.
pub(crate) struct ProductContinuity {
    view: crate::current_projection::RealmCurrentView,
    grants: search::MemberReadGrantCut,
}

impl ProductContinuity {
    fn preserves_display(&self, old: &crate::current_projection::RealmCurrentView) -> bool {
        if !old.complete_cut
            || old.realm_id != self.view.realm_id
            || old.since_join_floor != self.view.since_join_floor
        {
            return false;
        }
        // Target keys are ordered identically in both reads. Permit only newly
        // inserted message revisions. Edits, removals, redactions, governance
        // changes and any missing old selector require the new durable cut.
        let mut previous = old.entries.iter().peekable();
        for entry in &self.view.entries {
            if previous.next_if(|prior| *prior == entry).is_none()
                && !matches!(selector_of(entry), CurrentSelector::MessageRevision { .. })
            {
                return false;
            }
        }
        previous.next().is_none()
    }
}

impl CurrentStage {
    pub(crate) async fn product_continuity(&self, realm: &str) -> Option<ProductContinuity> {
        let publication = self.publication.as_ref()?;
        // An orphan stage needs full durable recovery before any reader can
        // infer absence. Never preview it against the abandoned versions.
        if !publication.deletes.is_empty()
            || !publication
                .writes
                .windows(2)
                .all(|pair| pair[0].0 < pair[1].0)
        {
            return None;
        }
        let mut index = self.index.clone();
        index.preview = Some(publication.clone());
        let cut = index
            .read_cut_under_lease(realm, self.generation, None)
            .await
            .ok()?;
        if !cut.complete {
            return None;
        }
        let grants = index
            .search_grant_cut(
                &arkret_sdk::RealmId::new(realm.to_owned()).ok()?,
                self.generation,
            )
            .await
            .ok()?;
        let mut view =
            crate::current_projection::RealmCurrentView::new(realm, cut.entries, true).ok()?;
        view.realm_stream_position = cut.realm_stream_position;
        view.since_join_floor = cut.since_join_floor;
        Some(ProductContinuity { view, grants })
    }

    pub(crate) fn advance_product_generation(
        &self,
        store: &mut super::LocalStateStore,
        continuity: Option<ProductContinuity>,
    ) {
        let previous = store.current_generation();
        store.set_current_generation(self.generation);
        let Some(next) = continuity else { return };
        if previous != self.previous_generation
            || store.current_reset_required()
            || store.account_scope_read_denied(&next.view.realm_id)
            || store.cached_account_key.as_deref() != Some(store.effective_account_key().as_str())
        {
            return;
        }
        let mut installed = store.current_view.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(current) = installed.as_mut()
            // Several verified appends may publish before the product reader
            // catches up. Recheck the original rows and grants at every step.
            && (current.generation == previous || current.display_generation == Some(previous))
            && current.account_key == store.cached_account_key
            && next.preserves_display(&current.view)
            && current
                .read_grants
                .as_deref()
                .is_some_and(|old| old.same_authority(&next.grants))
        {
            current.display_generation = Some(self.generation);
        }
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    async fn persist_for_harness(&self) -> anyhow::Result<()> {
        if let Some(publication) = &self.publication {
            self.index
                .backend
                .apply(
                    publication.deletes.as_ref().clone(),
                    publication.writes.as_ref().clone(),
                )
                .await?;
        }
        Ok(())
    }
    pub(crate) fn previous_generation(&self) -> u64 {
        self.previous_generation
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    pub(crate) fn changed(&self) -> bool {
        self.changed
    }
    pub(crate) fn filtered_frame(&self) -> anyhow::Result<&AccountSubscribeFrame> {
        self.filtered
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Account stage has no original frame"))
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::unwrap_used,
            reason = "An infallible current publication transition must fail closed if its shared authority lock is poisoned."
        )
    )]
    pub(crate) fn arm_account_commit(&mut self) {
        if self.changed {
            *self.index._shared.publication.lock().unwrap() = self.publication.clone();
            self.index
                ._shared
                .pending
                .store(self.generation, Ordering::Release);
        }
    }
    /// The caller must first durably commit this generation and account cursor together.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unwrap_used,
            reason = "An infallible current publication transition must fail closed if its shared authority lock is poisoned."
        )
    )]
    pub(crate) fn finish(self) {
        #[cfg(all(test, not(target_arch = "wasm32")))]
        if self.index.account_scope.is_none()
            && let Some(publication) = &self.publication
        {
            self.index
                .backend
                .apply_checked_sync(
                    None,
                    publication.deletes.as_ref().clone(),
                    publication.writes.as_ref().clone(),
                )
                .expect("index fixture publication");
        }

        self.index
            .generation
            .store(self.generation, Ordering::Release);
        self.index._shared.pending.store(0, Ordering::Release);
        self.index._shared.publication.lock().unwrap().take();
    }
}

impl Drop for CurrentStage {
    #[cfg_attr(
        not(test),
        expect(
            clippy::unwrap_used,
            reason = "An infallible current publication transition must fail closed if its shared authority lock is poisoned."
        )
    )]
    fn drop(&mut self) {
        if self.changed && self.index._shared.pending.load(Ordering::Acquire) == self.generation {
            self.index.poison();
            let mut publication = self.index._shared.publication.lock().unwrap();
            if publication
                .as_ref()
                .is_some_and(|p| p.generation == self.generation)
            {
                publication.take();
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CoverageMark {
    snapshot: String,
    /// Rows installed no later than this generation were part of the frozen
    /// baseline cut. Later live rows must not be compared across streams.
    generation: u64,
    started_generation: u64,
    stream_heads: Vec<arkret_wire::CommitStreamHead>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RetiredEntry {
    revision: CurrentRevision,
    target: CurrentTarget,
    digest: String,
    generation: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupTask {
    realm: String,
    after: Option<String>,
    generation: u64,
}

/// One queued per-selector version-compaction task. It carries the Realm
/// because the selector alone does not name one.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PruneTask {
    realm: String,
    selector: CurrentSelector,
}

/// Phases of one reachability cycle over snapshot-scoped `seen` evidence.
/// `Purge` drops the marks of the previous cycle, `Mark` republishes the marks
/// of every live root, and only then may `Sweep` delete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GcPhase {
    #[default]
    Purge,
    Mark,
    Sweep,
}

/// Durable position of the reachability cycle. The epoch keeps the marks of the
/// running cycle apart from the previous root set, so a stale mark can never be
/// mistaken for current evidence.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct GcState {
    epoch: u64,
    phase: GcPhase,
    stream: usize,
    cursor: Option<String>,
    reclaimed: bool,
    /// A root was published or retired since this cycle began. The cycle that
    /// observes the change usually only stops marking the orphan; the delete
    /// belongs to the next one, so this keeps that next cycle scheduled.
    dirty: bool,
    idle: bool,
}

/// Rotating position of per-logical-key version compaction over metadata.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct MetaPosition {
    stream: usize,
    cursor: Option<String>,
}

/// Metadata whose historical versions answer no read once a newer committed
/// version exists. Rotation gives each one a share of every maintenance pass.
const META_STREAMS: [&str; 8] = [
    "progress/",
    "coverage/",
    "retired/",
    "refresh/",
    "reset/",
    "search/",
    "search-withheld/",
    "search-suffix/",
];
/// Root streams of the mark phase: a realm's installed baseline and every
/// coverage mark a reader can still reach through `strongest_mark`.
const MARK_STREAMS: [&str; 2] = ["progress/", "coverage/"];

#[derive(Clone, Debug)]
#[cfg(any(test, target_arch = "wasm32", feature = "spec-conformance"))]
pub(crate) struct CurrentTargetPage {
    pub entries: Vec<CurrentState>,
    pub next_cursor: Option<String>,
}

/// Host-only frozen read. Holding the existing publication lease keeps row
/// versions and progress at this generation until the host finishes reading.
pub(crate) struct CurrentRealmRead {
    pub(crate) realm_stream_position: Option<u64>,
    pub(crate) since_join_floor: Option<u64>,
    pub(crate) generation: u64,
    pub(crate) complete: bool,
    pub(crate) entries: Vec<CurrentState>,
    _lease: Option<CurrentLease>,
}

#[derive(Clone)]
pub(crate) struct CurrentIndexLocation {
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) path: std::path::PathBuf,
}

impl super::LocalStateStore {
    pub(crate) fn current_reset_required(&self) -> bool {
        self.cached.current_reset_required
    }
    pub(crate) fn set_current_reset_required(&mut self, required: bool) {
        self.cached.current_reset_required = required;
        if required {
            self.clear_current_product_view();
        }
    }
    pub(crate) fn current_generation(&self) -> u64 {
        self.cached.current_generation
    }
    pub(crate) fn set_current_generation(&mut self, generation: u64) {
        self.cached.current_generation = generation;
    }
    pub(crate) fn current_index_location(&self) -> CurrentIndexLocation {
        CurrentIndexLocation {
            #[cfg(not(target_arch = "wasm32"))]
            path: self.path.with_extension("current.sqlite"),
        }
    }
}

fn hash(value: &impl Serialize) -> anyhow::Result<String> {
    Ok(arkret_sdk::canonical::canonical_sha256(value)?.replace(':', "-"))
}
fn version(generation: u64) -> String {
    format!("{:020}", u64::MAX - generation)
}
fn target_key(target: &CurrentTarget) -> anyhow::Result<String> {
    hash(target)
}
/// Snapshot cursors reach storage only as this digest, so marks and `seen`
/// keys address the same snapshot without keeping the cursor itself around.
fn snapshot_key(snapshot: &str) -> anyhow::Result<String> {
    hash(&snapshot)
}
/// Split a versioned key into its logical prefix and the generation that wrote
/// it. Versions sort descending, so a page lists each logical key newest first.
fn split_version(key: &str) -> anyhow::Result<(&str, u64)> {
    let cut = key
        .rfind('/')
        .ok_or_else(|| anyhow::anyhow!("current version key has no logical prefix"))?
        + 1;
    Ok((&key[..cut], u64::MAX - key[cut..].parse::<u64>()?))
}

mod open;
mod prune_live_versions;
mod read_parent_membership_revision_ready;
mod read_region_page;
mod require_consent_never_written;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
