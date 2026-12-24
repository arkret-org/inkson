//! Resumable creator-side MLS bootstrap using Account Station acceptance.
//! The creator persists actual MLS epoch-0 state and publishes its Genesis.
//! Readiness follows the exact Station-accepted artifact and atomic crypto commit.

use crate::runtime::input::StateStoreHandle;
use crate::state::LocalStateStore;

fn creator_bootstrap_lock(key: String) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    use std::sync::{Arc, Mutex, OnceLock, Weak};
    type Locks = std::collections::BTreeMap<String, Weak<tokio::sync::Mutex<()>>>;
    static LOCKS: OnceLock<Mutex<Locks>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}

/// Whether local epoch-zero work for a Realm is still incomplete.
///
/// Cheap and synchronous so UI effects can gate on it without spawning. The
/// creator check is only a cheap scheduling hint. The asynchronous entry point
/// revalidates the creator against the accepted authority-root/founding Event
/// before it authors Genesis; this local predicate never grants authority.
#[cfg(test)]
pub(crate) fn creator_mls_bootstrap_pending(
    store: &LocalStateStore,
    realm_id: &str,
    actor_id: &str,
) -> bool {
    // The only creator-side evidence a synchronous caller can rely on is that
    // this device holds the scope's epoch-zero group material: a non-creator
    // never has it, because it joins through a Welcome delivery at a later
    // epoch. The asynchronous entry point still resolves the accepted creator
    // with the current authority before it authors anything.
    let _ = actor_id;
    creator_mls_bootstrap_incomplete(store, realm_id)
}

/// The local completion half of the creator-bootstrap gate. Kept separate
/// from creator identification because a freshly accepted Realm can have an
/// optimistic security projection before account current-sync installs the
/// authority-root cell. In that gap the asynchronous entry point verifies the
/// exact accepted founding Event directly with the Station.
#[cfg(test)]
fn creator_mls_bootstrap_incomplete(store: &LocalStateStore, realm_id: &str) -> bool {
    let Ok(realm_id) = arkret_sdk::RealmId::new(realm_id) else {
        return true;
    };
    creator_scope_mls_bootstrap_pending(store, &arkret_sdk::ScopeRef::Realm { realm_id })
}

#[cfg(test)]
pub(crate) fn creator_scope_mls_bootstrap_pending(
    store: &LocalStateStore,
    scope: &arkret_sdk::ScopeRef,
) -> bool {
    creator_scope_mls_bootstrap_pending_reason(store, scope).is_some()
}

pub(crate) fn creator_scope_mls_bootstrap_pending_reason(
    store: &LocalStateStore,
    scope: &arkret_sdk::ScopeRef,
) -> Option<&'static str> {
    if store.persist_error().is_some() {
        return Some("The local encryption state could not be saved.");
    }
    let Some(snapshot) = store.mls_checkpoint_for_scope(scope) else {
        return Some("Waiting for this device's encryption checkpoint.");
    };
    // This recovery entry point owns the creator's epoch-0 transaction. Once
    // the group has advanced, commit convergence owns later epochs.
    if snapshot.epoch != 0 {
        return None;
    }
    if !store.mls_genesis_emitted_for_scope(scope) {
        return Some("Waiting for accepted encryption setup to be recorded.");
    }
    // `emitted` plus a local marker is not a completion boundary: the create
    // flow can be unmounted right after the submit succeeds. Bootstrap is
    // complete only once the epoch-zero checkpoint names the accepted Genesis
    // Event that materialized it.
    let accepted = store
        .mls_group_state_ref_for_scope(scope, &snapshot.group_id, 0)
        .ok();
    let Some(accepted) = accepted else {
        return Some("Waiting for the accepted encryption state reference.");
    };
    let Some(durable) = store.durable_mls_checkpoint_for_scope(scope).ok().flatten() else {
        return Some("Waiting for the encryption checkpoint to finish saving.");
    };
    if durable.epoch != 0
        || durable.group_id != snapshot.group_id
        || durable.group_state_event_id.as_ref() != Some(&accepted)
    {
        return Some("Saved encryption keys have not converged to the accepted state.");
    }
    None
}

// This only gates a background creator probe. Current purpose never proves
// accepted inception provenance, transferability or authority to author.
fn creator_probe_current_purpose(
    store: &LocalStateStore,
    realm_id: &str,
) -> Option<arkret_sdk::RealmPurpose> {
    store.current_product_cut_generation(realm_id)?;
    let _ = arkret_sdk::RealmId::new(realm_id).ok()?;
    let entries = store.realm_current_state_entries(realm_id);
    let mut origins = entries.iter().filter(|entry| {
        matches!(
            entry,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmGenesis,
                ..
            }
        )
    });
    let arkret_wire::CurrentState::Value {
        revision, value, ..
    } = origins.next()?;
    if origins.next().is_some() || revision.stream_position != 0 {
        return None;
    }
    let genesis = serde_json::from_value::<arkret_sdk::RealmGenesis>(value.clone()).ok()?;
    genesis.validate().ok()?;
    Some(genesis.purpose)
}

#[cfg(test)]
fn has_staged_creator_genesis(store: &LocalStateStore, realm_id: &str) -> bool {
    store
        .mls_checkpoint_for(realm_id)
        .is_some_and(|checkpoint| checkpoint.epoch == 0)
}

/// Ready is the durable terminal cut; later epochs belong to MLS convergence.
pub(crate) fn creator_record_needs_background_resume(
    record: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapRecord,
) -> bool {
    record.ready_receipt().is_none()
        && record.superseded_winner().is_none()
        && record.rejection().is_none()
        && record.quarantine_diagnostic().is_none()
}

/// Background recovery gate for an already accepted or staged creator Genesis.
/// An ordinary Realm without local creator work follows member recovery,
/// including after MLS activation. A candidate is still checked against
/// accepted creator authority before any resume work proceeds.
pub(crate) async fn should_resume_creator_genesis(
    api: &crate::transport::TransportClient,
    state_store: &StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
) -> Result<bool, String> {
    // A stale queued creator intent cannot turn a private Realm into a member Realm.
    if let Some(purpose) = state_store.read(|store| creator_probe_current_purpose(store, realm_id))
        && !purpose.is_member_realm()
    {
        return Ok(false);
    }
    let submitter = api
        .event_submitter()
        .map_err(|e| e.to_string())?
        .with_state_store(state_store.clone())
        .with_authority(authority.clone());
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id).map_err(|e| e.to_string())?,
    };
    if let Some(record) = submitter
        .creator_bootstrap_record(&scope)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(creator_record_needs_background_resume(&record));
    }
    if state_store
        .read(|store| creator_probe_current_purpose(store, realm_id))
        .is_none()
    {
        return Err("MLS creator recovery awaits a complete current Realm origin".into());
    }
    Ok(false)
}

/// Explicitly start MLS after Realm creation. This does not change the
/// `ak.realm.create` payload; only an accepted Genesis activates the scope.
/// Allocate the recovery future through a factory: the create UI, bootstrap,
/// durable FSM and vault decoder otherwise exceed the browser's WASM stack.
pub(crate) async fn start_creator_realm_mls_genesis(
    api: &crate::transport::TransportClient,
    state_store: &StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<(), String> {
    crate::runtime::boxed_future_from(|| {
        bootstrap_creator_realm_mls_genesis(
            api,
            state_store,
            realm_id,
            authority,
            device_id,
            true,
            false,
        )
    })
    .await
}

/// Only the user retry action may reopen an independently verified terminal
/// rejection. A delayed initial activation must retain that rejection.
pub(crate) async fn retry_creator_realm_mls_genesis(
    api: &crate::transport::TransportClient,
    state_store: &StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<(), String> {
    crate::runtime::boxed_future_from(|| {
        bootstrap_creator_realm_mls_genesis(
            api,
            state_store,
            realm_id,
            authority,
            device_id,
            true,
            true,
        )
    })
    .await
}

/// Resume an original durable intent, staged epoch-zero checkpoint or exact
/// Genesis queue item. A scope with none is not a new activation request.
/// The common implementation is idempotent and converges exact accepted
/// Genesis evidence before reporting success.
pub(crate) async fn ensure_creator_realm_mls_genesis(
    api: &crate::transport::TransportClient,
    state_store: &StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<(), String> {
    crate::runtime::boxed_future_from(|| {
        bootstrap_creator_realm_mls_genesis(
            api,
            state_store,
            realm_id,
            authority,
            device_id,
            false,
            false,
        )
    })
    .await
}

async fn bootstrap_creator_realm_mls_genesis(
    api: &crate::transport::TransportClient,
    state_store: &StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    explicit_start: bool,
    explicit_retry: bool,
) -> Result<(), String> {
    let realm_id = realm_id.trim();
    if realm_id.is_empty() {
        return Err("realm_id is required for creator MLS bootstrap".to_owned());
    }
    // Effects and the create flow can overlap. Recheck accepted/local state
    // only after the preceding attempt finishes, so another attempt cannot
    // replace the staged group while its Genesis is being accepted.
    let lock = creator_bootstrap_lock(format!(
        "{}|{}|{}|{}",
        authority.station_id, authority.principal_id, device_id, realm_id
    ));
    let _guard = lock.lock().await;
    let submitter = api
        .event_submitter()
        .map_err(|error| format!("MLS genesis Event submitter: {error}"))?
        .with_state_store(state_store.clone())
        .with_authority(authority.clone());
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id).map_err(|e| e.to_string())?,
    };
    let previous = submitter
        .creator_bootstrap_record(&scope)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(record) = previous.as_ref() {
        if record.intent().creator_device_id() != device_id {
            return Err("creator belongs to another device".into());
        }
        if record.ready_receipt().is_some() {
            return Ok(());
        }
    }
    if previous
        .as_ref()
        .is_none_or(|record| record.request().is_none())
    {
        let creator = submitter
            .may_activate_realm_mls(realm_id, authority)
            .await
            .map_err(|e| e.to_string())?;
        if !creator || !(explicit_start || explicit_retry) {
            return Err("activation requires explicit creator intent".into());
        }
    }
    crate::runtime::boxed_future_from(|| {
        submitter.activate_creator(&scope, device_id, explicit_retry)
    })
    .await
    .map_err(|e| e.to_string())
}

/// Confirm that this device's durable MLS epoch names the accepted transition
/// that materialized it, before exporting from it or encrypting under it.
///
/// A checkpoint without that reference cannot be the base of the next
/// transition and must not be used to author, so this fails closed rather than
/// guessing which accepted Event produced the local state.
pub(crate) fn ensure_local_mls_transition_ready(
    state_store: &StateStoreHandle,
    effective_scope: &arkret_sdk::ScopeRef,
) -> Result<(), String> {
    if let arkret_sdk::ScopeRef::Realm { realm_id } = effective_scope
        && state_store.read(|store| store.verified_sidecar_inputs(realm_id.as_str()).is_ok())
    {
        return Ok(());
    }
    let snapshot = state_store
        .read(|store| store.mls_checkpoint_for_scope(effective_scope))
        .ok_or_else(|| "local MLS group state is pending".to_owned())?;
    state_store
        .read(|store| {
            store.mls_group_state_ref_for_scope(effective_scope, &snapshot.group_id, snapshot.epoch)
        })
        .map(|_| ())
}

#[cfg(test)]
mod tests;
