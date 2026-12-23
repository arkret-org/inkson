//! Durable client-selected Station trust, separate from account/session caches.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use arkret_sdk::{ServiceDescribe, StationConnectionBinding};
use tokio::sync::OnceCell;

const DESCRIBE_REUSE_MS: u64 = 60_000;
struct CachedDescription {
    checked_at: u64,
    description: ServiceDescribe,
}
type Description = Arc<OnceCell<CachedDescription>>;
static DISCOVERY: LazyLock<Mutex<HashMap<String, Description>>> = LazyLock::new(Default::default);

// Keep authenticated histories and observed heads independent of the short
// discovery TTL. A connection reset cannot make an older signing key current.
pub(crate) static STATION_HISTORY: LazyLock<garth::StationHistoryCache> =
    LazyLock::new(Default::default);

pub(crate) fn reset_discovery() {
    DISCOVERY
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clear();
}

fn slot(base: &str, fresh: bool, now: u64) -> Description {
    let mut entries = DISCOVERY
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let entry = entries.entry(base.to_owned()).or_default();
    if entry.get().is_some_and(|cached| {
        fresh
            || now
                .checked_sub(cached.checked_at)
                .is_none_or(|age| age >= DESCRIBE_REUSE_MS)
    }) {
        *entry = Description::default();
    }
    entry.clone()
}

fn current(base: &str, entry: &Description) -> bool {
    DISCOVERY
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(base)
        .is_some_and(|held| Arc::ptr_eq(held, entry))
}

mod review;
pub(crate) use review::connection_changes;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionTrustChange {
    pub previous: StationConnectionBinding,
    pub candidate: StationConnectionBinding,
}

impl std::fmt::Display for ConnectionTrustChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Station identity or authentication changed. Review the new connection before signing in.")
    }
}
impl std::error::Error for ConnectionTrustChange {}

pub(crate) async fn discover(base_url: &str) -> anyhow::Result<ServiceDescribe> {
    description(base_url, true).await
}

pub(crate) async fn accepted_description(base_url: &str) -> anyhow::Result<ServiceDescribe> {
    description(base_url, false).await
}

async fn description(base_url: &str, fresh: bool) -> anyhow::Result<ServiceDescribe> {
    let base = crate::config::validate_server_url(base_url)?;
    let entry = slot(base.as_str(), fresh, crate::clock::now_unix_ms());
    let result = entry
        .get_or_try_init(|| async {
            anyhow::ensure!(
                current(base.as_str(), &entry),
                "Station connection changed during discovery"
            );
            let descriptor =
                arkret_sdk::http_client::station_connection::fetch_station_description(&base, true)
                    .await?;
            let binding = StationConnectionBinding::from_description(&base, &descriptor, true)?;
            anyhow::ensure!(
                current(base.as_str(), &entry),
                "Station connection changed during discovery"
            );
            if let Err(error) = compare_and_store(&binding, None).await {
                if current(base.as_str(), &entry) {
                    crate::identity::session_refresh::reset_session_grant_runtime();
                    reset_discovery();
                }
                return Err(error);
            }
            STATION_HISTORY.observe(&binding.service_id, &descriptor.service_resolution)?;
            Ok::<_, anyhow::Error>(CachedDescription {
                checked_at: crate::clock::now_unix_ms(),
                description: descriptor,
            })
        })
        .await?;
    anyhow::ensure!(
        current(base.as_str(), &entry),
        "Station connection changed during discovery"
    );
    Ok(result.description.clone())
}

/// A seeded joint browser skips the login discovery screen. Bind its
/// configured Station before installing credentials, never on a result read.
#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
pub(crate) async fn bind_test_session_station(
    server: &str,
    account: &arkret_sdk::AccountId,
) -> anyhow::Result<()> {
    let base = crate::config::validate_server_url(server)?;
    let description =
        arkret_sdk::http_client::station_connection::fetch_station_description(&base, true).await?;
    anyhow::ensure!(
        description.service_id == account.station_id,
        "test session belongs to a different Station"
    );
    let binding = StationConnectionBinding::from_description(&base, &description, true)?;
    compare_and_store(&binding, None).await?;
    STATION_HISTORY.observe(&binding.service_id, &description.service_resolution)?;
    Ok(())
}

/// Read the connection previously accepted by the host. Reading a result must
/// never discover or replace its own trust anchor.
pub(crate) async fn load_accepted(base_url: &str) -> anyhow::Result<StationConnectionBinding> {
    let base = crate::config::validate_server_url(base_url)?;
    #[cfg(not(target_arch = "wasm32"))]
    let binding = load_native(
        &crate::config::default_config_path().with_file_name("station-connections.json"),
        base.as_str(),
    )?;
    #[cfg(target_arch = "wasm32")]
    let binding = serde_json::from_str::<StationConnectionBinding>(
        &read_browser_binding(base.as_str()).await?,
    )?;
    anyhow::ensure!(
        binding.base_url == base.as_str(),
        "Stored Station connection origin mismatch"
    );
    Ok(binding)
}

#[cfg(not(target_arch = "wasm32"))]
fn load_native(path: &std::path::Path, base_url: &str) -> anyhow::Result<StationConnectionBinding> {
    let bindings: std::collections::BTreeMap<String, StationConnectionBinding> =
        serde_json::from_slice(&std::fs::read(path)?)?;
    let binding = bindings
        .get(base_url)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("Station connection has not been accepted"))?;
    anyhow::ensure!(
        binding.base_url == base_url,
        "Stored Station connection origin mismatch"
    );
    Ok(binding)
}

/// Called only after the user reviews this exact old/new pair and elects a new login.
pub(crate) async fn confirm_change(change: &ConnectionTrustChange) -> anyhow::Result<()> {
    // Revoke in-flight consumers before the asynchronous durable replacement.
    // Even a failed CAS cannot leave the former accepted auth route usable.
    crate::identity::session_refresh::reset_session_grant_runtime();
    compare_and_store(&change.candidate, Some(&change.previous)).await?;
    crate::identity::account_auth::clear_authority_resolver_cache();
    Ok(())
}

/// Discard unfinished credentials for the explicitly replaced connection,
/// keeping existing account identity and encryption material.
pub(crate) fn clear_pending_authentication(
    store: &mut crate::state::LocalStateStore,
    base_url: &str,
) -> anyhow::Result<()> {
    if let Some(handoff) = store.pending_account_handoff()
        && crate::config::same_server_url(&handoff.station_url, base_url)
    {
        crate::identity::account_auth::clear_account_handoff_grant(&handoff)?;
        store.set_pending_account_handoff(None)?;
    }
    if let Some(checkpoint) = store.pending_principal_registration()
        && crate::config::same_server_url(&checkpoint.station_url, base_url)
    {
        crate::identity::account_auth::clear_prepared_identity_creation_request_for_checkpoint(
            &checkpoint,
        )?;
        store.set_pending_principal_registration(None)?;
    }
    Ok(())
}

fn validate_transition(
    current: Option<&StationConnectionBinding>,
    candidate: &StationConnectionBinding,
    expected: Option<&StationConnectionBinding>,
) -> anyhow::Result<bool> {
    if let Some(expected) = expected {
        anyhow::ensure!(
            current == Some(expected) && expected.base_url == candidate.base_url,
            "Station trust changed again; review the current connection"
        );
    } else if let Some(current) = current {
        if current != candidate {
            return Err(ConnectionTrustChange {
                previous: current.clone(),
                candidate: candidate.clone(),
            }
            .into());
        }
        return Ok(false);
    }
    Ok(true)
}

#[cfg(not(target_arch = "wasm32"))]
async fn compare_and_store(
    candidate: &StationConnectionBinding,
    expected: Option<&StationConnectionBinding>,
) -> anyhow::Result<()> {
    store_native(
        &crate::config::default_config_path().with_file_name("station-connections.json"),
        candidate,
        expected,
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn store_native(
    path: &std::path::Path,
    candidate: &StationConnectionBinding,
    expected: Option<&StationConnectionBinding>,
) -> anyhow::Result<()> {
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    use fs2::FileExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))?;
    lock.lock_exclusive()?;
    // Missing is the sole first-contact case; corruption/IO errors fail closed.
    let mut bindings: BTreeMap<String, StationConnectionBinding> = match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(error) => return Err(error.into()),
    };
    if !validate_transition(bindings.get(&candidate.base_url), candidate, expected)? {
        return Ok(());
    }
    bindings.insert(candidate.base_url.clone(), candidate.clone());
    let temporary = path.with_extension(format!("{}.tmp", crate::operation::uuid_v7()));
    let result = (|| -> anyhow::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(&serde_json::to_vec(&bindings)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        #[cfg(not(unix))]
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?
            .sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_arch = "wasm32")]
async fn read_browser_binding(base: &str) -> anyhow::Result<String> {
    station_connection_get(base)
        .await
        .map_err(|error| anyhow::anyhow!("Station trust storage: {error:?}"))?
        .as_string()
        .ok_or_else(|| anyhow::anyhow!("Station connection has not been accepted"))
}

#[cfg(target_arch = "wasm32")]
async fn compare_and_store(
    candidate: &StationConnectionBinding,
    expected: Option<&StationConnectionBinding>,
) -> anyhow::Result<()> {
    let value = serde_json::to_string(candidate)?;
    // Compare the reviewed values, then bind the transaction to the exact
    // bytes read. Equivalent JSON can have a different object key order.
    let expected_json = if expected.is_some() {
        let raw = read_browser_binding(&candidate.base_url).await?;
        let current = serde_json::from_str(&raw)?;
        validate_transition(Some(&current), candidate, expected)?;
        Some(raw)
    } else {
        None
    };
    let current = station_connection_cas(&candidate.base_url, &value, expected_json.as_deref())
        .await
        .map_err(|error| anyhow::anyhow!("Station trust storage: {error:?}"))?;
    // On conflict the transaction is read-only and returns the exact current binding.
    if let Some(current) = current.as_string() {
        let current: StationConnectionBinding = serde_json::from_str(&current)?;
        validate_transition(Some(&current), candidate, expected)?;
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(inline_js = r#"
export function station_connection_get(key) {
    return new Promise((resolve, reject) => {
        const opening = indexedDB.open('inkson.station-connections.v1', 1);
        opening.onupgradeneeded = () => { opening.transaction.abort(); };
        opening.onerror = () => reject(new Error('Cannot read accepted Station trust'));
        opening.onblocked = () => reject(new Error('Station trust storage is blocked'));
        opening.onsuccess = () => {
            const db = opening.result;
            let tx;
            try { tx = db.transaction('bindings', 'readonly'); }
            catch (error) { db.close(); reject(error); return; }
            let value;
            const request = tx.objectStore('bindings').get(key);
            request.onsuccess = () => { value = request.result; };
            tx.oncomplete = () => {
                db.close();
                if (typeof value !== 'string') { reject(new Error('Station connection has not been accepted')); return; }
                resolve(value);
            };
            tx.onabort = tx.onerror = () => { db.close(); reject(new Error('Station trust read failed')); };
        };
    });
}
export function station_connection_cas(key, candidate, expected) {
    return new Promise((resolve, reject) => {
        const opening = indexedDB.open('inkson.station-connections.v1', 1);
        opening.onupgradeneeded = () => opening.result.createObjectStore('bindings');
        opening.onerror = () => reject(new Error('Cannot open Station trust storage'));
        opening.onblocked = () => reject(new Error('Station trust storage is blocked'));
        opening.onsuccess = () => {
            const db = opening.result;
            let tx;
            try { tx = db.transaction('bindings', 'readwrite', {durability: 'strict'}); }
            catch (error) { db.close(); reject(error); return; }
            const store = tx.objectStore('bindings');
            let conflict = null;
            tx.oncomplete = () => { db.close(); resolve(conflict); };
            tx.onabort = tx.onerror = () => { db.close(); reject(new Error('Station trust transaction failed')); };
            const request = store.get(key);
            request.onsuccess = () => {
                const current = request.result;
                if (current !== undefined && typeof current !== 'string') { tx.abort(); return; }
                if (expected !== undefined && expected !== null) {
                    if (current !== expected) {
                        tx.abort(); return;
                    }
                    store.put(candidate, key);
                } else if (current === undefined) {
                    store.add(candidate, key);
                } else if (current !== candidate) {
                    conflict = current;
                }
            };
        };
    });
}
"#)]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn station_connection_get(
        key: &str,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
    #[wasm_bindgen(catch)]
    async fn station_connection_cas(
        key: &str,
        candidate: &str,
        expected: Option<&str>,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn discovery_joins_an_inflight_read_retries_failure_and_isolates_origins() {
        let origin = "https://discovery-single-flight.example/";
        let other = "https://discovery-other-station.example/";
        let first = slot(origin, true, 10);
        let concurrent = slot(origin, true, 10);
        assert!(Arc::ptr_eq(&first, &concurrent));
        assert!(!Arc::ptr_eq(&first, &slot(other, false, 10)));
        assert!(
            first
                .get_or_try_init(|| async { Err::<CachedDescription, _>("offline") })
                .await
                .is_err()
        );
        let reads = std::cell::Cell::new(0);
        let fetch = || async {
            reads.set(reads.get() + 1);
            tokio::task::yield_now().await;
            STATION_HISTORY.observe(&binding.service_id, &descriptor.service_resolution)?;
            Ok::<_, anyhow::Error>(CachedDescription {
                checked_at: 10,
                description: ServiceDescribe::development(
                    arkret_sdk::Did::new("did:webvh:z6mkfixture:principal.example")?,
                    arkret_sdk::TrustDomainId::new("ak:trust_domain:principal.example")?,
                    arkret_sdk::ServiceKind::Station,
                    vec![],
                    vec![],
                ),
            })
        };
        let (one, two) = tokio::join!(
            first.get_or_try_init(fetch),
            concurrent.get_or_try_init(fetch)
        );
        assert!(std::ptr::eq(one.unwrap(), two.unwrap()));
        assert_eq!(reads.get(), 1);
        assert!(Arc::ptr_eq(&first, &slot(origin, false, 10)));
        let expired = slot(origin, false, 10 + DESCRIBE_REUSE_MS);
        assert!(!current(origin, &first));
        expired.get_or_try_init(fetch).await.unwrap();
        let next = slot(origin, true, 10 + DESCRIBE_REUSE_MS);
        assert!(!current(origin, &expired));
        assert!(!current(origin, &first));
        assert!(current(origin, &next));
    }

    fn binding() -> StationConnectionBinding {
        StationConnectionBinding {
            service_id: arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            base_url: "https://station.example/".into(),
            trust_domain: arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example")
                .unwrap(),
            authentication_metadata: arkret_sdk::AuthenticationMetadata::minimal(),
        }
    }

    #[test]
    fn accepted_station_read_never_discovers_or_replaces_a_pin() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("connections.json");
        let original = binding();
        assert!(load_native(&path, &original.base_url).is_err());
        assert!(!path.exists());
        store_native(&path, &original, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert_eq!(load_native(&path, &original.base_url).unwrap(), original);
        assert!(load_native(&path, "https://other.example/").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut malformed = std::collections::BTreeMap::new();
        let mut wrong_origin = original.clone();
        wrong_origin.base_url = "https://other.example/".into();
        malformed.insert(original.base_url.clone(), wrong_origin);
        std::fs::write(&path, serde_json::to_vec(&malformed).unwrap()).unwrap();
        assert!(load_native(&path, &original.base_url).is_err());
        std::fs::write(&path, b"corrupt").unwrap();
        assert!(load_native(&path, &original.base_url).is_err());
    }

    #[test]
    fn station_trust_survives_reload_and_rejects_changed_authentication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connections.json");
        let original = binding();
        store_native(&path, &original, None).unwrap();
        store_native(&path, &original, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let mut changed = original.clone();
        changed.trust_domain = arkret_sdk::TrustDomainId::new("ak:trust_domain:changed").unwrap();
        let error = store_native(&path, &changed, None).unwrap_err();
        assert!(error.downcast_ref::<ConnectionTrustChange>().is_some());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn station_trust_corruption_and_io_failure_are_not_first_contact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connections.json");
        std::fs::write(&path, b"broken").unwrap();
        assert!(store_native(&path, &binding(), None).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"broken");
        assert!(store_native(&path.join("impossible"), &binding(), None).is_err());
    }

    #[test]
    fn station_trust_concurrent_first_contact_has_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connections.json");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|index| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut candidate = binding();
                    candidate.trust_domain =
                        arkret_sdk::TrustDomainId::new(format!("ak:trust_domain:domain{index}"))
                            .unwrap();
                    barrier.wait();
                    store_native(&path, &candidate, None).is_ok()
                })
            })
            .collect();
        let successes = handles
            .into_iter()
            .map(|handle| usize::from(handle.join().unwrap()))
            .sum::<usize>();
        assert_eq!(successes, 1);
    }

    #[test]
    fn station_trust_explicit_replacement_is_bound_to_reviewed_old_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connections.json");
        let old = binding();
        let mut new = old.clone();
        new.trust_domain = arkret_sdk::TrustDomainId::new("ak:trust_domain:new").unwrap();
        store_native(&path, &old, None).unwrap();
        store_native(&path, &new, Some(&old)).unwrap();
        assert!(store_native(&path, &old, Some(&old)).is_err());
        store_native(&path, &new, None).unwrap();
    }
}
