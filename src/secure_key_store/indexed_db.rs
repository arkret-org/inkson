//! wasm32-only IndexedDB + non-extractable SubtleCrypto
//! [`SecureKeyStore`] tier and its async initialization path.

#![cfg(target_arch = "wasm32")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arkret_sdk::KeyBytes;
use garth::SecureKeyStoreBackendInfo;

use super::{SecureKeyStore, SecureKeyStoreError, WASM_INDEXEDDB_SECURE_KEY_STORE};
pub(crate) mod current_index_backend;

type IdbEventCallback = std::rc::Rc<
    std::cell::RefCell<Option<wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>>>,
>;
type IdbTimeoutCallback =
    std::rc::Rc<std::cell::RefCell<Option<wasm_bindgen::closure::Closure<dyn FnMut()>>>>;

struct IdbRequestGuard {
    request: web_sys::IdbRequest,
    open_request: Option<web_sys::IdbOpenDbRequest>,
    window: web_sys::Window,
    timer: std::rc::Rc<std::cell::Cell<Option<i32>>>,
    _events: Vec<IdbEventCallback>,
    _timeout: IdbTimeoutCallback,
}

impl Drop for IdbRequestGuard {
    fn drop(&mut self) {
        self.request.set_onsuccess(None);
        self.request.set_onerror(None);
        if let Some(request) = &self.open_request {
            request.set_onblocked(None);
        }
        if let Some(handle) = self.timer.take() {
            self.window.clear_timeout_with_handle(handle);
        }
    }
}

/// wasm32 IndexedDB-backed secret store that upgrades the wrapping-key
/// tier from the `localStorage` byte seed to a SubtleCrypto-derived
/// **non-extractable** AES-GCM key.
///
/// ## Threat model improvement over [`LocalStorageSecureKeyStore`]
///
/// LocalStorageSecureKeyStore (H2) keeps both the wrapping seed (32
/// random bytes) AND every wrapped secret in `localStorage` under the
/// same origin. An attacker who can read the localStorage blob — via
/// a backup dump, a misconfigured browser extension, a developer-tools
/// clipboard, or a same-origin XSS — gets the seed alongside the
/// ciphertext and decrypts everything offline.
///
/// IndexedDbSecureKeyStore (H6) splits the layers:
///
///   1. The wrapping key is derived once via `SubtleCrypto.deriveKey` with `extractable: false`.
///      The derived `CryptoKey` lives in the browser's SubtleCrypto subsystem; even
///      `crypto.subtle.exportKey(...)` against it rejects.
///   2. The persisted form of the wrapping key — needed to recover across page reloads — is the
///      `CryptoKey` *object* itself, stashed in IndexedDB via structured clone. IndexedDB preserves
///      the `extractable: false` attribute on round-trip.
///   3. Encrypted entries (AES-GCM ciphertext + 12-byte IV) live in a separate IndexedDB object
///      store, keyed by `service_name`/`key`.
///
/// A disk dump now yields ciphertext + an unusable key handle.
/// Recovering plaintext requires running JS in the same origin and
/// calling `crypto.subtle.decrypt(...)`. The
/// `LocalStorageSecureKeyStore` floor stays available as a fallback
/// for browsers / contexts where IndexedDB is denied (private-mode
/// Firefox, file:// URLs, etc.).
///
/// ## Sync trait surface against async storage
///
/// SubtleCrypto and IndexedDB are Promise-based; the
/// [`SecureKeyStore`] trait is sync. The store resolves this via a
/// two-phase model:
///
///   * [`IndexedDbSecureKeyStore::new_async`] (async, called once at app startup) opens the
///     database, derives or loads the wrapping key, and decrypts every existing entry into an
///     in-process `HashMap`. This is the only async path.
///   * Sync trait methods read from / write to the cache directly. Writes additionally spawn a
///     `wasm_bindgen_futures::spawn_local` task that re-encrypts and persists the change to
///     IndexedDB. Failures are logged but do not block the caller (mirrors the `localStorage`
///     failure mode, where a quota-exceeded `setItem` also can't be reported through a sync trait).
///
/// Result: an in-flight write to IndexedDB that doesn't complete
/// before a page-unload is lost. Production callers tolerate this
/// because the data is re-derivable on next login (OIDC refresh
/// token, push registration grant, etc.).
pub struct IndexedDbSecureKeyStore {
    service_name: String,
    db_name: String,
    cache: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    mutations: Arc<Mutex<HashMap<String, u64>>>,
    write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Non-extractable AES-GCM CryptoKey, cloned cheaply via JsValue
    /// reference counting. Used by spawn_local persistence tasks. The
    /// The boundary enforces same-thread access at runtime while satisfying
    /// process-level trait-object bounds without local unsafe code.
    crypto_key: IndexedDbSendBoundary<wasm_bindgen::JsValue>,
    /// Cached `IdbDatabase` handle reused across every persistence
    /// write/delete. The connection is opened once at `new_async` time
    /// and shared for the lifetime of the store so each `spawn_local`
    /// callback inside `store_secret` / `delete_secret` does not have to
    /// reopen IndexedDB (and re-run `onupgradeneeded` checks) on every
    /// write.
    db: IndexedDbSendBoundary<web_sys::IdbDatabase>,
}

/// wasm32-only wrapper that keeps JS handles on their creating thread.
/// `SendWrapper` checks every dereference/drop and panics if a future
/// multi-threaded host moves the handle across threads.
#[derive(Clone)]
struct IndexedDbSendBoundary<T>(send_wrapper::SendWrapper<std::sync::Arc<T>>);

mod idb_write_committed;
mod load_or_derive_wrapping_key;
mod write_lock;

impl std::fmt::Debug for IndexedDbSecureKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexedDbSecureKeyStore")
            .field("service_name", &self.service_name)
            .field("db_name", &self.db_name)
            .field(
                "cache_entries",
                &self.cache.lock().map(|g| g.len()).unwrap_or(0),
            )
            .field("crypto_key", &"<non-extractable CryptoKey>")
            .finish()
    }
}

impl SecureKeyStore for IndexedDbSecureKeyStore {
    fn store_secret_bytes(&self, key: &str, value: &[u8]) -> Result<(), SecureKeyStoreError> {
        // Authenticated client construction may publish the same DPoP/session
        // material on every request. Advancing the per-key revision for an
        // identical value continuously supersedes the previous async commit;
        // under a live subscribe loop there may never be a final writer, which
        // can starve unrelated durable entries in the same IndexedDB store.
        // Treat byte-identical publication as the idempotent no-op it is.
        if self
            .cache
            .lock()
            .map_err(|err| SecureKeyStoreError::Backend(format!("cache lock: {err}")))?
            .get(key)
            .is_some_and(|current| current.as_slice() == value)
        {
            return Ok(());
        }
        let revision = self.begin_mutation(key)?;
        let mutations = self.mutations.clone();
        let write_lock = self.write_lock(key)?;
        // The byte-store contract includes binary MLS secrets. AES-GCM wraps
        // their exact bytes; text callers use the same representation.
        {
            let mut guard = self
                .cache
                .lock()
                .map_err(|err| SecureKeyStoreError::Backend(format!("cache lock: {err}")))?;
            guard.insert(key.to_owned(), value.to_owned());
        }
        // Fire-and-forget persistence. Failures are logged; the cache
        // already has the new value so subsequent reads succeed even
        // if the write loses out to a page-unload race. Callers that publish
        // dependent remote state must use `store_secret_bytes_durable`.
        //
        // Reuse the cached `IdbDatabase` handle instead of opening a
        // fresh one per write.
        let key_for_async = key.to_owned();
        let value_for_async = value.to_owned();
        let crypto_key = self.crypto_key.clone();
        let db = self.db.clone();
        wasm_bindgen_futures::spawn_local(async move {
            match Self::persist_entry_value(
                &db.0,
                &crypto_key.0,
                &key_for_async,
                &value_for_async,
                &mutations,
                revision,
                &write_lock,
            )
            .await
            {
                Ok(()) => {}
                Err(err) => {
                    tracing::warn!(?err, key=%key_for_async, "indexedDB persist failed");
                }
            }
        });
        Ok(())
    }

    fn store_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SecureKeyStoreError>> + 'a>>
    {
        Box::pin(async move {
            // AWAIT the real IndexedDB put: unlike `store_secret_bytes`'s
            // fire-and-forget `spawn_local`, this resolves only after the value
            // is durably committed, closing the unload-race window. Used by
            // callers that must guarantee durability before a remote party
            // depends on the secret (e.g. the MLS KeyPackage init key before the
            // KeyPackage is advertised to the server).
            let revision = self.begin_mutation(key)?;
            let write_lock = self.write_lock(key)?;
            Self::persist_entry_value(
                &self.db.0,
                &self.crypto_key.0,
                key,
                value,
                &self.mutations,
                revision,
                &write_lock,
            )
            .await?;
            // A durable caller must never observe an uncommitted value through
            // the process cache. Publish it only after IndexedDB confirms the
            // transaction, and propagate a poisoned cache lock as a failure.
            self.cache
                .lock()
                .map_err(|err| SecureKeyStoreError::Backend(format!("cache lock: {err}")))?
                .insert(key.to_owned(), value.to_owned());
            Ok(())
        })
    }

    fn get_secret_bytes(&self, key: &str) -> Result<Option<KeyBytes>, SecureKeyStoreError> {
        let guard = self
            .cache
            .lock()
            .map_err(|err| SecureKeyStoreError::Backend(format!("cache lock: {err}")))?;
        Ok(guard.get(key).map(|value| KeyBytes::new(value.clone())))
    }

    fn read_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<KeyBytes>, SecureKeyStoreError>> + 'a>,
    > {
        Box::pin(async move {
            let value = Self::idb_get_value(&self.db.0, Self::OBJECT_STORE_ENTRIES, key).await?;
            match value {
                Some(value) => Ok(Some(KeyBytes::new(
                    Self::subtle_decrypt(&self.crypto_key.0, &Self::packed_entry(&value)?).await?,
                ))),
                None => Ok(None),
            }
        })
    }

    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, SecureKeyStoreError>> + 'a>>
    {
        Box::pin(self.compare_exchange_entry(key, expected, replacement, &[]))
    }

    fn compare_exchange_records_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
        records: &'a [(String, Option<Vec<u8>>)],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, SecureKeyStoreError>> + 'a>>
    {
        Box::pin(self.compare_exchange_entry(key, expected, replacement, records))
    }

    fn list_secret_keys(&self, prefix: Option<&str>) -> Result<Vec<String>, SecureKeyStoreError> {
        let guard = self
            .cache
            .lock()
            .map_err(|err| SecureKeyStoreError::Backend(format!("cache lock: {err}")))?;
        Ok(guard
            .keys()
            .filter(|key| prefix.is_none_or(|prefix| key.starts_with(prefix)))
            .cloned()
            .collect())
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecureKeyStoreError> {
        let revision = self.begin_mutation(key)?;
        let mutations = self.mutations.clone();
        let write_lock = self.write_lock(key)?;
        {
            let mut guard = self
                .cache
                .lock()
                .map_err(|err| SecureKeyStoreError::Backend(format!("cache lock: {err}")))?;
            guard.remove(key);
        }
        // Reuse the cached `IdbDatabase` handle for the spawned delete.
        let key_for_async = key.to_owned();
        let db = self.db.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let _write_guard = write_lock.lock().await;
            if Self::check_mutation(&mutations, &key_for_async, revision).is_err() {
                return;
            }
            if let Err(err) =
                Self::idb_delete_value(&db.0, Self::OBJECT_STORE_ENTRIES, &key_for_async).await
            {
                tracing::warn!(?err, key=%key_for_async, "indexedDB delete failed");
            }
        });
        Ok(())
    }

    fn delete_secret_durable<'a>(
        &'a self,
        key: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SecureKeyStoreError>> + 'a>>
    {
        Box::pin(async move {
            let revision = self.begin_mutation(key)?;
            let write_lock = self.write_lock(key)?;
            let _write_guard = write_lock.lock().await;
            Self::check_mutation(&self.mutations, key, revision)?;
            Self::idb_delete_value(&self.db.0, Self::OBJECT_STORE_ENTRIES, key).await?;
            Self::check_mutation(&self.mutations, key, revision)?;
            self.cache
                .lock()
                .map_err(|err| SecureKeyStoreError::Backend(format!("cache lock: {err}")))?
                .remove(key);
            Ok(())
        })
    }

    fn backend_info(&self) -> SecureKeyStoreBackendInfo {
        SecureKeyStoreBackendInfo {
            // Preserved verbatim: `require_wasm_indexeddb_ed25519_seed_store`
            // matches on this exact name to gate seed-grade material to this tier.
            name: "indexed_db_subtle_aes_gcm",
            // The AES-GCM wrapping key is derived non-extractable in SubtleCrypto,
            // so ciphertext at rest is not user-exportable, but the key is not
            // hardware-backed (PBKDF2 over an origin-scoped seed).
            hardware_backed: false,
            exportable: false,
        }
    }
}

/// wasm32-only async IndexedDB initialization path.
///
/// The boot sequence on wasm32 looks like:
///
///   1. App `main` calls [`super::default_secure_key_store`] synchronously and receives a
///      [`LocalStorageSecureKeyStore`]. This unblocks first paint without waiting on
///      IndexedDB/SubtleCrypto.
///   2. App `main` then `spawn_local`s an async task that calls
///      `initialize_wasm_secure_key_store_async(service_name).await`, which returns either:
///        * `Ok(Some(store))` — a fully-initialised [`IndexedDbSecureKeyStore`] installed as the
///          process-wide default returned by [`super::default_secure_key_store`].
///        * `Ok(None)` — IndexedDB or SubtleCrypto were unavailable (private-mode Firefox, file://
///          origin, Tor Browser hardened). Keep the LocalStorage store only for non-signing
///          secrets; signer bootstrap remains fail-closed.
///        * `Err(...)` — backend failure during init. Caller should log and keep the LocalStorage
///          store only for non-signing secrets.
///
/// Returning `Option<Arc<...>>` rather than panicking on
/// "browser doesn't support this" mirrors the rest of the secure
/// key store contract (sync `default_secure_key_store` also falls
/// back to `MemorySecureKeyStore` rather than crashing).
pub async fn initialize_wasm_secure_key_store_async(
    service_name: &str,
) -> Result<Option<Arc<dyn SecureKeyStore + Send + Sync>>, SecureKeyStoreError> {
    // Idempotent: if the upgraded IndexedDB store is already installed, return
    // it instead of building a SECOND one. A second `new_async` re-runs
    // `load_or_derive_wrapping_key`, and a mistimed derive would overwrite the
    // persisted `primary` wrapping key with a fresh random-salt one — orphaning
    // every entry the first store encrypted (decrypt fails with `OperationError`
    // on the next load, silently dropping secrets like the MLS KeyPackage init
    // key). `ensure_wasm_secure_key_store_ready` guards its own call site, but
    // `upgrade_*` is also invoked directly (app boot), so it must guard too.
    if let Some(store) = WASM_INDEXEDDB_SECURE_KEY_STORE.get() {
        IndexedDbSecureKeyStore::trace_bootstrap_stage("reuse initialized backend");
        return Ok(Some(store.clone()));
    }
    static INIT_MUTEX: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    IndexedDbSecureKeyStore::trace_bootstrap_stage("wait for initialization lock");
    let _init_guard = INIT_MUTEX
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    IndexedDbSecureKeyStore::trace_bootstrap_stage("initialization lock acquired");
    if let Some(store) = WASM_INDEXEDDB_SECURE_KEY_STORE.get() {
        IndexedDbSecureKeyStore::trace_bootstrap_stage("reuse backend initialized by waiter");
        return Ok(Some(store.clone()));
    }
    // Probe for SubtleCrypto first — older browsers / file:// origins
    // expose `crypto` but not `crypto.subtle`. We can't reasonably
    // recover from a missing SubtleCrypto, so return `Ok(None)` and
    // let the caller keep the LocalStorage fallback.
    if !indexeddb_and_subtle_available() {
        tracing::info!("IndexedDB or SubtleCrypto unavailable; keeping LocalStorage store");
        return Ok(None);
    }
    let store = IndexedDbSecureKeyStore::new_async(service_name).await?;
    // `IndexedDbSecureKeyStore` is genuinely `Send + Sync` (its `!Send` JS handles
    // ride inside `IndexedDbSendBoundary`), so it can inhabit the process-global
    // `OnceLock` while remaining available through the secure-store port.
    let store = Arc::new(store);
    let _ = WASM_INDEXEDDB_SECURE_KEY_STORE.set(store.clone());
    Ok(Some(store))
}

fn indexeddb_and_subtle_available() -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    let idb_present = window.indexed_db().ok().flatten().is_some();
    // `crypto.subtle()` on web_sys returns a `SubtleCrypto` directly
    // (no `Result` / `Option`), but the underlying property access
    // panics on browsers that don't expose it. Probe by catching the
    // JS-side `undefined` via a runtime check: convert the SubtleCrypto
    // reference into a JsValue and verify it's not undefined / null.
    let subtle_present = window
        .crypto()
        .map(|c| {
            let subtle: wasm_bindgen::JsValue = c.subtle().into();
            !subtle.is_undefined() && !subtle.is_null()
        })
        .unwrap_or(false);
    if !(idb_present && subtle_present) {
        tracing::warn!(
            target: "secure_store",
            idb_present,
            subtle_present,
            "indexeddb_and_subtle_available()=false — secure store cannot upgrade to IndexedDb tier (this forces Ok(None) and breaks all account secrets)"
        );
    }
    idb_present && subtle_present
}
