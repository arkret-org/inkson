//! Mobile host-bridge delegation: [`HostSecretBridge`] trait,
//! the process-wide bridge registry, and [`HostBridgeSecureKeyStore`].

use std::sync::Arc;

use arkret_sdk::KeyBytes;
use garth::SecureKeyStoreBackendInfo;

use super::{SecureKeyStore, SecureKeyStoreError};

#[cfg(not(target_arch = "wasm32"))]
pub(super) type HostStoreFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub(super) type HostStoreFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>;

/// Mobile **host-bridge** delegation pattern for
/// Android Keystore + iOS Keychain access.
///
/// The mobile-platform FFI surface (JNI on Android,
/// `Security.framework` on iOS) cannot be cleanly initialised from
/// inside inkson alone — the Android Keystore path needs a `JNIEnv`
/// that's only valid on the current Java thread, and iOS Keychain
/// access against `kSecClassGenericPassword` needs Objective-C
/// runtime + an app-level entitlement. Both of those are owned by
/// the host runtime (mobile Glory shell + the platform-native shell that
/// embeds it).
///
/// We solve this by inverting the relationship: instead of inkson
/// linking against a mobile FFI crate, inkson exposes a
/// [`HostSecretBridge`] trait that the host implements and registers
/// via [`install_host_secret_bridge`]. When
/// [`super::default_secure_key_store`] runs on `target_os = "android"` or
/// `"ios"`, it constructs a [`HostBridgeSecureKeyStore`] that delegates
/// every store/get/delete through the installed bridge. The bridge
/// implementation lives in the host runtime where it has access to
/// `JNIEnv` / Security.framework.
///
/// Missing mobile bridges fail closed.
///
/// The host implementation contract:
///
/// * **Android** — bridge methods call into a Java class (`com.arkret.inkson.SecureKeyStoreBridge`
///   or similar) via JNI. That class proxies to `java.security.KeyStore` with provider
///   `"AndroidKeyStore"`, aliasing entries as `"<service_name>:<key>"`. AES-256-GCM is the
///   recommended cipher; the platform Keystore can be configured to require user authentication /
///   biometrics before the key is unsealed.
/// * **iOS** — bridge methods call into Objective-C / Swift code that invokes `SecItemAdd`,
///   `SecItemCopyMatching`, and `SecItemDelete` against `kSecClassGenericPassword` keychain items.
///   `kSecAttrService` is set to `service_name`, `kSecAttrAccount` is set to the entry key.
///   `kSecAttrAccessible` defaults to `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so secrets
///   do NOT propagate through iCloud Keychain.
///
/// Both bridges MUST be safe to call from arbitrary threads
/// (the trait demands `Send + Sync`). On Android that means each
/// call attaches the current thread to the JavaVM before issuing
/// JNI calls; on iOS Keychain Services is already thread-safe.
pub trait HostSecretBridge: Send + Sync {
    /// Persist `value` under `(service_name, key)` in the platform
    /// secure store. Overwrites silently when the alias already
    /// exists.
    fn put(&self, service_name: &str, key: &str, value: &[u8]) -> Result<(), SecureKeyStoreError>;

    /// Load the secret under `(service_name, key)`. Returns `Ok(None)`
    /// when the alias is absent. Read the committed host store on every call;
    /// returning an instance cache cannot implement durable coordination.
    fn get(
        &self,
        service_name: &str,
        key: &str,
    ) -> Result<Option<arkret_sdk::KeyBytes>, SecureKeyStoreError>;

    /// Remove the secret. Idempotent — deleting an absent alias
    /// returns `Ok(())`.
    fn delete(&self, service_name: &str, key: &str) -> Result<(), SecureKeyStoreError>;

    /// Compare the exact committed bytes and durably replace them.
    /// `None` expects absence. Every host put/delete/CAS must share a real
    /// cross-process OS lock or native transaction. A process mutex or a get
    /// followed by put does not implement this port. No fallback is allowed.
    fn compare_exchange(
        &self,
        service_name: &str,
        key: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool, SecureKeyStoreError>;

    /// Optional human-readable label surfaced via
    /// [`SecureKeyStore::backend_name`]. Default is
    /// `"host-bridge"`; hosts override to e.g. `"android-keystore"`
    /// or `"ios-keychain"` so diagnostic UI can distinguish them.
    fn backend_label(&self) -> &'static str {
        "host-bridge"
    }

    /// Check the native unlock session. Serialize concurrent unlocks,
    /// prompt only on expiry, revoke on device lock or backgrounding,
    /// and fail on cancellation. Enforce policy again inside native operations.
    fn ensure_unlocked(&self, service_name: &str) -> Result<(), SecureKeyStoreError>;
}

static HOST_SECRET_BRIDGE: std::sync::OnceLock<Arc<dyn HostSecretBridge>> =
    std::sync::OnceLock::new();

/// Register a [`HostSecretBridge`] implementation. Idempotent — the
/// first call wins; subsequent calls are no-ops and return `false`.
/// Hosts MUST call this **before** any secure-store consumer runs
/// (typically in the platform glue's `init()` hook before mounting
/// the Glory app).
///
/// Returns `true` on first install, `false` if a bridge was already
/// registered. The "first-write-wins" semantics match how the
/// Android `JavaVM` reference works: there is exactly one host
/// runtime per process, and re-registering would race against
/// in-flight secret reads.
pub fn install_host_secret_bridge(bridge: Arc<dyn HostSecretBridge>) -> bool {
    HOST_SECRET_BRIDGE.set(bridge).is_ok()
}

/// Test/diagnostic helper: did the host install a secret bridge?
pub fn host_secret_bridge_installed() -> bool {
    HOST_SECRET_BRIDGE.get().is_some()
}

/// [`SecureKeyStore`] implementation that delegates every operation
/// through the installed [`HostSecretBridge`]. Constructed by
/// [`super::default_secure_key_store`] on `target_os = "android"` and
/// `"ios"` when a bridge is registered; falls back to
/// [`super::MemorySecureKeyStore`] otherwise.
#[derive(Clone)]
pub struct HostBridgeSecureKeyStore {
    service_name: String,
    bridge: Arc<dyn HostSecretBridge>,
}

impl HostBridgeSecureKeyStore {
    /// Build a store that funnels calls through the supplied bridge.
    /// Use [`HostBridgeSecureKeyStore::from_installed`] when the
    /// bridge has been registered via
    /// [`install_host_secret_bridge`].
    pub fn new(service_name: impl Into<String>, bridge: Arc<dyn HostSecretBridge>) -> Self {
        Self {
            service_name: service_name.into(),
            bridge,
        }
    }

    /// Build a store backed by the currently-installed host bridge.
    /// Returns `None` when no bridge has been registered yet.
    pub fn from_installed(service_name: impl Into<String>) -> Option<Self> {
        let bridge = HOST_SECRET_BRIDGE.get()?.clone();
        Some(Self {
            service_name: service_name.into(),
            bridge,
        })
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }
}

impl std::fmt::Debug for HostBridgeSecureKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostBridgeSecureKeyStore")
            .field("service_name", &self.service_name)
            .field("bridge", &self.bridge.backend_label())
            .finish()
    }
}

impl SecureKeyStore for HostBridgeSecureKeyStore {
    fn store_secret_bytes(&self, key: &str, value: &[u8]) -> Result<(), SecureKeyStoreError> {
        self.bridge.ensure_unlocked(&self.service_name)?;
        self.bridge.put(&self.service_name, key, value)
    }

    fn get_secret_bytes(&self, key: &str) -> Result<Option<KeyBytes>, SecureKeyStoreError> {
        self.bridge.ensure_unlocked(&self.service_name)?;
        self.bridge.get(&self.service_name, key)
    }
    fn read_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
    ) -> HostStoreFuture<'a, Result<Option<KeyBytes>, SecureKeyStoreError>> {
        Box::pin(async move { self.get_secret_bytes(key) })
    }

    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
    ) -> HostStoreFuture<'a, Result<bool, SecureKeyStoreError>> {
        Box::pin(async move {
            self.bridge.ensure_unlocked(&self.service_name)?;
            self.bridge
                .compare_exchange(&self.service_name, key, expected, replacement)
        })
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecureKeyStoreError> {
        // Deletion is intentionally NOT biometric-gated — letting users
        // remove an entry without re-auth lets them recover from a lost
        // biometric (e.g. enrolled fingerprint removed) without being
        // permanently locked out of overwriting the key.
        self.bridge.delete(&self.service_name, key)
    }

    fn list_secret_keys(&self, _prefix: Option<&str>) -> Result<Vec<String>, SecureKeyStoreError> {
        // The `HostSecretBridge` FFI contract has no enumeration port, so the
        // platform keystore behind it cannot be enumerated from here.
        Err(SecureKeyStoreError::Unsupported(
            "host-bridge backend does not support secret key enumeration",
        ))
    }

    fn backend_info(&self) -> SecureKeyStoreBackendInfo {
        SecureKeyStoreBackendInfo {
            // Preserved verbatim: flows from the bridge label so diagnostic UI
            // can distinguish Android Keystore vs iOS Keychain.
            name: self.bridge.backend_label(),
            // Android Keystore / iOS Keychain are hardware-backed, non-exportable.
            hardware_backed: true,
            exportable: false,
        }
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(super) struct UnavailableMobileStore;
#[cfg(any(target_os = "android", target_os = "ios"))]
impl SecureKeyStore for UnavailableMobileStore {
    fn store_secret_bytes(&self, _: &str, _: &[u8]) -> Result<(), SecureKeyStoreError> {
        Err(SecureKeyStoreError::Unsupported(
            "mobile secret bridge unavailable",
        ))
    }
    fn get_secret_bytes(&self, _: &str) -> Result<Option<KeyBytes>, SecureKeyStoreError> {
        Err(SecureKeyStoreError::Unsupported(
            "mobile secret bridge unavailable",
        ))
    }
    fn delete_secret(&self, _: &str) -> Result<(), SecureKeyStoreError> {
        Err(SecureKeyStoreError::Unsupported(
            "mobile secret bridge unavailable",
        ))
    }
    fn list_secret_keys(&self, _: Option<&str>) -> Result<Vec<String>, SecureKeyStoreError> {
        Err(SecureKeyStoreError::Unsupported(
            "mobile secret bridge unavailable",
        ))
    }
    fn backend_info(&self) -> SecureKeyStoreBackendInfo {
        SecureKeyStoreBackendInfo {
            name: "mobile-unavailable",
            hardware_backed: false,
            exportable: false,
        }
    }
}
