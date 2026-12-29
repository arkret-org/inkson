//! Production OS / Web Push token providers.
//!
//! ═══════════════════════════════════════════════════════════════════════════
//! Real OS / Web Push token integration.
//!
//! `PushTokenProvider` is the production trait callers register at boot to
//! resolve the platform-specific push token used by `register_device`. The
//! crate ships three concrete impls:
//!
//! * `WebPushTokenProvider` — drives `navigator.serviceWorker.register` + `pushManager.subscribe({
//!   userVisibleOnly: true, applicationServerKey })` on wasm32 targets. The VAPID
//!   `applicationServerKey` is supplied by the caller.
//! * `FcmPushTokenProvider` / `ApnsPushTokenProvider` — read tokens bridged by the native host or
//!   supplied through the documented local environment variables.
//!
//! `set_push_token_provider` installs one process-wide. Any production
//! push token MUST clear `ensure_production_register_request` — the
//! regression suite in `tests/dev_token_guard.rs` keeps that gate honest.
//! ═══════════════════════════════════════════════════════════════════════════
//!
//! Pure structural split out of `push::mod`; behaviour and visibility
//! are unchanged.

use std::sync::{Arc, Mutex, OnceLock};

/// Production push-token provider trait. One implementation
/// is installed at boot (`set_push_token_provider`); push-registration
/// callers go through it instead of manufacturing a token when no provider is
/// available.
///
/// `subscribe` is async because the Web Push provider has to await the
/// service-worker registration + `pushManager.subscribe(...)` promise,
/// and the FCM / APNs paths await OS-level async APIs. The method
/// returns the platform-specific token string the chime gateway expects:
///
/// * Web Push — JSON-encoded `PushSubscription` body (`endpoint`, `keys.p256dh`, `keys.auth`).
/// * FCM      — registration token returned by `getToken()`.
/// * APNs     — hex-encoded device token from `application:didRegister...`.
#[cfg_attr(not(target_arch = "wasm32"), allow(async_fn_in_trait))]
pub trait PushTokenProvider: Send + Sync {
    /// Platform identifier the provider serves (`web` / `fcm` / `apns`).
    fn platform(&self) -> &'static str;

    /// Resolve the current push token, blocking on platform setup if
    /// needed. Returns `Ok(None)` if the user denied notification
    /// permission — callers fall back to a deregistered state and the
    /// guard refuses to send a placeholder to the gateway.
    #[cfg(target_arch = "wasm32")]
    fn subscribe<'a>(
        &'a self,
        vapid_application_server_key: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + 'a>>;

    #[cfg(not(target_arch = "wasm32"))]
    fn subscribe(
        &self,
        vapid_application_server_key: Option<&str>,
    ) -> anyhow::Result<Option<String>>;
}

static PUSH_TOKEN_PROVIDER: OnceLock<Arc<dyn PushTokenProvider>> = OnceLock::new();

/// Install the process-wide push-token provider. Called once at boot —
/// subsequent calls are silently dropped.
pub fn set_push_token_provider(provider: Arc<dyn PushTokenProvider>) {
    let _ = PUSH_TOKEN_PROVIDER.set(provider);
}

/// Read the active provider, if any. Returns `None` until
/// [`set_push_token_provider`] runs.
pub fn push_token_provider() -> Option<Arc<dyn PushTokenProvider>> {
    PUSH_TOKEN_PROVIDER.get().cloned()
}

static FCM_PUSH_TOKEN: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static APNS_PUSH_TOKEN: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn fcm_token_slot() -> &'static Mutex<Option<String>> {
    FCM_PUSH_TOKEN.get_or_init(|| Mutex::new(None))
}

fn apns_token_slot() -> &'static Mutex<Option<String>> {
    APNS_PUSH_TOKEN.get_or_init(|| Mutex::new(None))
}

fn set_token(slot: &Mutex<Option<String>>, token: impl Into<String>) {
    let token = token.into();
    let value = (!token.trim().is_empty()).then(|| token.trim().to_owned());
    // COR-11: recover the inner data on lock poisoning rather than silently
    // no-op'ing. The critical section never panics and never `.await`s, so the
    // guarded `Option` is always consistent; treating a poisoned lock as fatal
    // would silently disable push-token bridging with no log trail.
    *slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
}

fn clear_token(slot: &Mutex<Option<String>>) {
    *slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

// Consumed only by the native (`not(wasm32)`) provider-token path
// below; the wasm build subscribes via the service worker instead.
#[cfg(not(target_arch = "wasm32"))]
fn read_token(slot: &Mutex<Option<String>>) -> Option<String> {
    // COR-11: recover the inner data on poisoning instead of degrading to `None`,
    // which would silently break push-token reads after an unrelated panic.
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Bridge a real Firebase Cloud Messaging registration token into the Rust
/// push layer. Android host code should call this after
/// `FirebaseMessaging.getInstance().getToken()` resolves. Desktop dev builds
/// may use the same hook to inject a token harvested by an external helper.
pub fn set_fcm_push_token(token: impl Into<String>) {
    set_token(fcm_token_slot(), token);
}

/// Clear the bridged FCM token, for example after the OS reports token
/// revocation or the user disables notifications.
pub fn clear_fcm_push_token() {
    clear_token(fcm_token_slot());
}

/// Bridge a real APNs device token into the Rust push layer. iOS/macOS host
/// code should call this from `didRegisterForRemoteNotificationsWithDeviceToken`.
pub fn set_apns_push_token(token: impl Into<String>) {
    set_token(apns_token_slot(), token);
}

/// Clear the bridged APNs token after revocation or notification opt-out.
pub fn clear_apns_push_token() {
    clear_token(apns_token_slot());
}

// Consumed only by the native (`not(wasm32)`) provider-token path.
#[cfg(not(target_arch = "wasm32"))]
fn normalize_provider_token(prefix: &str, token: &str) -> Option<String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expected = format!("{prefix}:");
    if trimmed
        .get(..expected.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(&expected))
    {
        return Some(trimmed.to_owned());
    }
    Some(format!("{prefix}:{trimmed}"))
}

#[cfg(not(target_arch = "wasm32"))]
fn env_provider_token(prefix: &str, names: &[&str]) -> Option<String> {
    names
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find_map(|value| normalize_provider_token(prefix, &value))
}

#[cfg(not(target_arch = "wasm32"))]
fn bridged_or_env_token(
    prefix: &str,
    slot: &Mutex<Option<String>>,
    env_names: &[&str],
) -> Option<String> {
    read_token(slot)
        .and_then(|value| normalize_provider_token(prefix, &value))
        .or_else(|| env_provider_token(prefix, env_names))
}

/// Identify the OS callback without consulting a development environment token.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
pub enum NativePushProvider {
    Fcm,
    Apns,
}

#[cfg(not(target_arch = "wasm32"))]
impl NativePushProvider {
    pub(super) fn installation(self) -> Option<(chime::PushPlatform, String)> {
        let (prefix, platform, slot) = match self {
            Self::Fcm => ("fcm", chime::PushPlatform::Android, fcm_token_slot()),
            Self::Apns => ("apns", chime::PushPlatform::Ios, apns_token_slot()),
        };
        let token = read_token(slot)?;
        let normalized = normalize_provider_token(prefix, &token)?;
        Some((platform, chime::hash_push_key(&normalized)))
    }
}

/// Real Web Push provider for wasm32 targets. Drives
/// registration of the worker alongside the application bootstrap and
/// `registration.pushManager.subscribe({ userVisibleOnly: true,
/// applicationServerKey })`. The VAPID public key is supplied by the
/// deployment via INKSON_VAPID_PUBLIC_KEY.
///
/// On non-wasm targets this struct exists but `subscribe` errors with
/// `Unsupported`; the FCM / APNs providers cover those paths.
#[derive(Clone, Debug)]
pub struct WebPushTokenProvider {
    service_worker_path: String,
}

impl Default for WebPushTokenProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl WebPushTokenProvider {
    /// Resolve relative to the shipped bootstrap, independently of the current SPA route.
    pub fn new() -> Self {
        Self {
            service_worker_path: "service-worker.js".to_owned(),
        }
    }

    #[cfg(test)]
    /// Override the service-worker registration path (e.g.
    /// `/sw.js` or a versioned URL with cache-busting).
    pub fn with_service_worker_path(mut self, path: impl Into<String>) -> Self {
        self.service_worker_path = path.into();
        self
    }

    /// Service-worker path the provider will register.
    pub fn service_worker_path(&self) -> &str {
        &self.service_worker_path
    }
}

impl PushTokenProvider for WebPushTokenProvider {
    fn platform(&self) -> &'static str {
        "web"
    }

    #[cfg(target_arch = "wasm32")]
    fn subscribe<'a>(
        &'a self,
        vapid_application_server_key: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + 'a>>
    {
        let sw_path = self.service_worker_path.clone();
        let vapid = vapid_application_server_key.map(ToOwned::to_owned);
        Box::pin(async move { web_push_subscribe(&sw_path, vapid.as_deref()).await })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn subscribe(
        &self,
        _vapid_application_server_key: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        anyhow::bail!(
            "WebPushTokenProvider only resolves on wasm32 — install Fcm/Apns provider for native"
        )
    }
}

/// Decode the VAPID base64url public key into the raw
/// 65-byte uncompressed P-256 representation the Web Push API expects in
/// `applicationServerKey`. The browser actually accepts a `Uint8Array`
/// (as well as a base64url string in some browsers), but the
/// interoperable contract is the byte array — we always produce that.
///
/// Accepts both standard base64 and base64url, with or without trailing
/// `=` padding. Returns an error on any non-alphabet byte so a malformed
/// describe payload surfaces as an explicit failure instead of silently
/// dropping the VAPID guarantee.
pub fn decode_vapid_application_server_key(value: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        anyhow::bail!("VAPID applicationServerKey is empty");
    }
    // Try URL-safe (the spec form) first, then standard as a fallback so
    // a deploy that copy-pasted from a non-URL-safe tool still works.
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(|_| {
            anyhow::anyhow!("VAPID applicationServerKey is not valid base64 / base64url")
        })?;
    // COR-10: a VAPID applicationServerKey is a P-256 public key in uncompressed
    // SEC1 form — 65 bytes (`0x04 || X(32) || Y(32)`). Reject anything else up
    // front so a malformed describe surfaces a clear error here instead of an
    // opaque browser promise rejection (and so `bytes.len() as u32` can never
    // truncate on 32-bit wasm).
    if bytes.len() != 65 {
        anyhow::bail!(
            "VAPID applicationServerKey must be a 65-byte uncompressed P-256 point, got {} bytes",
            bytes.len()
        );
    }
    if bytes[0] != 0x04 {
        anyhow::bail!(
            "VAPID applicationServerKey must start with 0x04 (uncompressed SEC1 point), got 0x{:02x}",
            bytes[0]
        );
    }
    Ok(bytes)
}

#[cfg(target_arch = "wasm32")]
async fn web_push_subscribe(
    service_worker_path: &str,
    vapid_application_server_key: Option<&str>,
) -> anyhow::Result<Option<String>> {
    use wasm_bindgen::prelude::*;
    #[wasm_bindgen(module = "/src/push/web_push.js")]
    extern "C" {
        #[wasm_bindgen(catch, js_name = subscribeWebPush)]
        async fn subscribe(path: &str, key: js_sys::Uint8Array) -> Result<JsValue, JsValue>;
    }
    let key = vapid_application_server_key
        .ok_or_else(|| anyhow::anyhow!("missing INKSON_VAPID_PUBLIC_KEY"))?;
    let bytes = decode_vapid_application_server_key(key)?;
    let value = subscribe(
        service_worker_path,
        js_sys::Uint8Array::from(bytes.as_slice()),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Web Push worker or subscription unavailable"))?;
    Ok(value.as_string())
}

/// FCM provider. Android host code feeds this provider via
/// [`set_fcm_push_token`] after Firebase returns a registration token; local
/// desktop/dev runs can inject the same value through `INKSON_FCM_PUSH_TOKEN`,
/// `FCM_PUSH_TOKEN`, or `CHASK_PUSH_KEY`.
#[derive(Clone, Debug, Default)]
pub struct FcmPushTokenProvider;

impl PushTokenProvider for FcmPushTokenProvider {
    fn platform(&self) -> &'static str {
        "fcm"
    }

    #[cfg(target_arch = "wasm32")]
    fn subscribe<'a>(
        &'a self,
        _vapid_application_server_key: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + 'a>>
    {
        Box::pin(async move { Ok(None) })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn subscribe(
        &self,
        _vapid_application_server_key: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        Ok(bridged_or_env_token(
            "fcm",
            fcm_token_slot(),
            &["INKSON_FCM_PUSH_TOKEN", "FCM_PUSH_TOKEN", "CHASK_PUSH_KEY"],
        ))
    }
}

/// APNs provider. iOS/macOS host code feeds this provider via
/// [`set_apns_push_token`] after APNs returns a device token; local runs can
/// inject it through `INKSON_APNS_PUSH_TOKEN`, `APNS_DEVICE_TOKEN`, or
/// `CHASK_PUSH_KEY`.
#[derive(Clone, Debug, Default)]
pub struct ApnsPushTokenProvider;

impl PushTokenProvider for ApnsPushTokenProvider {
    fn platform(&self) -> &'static str {
        "apns"
    }

    #[cfg(target_arch = "wasm32")]
    fn subscribe<'a>(
        &'a self,
        _vapid_application_server_key: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Option<String>>> + 'a>>
    {
        Box::pin(async move { Ok(None) })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn subscribe(
        &self,
        _vapid_application_server_key: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        Ok(bridged_or_env_token(
            "apns",
            apns_token_slot(),
            &[
                "INKSON_APNS_PUSH_TOKEN",
                "APNS_DEVICE_TOKEN",
                "CHASK_PUSH_KEY",
            ],
        ))
    }
}

/// Produce the platform push key by calling the active
/// [`PushTokenProvider`]. Returns `None` if no provider is installed or
/// the provider declined (permission denied / not yet ready). Callers
/// blend the result back into the existing acquisition path so the
/// `is_placeholder_push_key` guard still catches an empty fallback.
#[cfg(target_arch = "wasm32")]
pub async fn resolve_provider_push_token(
    vapid_application_server_key: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let Some(provider) = push_token_provider() else {
        return Ok(None);
    };
    provider.subscribe(vapid_application_server_key).await
}

#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_provider_push_token(
    vapid_application_server_key: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let Some(provider) = push_token_provider() else {
        return Ok(None);
    };
    provider.subscribe(vapid_application_server_key)
}
