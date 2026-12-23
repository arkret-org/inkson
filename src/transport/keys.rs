//! Typed keys/device transport helpers.
//!
//! These are the pure-passthrough key/device read operations that used to live
//! as thin inherent methods on [`crate::transport::TransportClient`]. They build a typed SDK
//! request body (and do input validation) and call the shared SDK
//! `http-client::Client` directly. Call sites reach them through
//! [`crate::transport::auth::with_authed_sdk_client`] (or, for existing receivers,
//! `crate::transport::keys::<name>(&recv.sdk_http_client()?, …)`), which
//! keeps the session-refresh + terminal-session classification identical to the
//! old facade path while dropping the per-domain facade method.
//!
//! The key-backup / recovery / device-pairing / device-revoke methods and the
//! device-message pull loop (receive / ack / cursor) carry signing,
//! trust-anchor, or durable cursor semantics and remain inherent `TransportClient`
//! methods. Plain one-shot device-message sends remain transport writes; the
//! caller prepares any signed content before dispatch.

use std::sync::{Arc, LazyLock, Mutex, Weak};

use crate::models::KeysQueryResponseBody;

// A background probe can finish after a newer foreground lookup. Serialize
// the read through verification and durable pin advancement for that device.
// Other accounts and devices remain independent. Never accept a stale response.
fn projection_lock(
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> Arc<tokio::sync::Mutex<()>> {
    type Locks = std::collections::BTreeMap<
        (arkret_sdk::AccountId, arkret_sdk::DeviceId),
        Weak<tokio::sync::Mutex<()>>,
    >;
    static LOCKS: LazyLock<Mutex<Locks>> = LazyLock::new(|| Mutex::new(Locks::new()));
    let mut locks = LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.retain(|_, value| value.strong_count() != 0);
    let slot = locks.entry((account.clone(), device.clone())).or_default();
    if let Some(lock) = slot.upgrade() {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    *slot = Arc::downgrade(&lock);
    lock
}

pub async fn query_keys(
    http: &arkret_sdk::http_client::Client,
    account_id: &arkret_sdk::AccountId,
    device_id: &str,
) -> anyhow::Result<KeysQueryResponseBody> {
    Ok(query_verified_device(http, account_id, device_id).await?.0)
}

pub(crate) async fn query_verified_device(
    http: &arkret_sdk::http_client::Client,
    account_id: &arkret_sdk::AccountId,
    device_id: &str,
) -> anyhow::Result<(
    KeysQueryResponseBody,
    Option<arkret_wire::EndpointAuthBundleEntry>,
)> {
    account_id.validate()?;
    let device_id = arkret_sdk::DeviceId::new(device_id.to_owned())
        .map_err(|err| anyhow::anyhow!("invalid device_id `{device_id}`: {err}"))?;
    let body = arkret_models_crypto::KeysQueryRequestBody {
        device_key_selectors: vec![arkret_models_crypto::QueryAccountDeviceSelector {
            account_id: account_id.clone(),
            device_ids: vec![device_id.clone()],
        }],
        timeout_ms: None,
    };
    let lock = projection_lock(account_id, &device_id);
    let _guard = lock.lock().await;
    let outcome = http.keys_query(&body).await?;
    let entry = if outcome
        .device_keys
        .iter()
        .any(|row| !row.device_keys.is_empty())
    {
        Some(
            garth::endpoint_auth::verified_directory_device(
                crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
                account_id,
                &device_id,
                &outcome,
                arkret_canonical::Timestamp::now(),
            )
            .await?,
        )
    } else {
        None
    };
    Ok((outcome, entry))
}

/// List the principal's active devices from the spec account viewer
/// (`GET /_arkret/self/account/viewer`). Returns the raw JSON response
/// shape with `devices[]`; the settings UI derives "current device" from
/// the first device when the viewer projection has no explicit current
/// marker.
pub async fn list_devices(
    http: &arkret_sdk::http_client::Client,
) -> anyhow::Result<arkret_sdk::AccountView> {
    http.account_viewer()
        .await
        .map_err(|error| anyhow::anyhow!("list devices: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_projection_reads_are_ordered_only_for_the_exact_holder() {
        let account = crate::test_support::authority("did:web:keys-a.example");
        let other = crate::test_support::authority("did:web:keys-b.example");
        let a =
            arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001").unwrap();
        let b =
            arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000002").unwrap();
        let first = projection_lock(&account, &a);
        let guard = first.lock().await;
        let second = projection_lock(&account, &a);
        assert!(second.try_lock().is_err());
        assert!(projection_lock(&other, &a).try_lock().is_ok());
        assert!(projection_lock(&account, &b).try_lock().is_ok());
        drop(guard);
        assert!(second.try_lock().is_ok());
    }
}
