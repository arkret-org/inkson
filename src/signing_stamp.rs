//! Inkson adapter for Garth's durable event-signing stamp allocator.

use arkret_wire::hlc_generator::HlcScope;
use garth::{StampFloor, StampFloorUpdate};

pub(crate) async fn issue_protocol_hlc(realm_id: &str) -> anyhow::Result<arkret_sdk::Hlc> {
    let realm = arkret_sdk::RealmId::new(realm_id.to_owned())?;
    issue_hlc(HlcScope::Realm(&realm)).await
}

/// Before the event-derived PCR/Realm exists, use the authenticated Station
/// service coordinate, not a synthetic Realm or the active signing key.
pub(crate) async fn issue_station_scoped_hlc(
    station_id: &arkret_sdk::DidCoreId,
) -> anyhow::Result<arkret_sdk::Hlc> {
    issue_hlc(HlcScope::Deployment(station_id)).await
}

const LOCAL_STAMP_FLOOR_KEY: &str = "inkson.hlc.local-node-floor.v1";

async fn issue_hlc(scope: HlcScope<'_>) -> anyhow::Result<arkret_sdk::Hlc> {
    #[cfg(test)]
    let store = TEST_STORE.with(Clone::clone);
    #[cfg(all(not(target_arch = "wasm32"), not(test)))]
    let store = native_local_node_key_store()?;
    #[cfg(all(target_arch = "wasm32", not(test)))]
    let store = crate::secure_key_store::ensure_wasm_secure_key_store_ready("inkson").await?;
    #[cfg(test)]
    let store = &store;
    #[cfg(not(test))]
    let store = store.as_ref();

    let secret = load_or_create_local_node_secret(store).await?;
    static GUARD: std::sync::OnceLock<arkret_wire::hlc_generator::HlcClockGuard> =
        std::sync::OnceLock::new();
    let now = crate::clock::now_unix_ms();
    GUARD
        .get_or_init(|| arkret_wire::hlc_generator::HlcClockGuard::new(now))
        .check(now, now)
        .inspect_err(|error| tracing::error!(%error,"HLC writes suspended"))?;
    let floor = advance_floor(store, now).await?;
    garth::hlc_from_scoped_floor(scope, &secret[..], floor).map_err(Into::into)
}

// One persistent floor for the instance, including all local accounts and tabs.
// A broader partition than Realm is safe and avoids reusing a full tuple even
// when two scopes happen to have the same 32-bit node suffix.
async fn advance_floor(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    now_ms: u64,
) -> anyhow::Result<StampFloor> {
    for _ in 0..32 {
        let current = store
            .read_secret_bytes_durable(LOCAL_STAMP_FLOOR_KEY)
            .await?;
        let previous = current.as_ref().map(|value| value.as_slice());
        let floor: StampFloor = previous
            .map(serde_json::from_slice)
            .transpose()?
            .unwrap_or_default();
        let next = floor.apply(StampFloorUpdate::IssueHlc { now_ms })?;
        let encoded = serde_json::to_vec(&next)?;
        if store
            .compare_exchange_secret_bytes_durable(LOCAL_STAMP_FLOOR_KEY, previous, &encoded)
            .await?
        {
            return Ok(next);
        }
    }
    anyhow::bail!("concurrent HLC floor update did not settle; retry the local operation")
}

type LocalNodeSecret = zeroize::Zeroizing<[u8; 32]>;

const LOCAL_NODE_SECRET_KEY: &str = "inkson.hlc.local-node-secret.v1";

async fn load_or_create_local_node_secret(
    store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<LocalNodeSecret> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let decode = |encoded: &[u8]| -> anyhow::Result<LocalNodeSecret> {
        let mut decoded = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded)?);
        anyhow::ensure!(
            decoded.len() == 32 && decoded.iter().any(|byte| *byte != 0),
            "invalid HLC instance secret"
        );
        let mut secret = zeroize::Zeroizing::new([0; 32]);
        secret.copy_from_slice(&decoded);
        zeroize::Zeroize::zeroize(&mut decoded);
        Ok(secret)
    };
    if let Some(existing) = store
        .read_secret_bytes_durable(LOCAL_NODE_SECRET_KEY)
        .await?
    {
        return decode(existing.as_slice());
    }
    // An existing floor without its secret is damaged state, not first use.
    // Re-read the secret once to distinguish that from a concurrent first issue.
    if store
        .read_secret_bytes_durable(LOCAL_STAMP_FLOOR_KEY)
        .await?
        .is_some()
    {
        let existing = store
            .read_secret_bytes_durable(LOCAL_NODE_SECRET_KEY)
            .await?
            .ok_or_else(|| anyhow::anyhow!("durable HLC floor has lost its instance secret"))?;
        return decode(existing.as_slice());
    }
    let mut candidate = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut candidate[..])
        .map_err(|error| anyhow::anyhow!("could not generate HLC instance secret: {error}"))?;
    anyhow::ensure!(
        candidate.iter().any(|byte| *byte != 0),
        "invalid generated HLC instance secret"
    );
    // Text encoding also supports the native iOS/Android secure host backend.
    let encoded = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.encode(&candidate[..]));
    if store
        .compare_exchange_secret_bytes_durable(LOCAL_NODE_SECRET_KEY, None, encoded.as_bytes())
        .await?
    {
        return Ok(candidate);
    }
    let winner = store
        .read_secret_bytes_durable(LOCAL_NODE_SECRET_KEY)
        .await?
        .ok_or_else(|| anyhow::anyhow!("durable HLC instance secret disappeared"))?;
    decode(winner.as_slice())
}

#[cfg(all(target_arch = "wasm32", not(test)))]
pub(crate) async fn initialize_local_node_secret(
    store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<()> {
    load_or_create_local_node_secret(store).await.map(drop)
}

#[cfg(all(not(target_arch = "wasm32"), not(test)))]
fn native_local_node_key_store() -> anyhow::Result<Box<dyn crate::secure_key_store::SecureKeyStore>>
{
    use crate::secure_key_store as stores;
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    return Ok(Box::new(stores::KeyringSecureKeyStore::new("inkson")));
    #[cfg(target_os = "android")]
    return stores::AndroidKeystoreSecureKeyStore::from_installed("inkson".to_owned())
        .map(|store| Box::new(store) as Box<dyn stores::SecureKeyStore>)
        .ok_or_else(|| anyhow::anyhow!("HLC instance secret requires Android Keystore"));
    #[cfg(target_os = "ios")]
    return stores::IosKeychainSecureKeyStore::from_installed("inkson".to_owned())
        .map(|store| Box::new(store) as Box<dyn stores::SecureKeyStore>)
        .ok_or_else(|| anyhow::anyhow!("HLC instance secret requires iOS Keychain"));
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "android",
        target_os = "ios"
    )))]
    anyhow::bail!("HLC instance secret requires a durable secure store")
}

#[cfg(test)]
thread_local! {
    static TEST_STORE: crate::secure_key_store::MemorySecureKeyStore =
        crate::secure_key_store::MemorySecureKeyStore::new();
}

/// Unit-test fixtures execute the same async allocation against a ready
/// in-memory adapter; production cannot select this adapter.
#[cfg(test)]
pub(crate) fn run_ready_test<T>(future: impl std::future::Future<Output = T>) -> T {
    use futures_util::FutureExt as _;
    future
        .now_or_never()
        .expect("test secure store operations are ready")
}

#[cfg(test)]
mod tests {
    #[test]
    fn per_instance_floor_covers_restarts_and_shared_scopes() {
        use super::{advance_floor, load_or_create_local_node_secret, run_ready_test};
        use crate::secure_key_store::MemorySecureKeyStore;
        let first = MemorySecureKeyStore::new();
        let reopened = first.clone();
        let secret = run_ready_test(load_or_create_local_node_secret(&first)).unwrap();
        let restored = run_ready_test(load_or_create_local_node_secret(&reopened)).unwrap();
        assert_eq!(&secret[..], &restored[..]);
        let first = run_ready_test(advance_floor(&first, 1_000)).unwrap();
        let second = run_ready_test(advance_floor(&reopened, 900)).unwrap();
        assert_eq!(second.hlc_physical_ms, first.hlc_physical_ms);
        assert!(second.hlc_logical > first.hlc_logical);
    }
    #[test]
    fn malformed_persisted_secret_never_rotates_or_allocates() {
        use super::{LOCAL_NODE_SECRET_KEY, load_or_create_local_node_secret, run_ready_test};
        use crate::secure_key_store::{MemorySecureKeyStore, SecureKeyStore};
        let store = MemorySecureKeyStore::new();
        for bad in [
            b"short".as_slice(),
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".as_slice(),
        ] {
            store
                .store_secret_bytes(LOCAL_NODE_SECRET_KEY, bad)
                .unwrap();
            assert!(run_ready_test(load_or_create_local_node_secret(&store)).is_err());
            assert_eq!(
                store
                    .get_secret_bytes(LOCAL_NODE_SECRET_KEY)
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                bad
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn concurrent_instances_share_the_cas_winner_and_issue_distinct_floors() {
        use std::sync::Barrier;

        use super::{advance_floor, load_or_create_local_node_secret, run_ready_test};
        use crate::secure_key_store::MemorySecureKeyStore;
        let store = MemorySecureKeyStore::new();
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            let worker = || {
                let other_handle = store.clone();
                start.wait();
                let secret =
                    run_ready_test(load_or_create_local_node_secret(&other_handle)).unwrap();
                let floor = run_ready_test(advance_floor(&other_handle, 1_000)).unwrap();
                (secret, floor)
            };
            let first = scope.spawn(worker);
            let second = scope.spawn(worker);
            let (first_secret, first_floor) = first.join().unwrap();
            let (second_secret, second_floor) = second.join().unwrap();
            assert_eq!(&first_secret[..], &second_secret[..]);
            assert_eq!(first_floor.hlc_physical_ms, second_floor.hlc_physical_ms);
            assert_ne!(first_floor.hlc_logical, second_floor.hlc_logical);
        });
    }
}
