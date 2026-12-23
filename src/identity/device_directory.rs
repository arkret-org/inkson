//! Fail-closed cache for PCR-authorized device signing keys.

use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};

use arkret_sdk::signatures::PublicKeyMaterial;

use crate::transport::TransportClient;

const POSITIVE_TTL_MS: u64 = 5 * 60 * 1000;
const NEGATIVE_TTL_MS: u64 = 30 * 1000;
const MAX_CACHE_ENTRIES: usize = 4096;

#[derive(Clone, PartialEq, Eq)]
struct VerifiedProjectionVersion {
    generation_ref: u64,
    attested_at: arkret_canonical::Timestamp,
    projection_digest: String,
}

impl VerifiedProjectionVersion {
    fn position(&self) -> (u64, arkret_canonical::Timestamp) {
        (self.generation_ref, self.attested_at)
    }
}

#[derive(Clone)]
struct CacheEntry {
    key: Option<PublicKeyMaterial>,
    authorize_event_id: Option<arkret_sdk::EventId>,
    verified_projection: Option<VerifiedProjectionVersion>,
    expires_at_ms: u64,
    last_accessed_ms: u64,
}

type CacheKey = (arkret_sdk::AccountId, String);
#[derive(Default)]
struct DeviceKeyCache {
    epoch: u64,
    session_epoch: u64,
    entries: HashMap<CacheKey, CacheEntry>,
}

impl std::ops::Deref for DeviceKeyCache {
    type Target = HashMap<CacheKey, CacheEntry>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl std::ops::DerefMut for DeviceKeyCache {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entries
    }
}

static CACHE: LazyLock<RwLock<DeviceKeyCache>> =
    LazyLock::new(|| RwLock::new(DeviceKeyCache::default()));

pub(crate) fn cache_epoch() -> u64 {
    CACHE
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .epoch
}

pub(crate) fn reset_session_cache() {
    let mut cache = CACHE.write().unwrap_or_else(|poison| poison.into_inner());
    cache.epoch = cache.epoch.wrapping_add(1);
    cache.session_epoch = cache.session_epoch.wrapping_add(1);
    cache.entries.clear();
    drop(cache);
    super::agent_participation::reset();
}

pub(crate) fn session_cache_epoch() -> u64 {
    CACHE
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .session_epoch
}

/// Fence pending queries while this same session refreshes its device view.
/// Old evidence cannot cross this epoch; a caller may query again only while
/// the session epoch and its exact signer/account/device still match.
pub(crate) fn fence_device_refresh() {
    let mut cache = CACHE.write().unwrap_or_else(|poison| poison.into_inner());
    cache.epoch = cache.epoch.wrapping_add(1);
    cache.entries.clear();
}

#[derive(Clone)]
pub enum CacheLookup {
    Hit(PublicKeyMaterial),
    NegativeHit,
    Miss,
}

pub(crate) fn account_from_selector(actor: &str) -> Option<arkret_sdk::AccountId> {
    crate::mls_api_helpers::account_id_from_selector(actor)
}

fn cache_key(actor: &str, device: &str) -> Option<CacheKey> {
    Some((account_from_selector(actor)?, device.trim().to_owned()))
}

pub fn cached_device_signing_key(actor: &str, device: &str) -> CacheLookup {
    let now = crate::clock::now_unix_ms();
    let mut guard = CACHE.write().unwrap_or_else(|poison| poison.into_inner());
    let Some(key) = cache_key(actor, device) else {
        return CacheLookup::Miss;
    };
    match guard.get_mut(&key) {
        Some(entry) if entry.expires_at_ms > now => {
            entry.last_accessed_ms = now;
            match &entry.key {
                Some(key) => CacheLookup::Hit(key.clone()),
                None => CacheLookup::NegativeHit,
            }
        }
        Some(_) => CacheLookup::Miss,
        None => CacheLookup::Miss,
    }
}

/// A retained authenticated negative projection remains a local revocation fence
/// after its ordinary lookup TTL; Signal delivery cannot resurrect it.
pub(crate) fn known_device_revoked(actor: &str, device: &str) -> bool {
    let Some(key) = cache_key(actor, device) else {
        return true;
    };
    CACHE
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&key)
        .is_some_and(|entry| entry.key.is_none() && entry.verified_projection.is_some())
}

pub fn cached_device_authorize_event_id(actor: &str, device: &str) -> Option<arkret_sdk::EventId> {
    let now = crate::clock::now_unix_ms();
    let guard = CACHE.read().unwrap_or_else(|poison| poison.into_inner());
    guard
        .get(&cache_key(actor, device)?)
        .filter(|entry| entry.expires_at_ms > now && entry.key.is_some())
        .and_then(|entry| entry.authorize_event_id.clone())
}

/// Read the previously verified signing key of this device for Event authoring.
/// Query-cache freshness is not an authorization deadline. A known revocation,
/// generation replacement, or invalidation removes the retained key.
pub(crate) fn retained_device_authoring_key(
    actor: &str,
    device: &str,
) -> Option<PublicKeyMaterial> {
    let guard = CACHE.read().unwrap_or_else(|poison| poison.into_inner());
    let entry = guard.get(&cache_key(actor, device)?)?;
    entry.verified_projection.as_ref()?;
    entry.key.clone()
}

/// Validate a self device row read at exact `(account_id, device_id)` selectors.
///
/// A self row carries no origin proof shell. The requester's own Station
/// verified the origin attestation, the complete AccountId, the generation and
/// the validity before projecting, and the projection itself carries no
/// account/device identity: the row's identity is the outer entry `account_id`
/// plus the `device_keys` map key. Every caller therefore MUST reach the row
/// through `devices_for(account_id)?.get(device_id)` and never by scanning the
/// map. What remains the client's own check happens here: an `active` status
/// and a positive observation window.
pub(crate) fn validate_self_device_row(
    record: &arkret_models_crypto::DeviceKeyView,
) -> anyhow::Result<&arkret_models_crypto::VerifiedDeviceProjection> {
    let projection = &record.device_projection;
    if projection.device_status != arkret_models_crypto::DeviceStatus::Active {
        anyhow::bail!("device projection does not describe a usable device");
    }
    if !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
        .accepts_lifetime(projection.attested_at, projection.expires_at)
    {
        anyhow::bail!("device projection is not a positive observation window");
    }
    Ok(projection)
}

/// Whether the Station's observation of this projection is still fresh.
///
/// This is a query-cache freshness bound, not an authorization deadline: a
/// previously accepted authority survives it for offline authoring, and only a
/// verified revocation or generation replacement fences it.
/// `attested_at` is the Station's observation time, not a client-side
/// not-before gate. The device's authorization window is checked separately.
pub(crate) fn projection_observation_is_fresh(
    projection: &arkret_models_crypto::VerifiedDeviceProjection,
    now: arkret_canonical::Timestamp,
) -> bool {
    arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation.accepts_window(
        projection.attested_at,
        projection.expires_at,
        now,
    )
}

/// Whether the device's own authorization window has opened and not closed.
///
/// Unlike the observation window this is a real authorization deadline, so it
/// gates the cold-start restore as well as live consumption.
pub(crate) fn projection_authorization_window_contains(
    projection: &arkret_models_crypto::VerifiedDeviceProjection,
    now: arkret_canonical::Timestamp,
) -> bool {
    let window = &projection.authorization_window;
    arkret_wire::ProtocolTimeToleranceScenario::ScheduledAuthorization
        .accepts_at(window.not_before, now)
        && window.expires_at.is_none_or(|expires_at| now < expires_at)
}

/// Version watermark of one projection, bound to the selectors it was read at.
///
/// The projection no longer repeats `account_id` / `device_id`, so the digest
/// covers the selectors explicitly; a row observed under different selectors
/// can never satisfy a retained watermark.
fn projection_version(
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    projection: &arkret_models_crypto::VerifiedDeviceProjection,
) -> Option<VerifiedProjectionVersion> {
    Some(VerifiedProjectionVersion {
        generation_ref: projection.authorized_device_generation,
        attested_at: projection.attested_at,
        projection_digest: arkret_sdk::canonical::canonical_sha256(&serde_json::json!({
            "account_id": account_id,
            "device_id": device_id,
            "device_projection": projection,
        }))
        .ok()?,
    })
}

/// Restore the active device's last verified authoring authority after a cold
/// start. The persisted projection remains evidence of the last accepted
/// authorization after its online observation window; only a subsequently
/// verified revocation, a closed authorization window, or a generation
/// replacement fences it.
pub(crate) fn restore_persisted_device_authoring_authority(
    expected_epoch: u64,
    expected_account: &arkret_sdk::AccountId,
    expected_device: &arkret_sdk::DeviceId,
    persisted: &crate::state::PersistedDeviceAuthoringAuthority,
) -> bool {
    if &persisted.account_id != expected_account || &persisted.device_id != expected_device {
        return false;
    }
    let projection = &persisted.device_projection;
    if projection.device_status != arkret_models_crypto::DeviceStatus::Active
        || !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
            .accepts_lifetime(projection.attested_at, projection.expires_at)
        || !projection_authorization_window_contains(projection, arkret_canonical::Timestamp::now())
        || projection.authorized_device_generation.to_string()
            != persisted.authoring_generation.generation_ref
        || persisted.authoring_generation.authority_model
            != crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice
        || persisted.authoring_generation.authority_principal_id != expected_account.principal_id
        || garth::endpoint_auth::verify_retained_projection(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
            expected_account,
            expected_device,
            projection,
            arkret_canonical::Timestamp::now(),
        )
        .is_err()
    {
        return false;
    }
    let Some(key) = public_key_from_directory_value(projection.device_signing_key_did.as_str())
    else {
        return false;
    };
    let Some(version) = projection_version(expected_account, expected_device, projection) else {
        return false;
    };
    if !store_entry_at_epoch(
        expected_epoch,
        &expected_account.to_string(),
        expected_device.as_str(),
        Some(key),
        Some(projection.device_authorize_event_id.clone()),
        None,
        Some(version.clone()),
    ) {
        return false;
    }
    let guard = CACHE.read().unwrap_or_else(|poison| poison.into_inner());
    if guard.epoch != expected_epoch
        || !guard
            .get(&(expected_account.clone(), expected_device.to_string()))
            .is_some_and(|entry| {
                entry.key.is_some() && entry.verified_projection.as_ref() == Some(&version)
            })
    {
        return false;
    }
    // Hold the directory fence while installing its matching generation so a
    // stale query cannot repopulate generation state after invalidation.
    crate::identity::authoring_generation::cache_verified_principal_generation(
        expected_account,
        expected_device.as_str(),
        &persisted.authoring_generation,
    );
    true
}

pub(crate) fn persisted_device_authoring_authority_from_outcome(
    outcome: &arkret_models_crypto::KeysQueryResponseBody,
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    authoring_generation: crate::identity::authoring_generation::AuthoringGeneration,
) -> Option<crate::state::PersistedDeviceAuthoringAuthority> {
    let record = outcome.devices_for(account_id)?.get(device_id)?;
    if !record.is_usable_in_generation(outcome.generation_for(account_id)) {
        return None;
    }
    let projection = validate_self_device_row(record).ok()?;
    let now = arkret_canonical::Timestamp::now();
    if !projection_observation_is_fresh(projection, now)
        || !projection_authorization_window_contains(projection, now)
        || projection.authorized_device_generation.to_string()
            != authoring_generation.generation_ref
    {
        return None;
    }
    Some(crate::state::PersistedDeviceAuthoringAuthority {
        account_id: account_id.clone(),
        device_id: device_id.clone(),
        device_projection: projection.clone(),
        authoring_generation,
    })
}

pub(crate) fn local_signer_matches_device_projection(
    signer: &crate::event_signer::InksonEventSigner,
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    projection: &arkret_models_crypto::VerifiedDeviceProjection,
) -> bool {
    if signer.device_id() != Some(device_id.as_str()) {
        return false;
    }
    let Ok(signer_did) = arkret_sdk::Did::new(signer.signer_did().to_owned()) else {
        return false;
    };
    if arkret_sdk::project_did_to_core_id(&signer_did)
        .ok()
        .as_ref()
        != Some(&account_id.principal_id)
    {
        return false;
    }
    signer
        .public_key_multibase()
        .map(|public_key| format!("did:key:{public_key}"))
        .as_deref()
        == Some(projection.device_signing_key_did.as_str())
}

/// Resolve the exact authoring evidence for the active local signer from the
/// authoritative keys/query projection.
pub(crate) async fn authenticated_device_authoring_authority(
    http: &arkret_sdk::http_client::Client,
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    signer: &crate::event_signer::InksonEventSigner,
) -> anyhow::Result<Option<crate::state::PersistedDeviceAuthoringAuthority>> {
    let outcome = crate::transport::keys::query_keys(http, account_id, device_id.as_str()).await?;
    let Some(record) = outcome
        .devices_for(account_id)
        .and_then(|devices| devices.get(device_id))
    else {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(
            reason = "device_row_absent",
            "device authoring evidence unavailable"
        );
        return Ok(None);
    };
    if !local_signer_matches_device_projection(
        signer,
        account_id,
        device_id,
        &record.device_projection,
    ) {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(
            reason = "local_signer_mismatch",
            "device authoring evidence unavailable"
        );
        return Ok(None);
    }
    let Some(generation) =
        crate::identity::authoring_generation::principal_authoring_generation_from_keys(
            &outcome,
            account_id,
            device_id.as_str(),
        )?
    else {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(
            reason = "principal_generation_unavailable",
            "device authoring evidence unavailable"
        );
        return Ok(None);
    };
    let persisted = persisted_device_authoring_authority_from_outcome(
        &outcome,
        account_id,
        device_id,
        generation.clone(),
    );
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    if persisted.is_none() {
        let now = arkret_canonical::Timestamp::now();
        let projection = &record.device_projection;
        tracing::warn!(
            usable_generation = record.is_usable_in_generation(outcome.generation_for(account_id)),
            valid_projection = validate_self_device_row(record).is_ok(),
            fresh_observation = projection_observation_is_fresh(projection, now),
            authorized_now = projection_authorization_window_contains(projection, now),
            matching_generation =
                projection.authorized_device_generation.to_string() == generation.generation_ref,
            "device authoring evidence unavailable"
        );
    }
    Ok(persisted)
}

fn store_entry_at_epoch(
    expected_epoch: u64,
    actor: &str,
    device: &str,
    key: Option<PublicKeyMaterial>,
    authorize_event_id: Option<arkret_sdk::EventId>,
    projection_expires_at_ms: Option<u64>,
    verified_projection: Option<VerifiedProjectionVersion>,
) -> bool {
    let Some(inserted) = cache_key(actor, device) else {
        return false;
    };
    let now = crate::clock::now_unix_ms();
    let ttl = if key.is_some() {
        POSITIVE_TTL_MS
    } else {
        NEGATIVE_TTL_MS
    };
    let expires_at_ms = if key.is_some() && projection_expires_at_ms.is_none() {
        // A persisted, previously verified authority remains usable while its
        // revocation is unknown. A later accepted projection invalidates it.
        u64::MAX
    } else {
        now.saturating_add(ttl)
            .min(projection_expires_at_ms.unwrap_or(u64::MAX))
    };
    if key.is_some() && expires_at_ms <= now {
        return false;
    }
    let mut guard = CACHE.write().unwrap_or_else(|poison| poison.into_inner());
    if guard.epoch != expected_epoch {
        return false;
    }
    // Retain bounded in-memory watermarks after TTL or invalidation so an
    // out-of-order response cannot revive an already superseded projection.
    guard.retain(|_, entry| entry.expires_at_ms > now || entry.verified_projection.is_some());
    if let Some(incoming) = &verified_projection {
        if guard.iter().any(|((account, _), entry)| {
            account == &inserted.0
                && entry
                    .verified_projection
                    .as_ref()
                    .is_some_and(|retained| retained.generation_ref > incoming.generation_ref)
        }) {
            return false;
        }
        for ((account, _), entry) in guard.iter_mut() {
            if account == &inserted.0
                && entry
                    .verified_projection
                    .as_ref()
                    .is_some_and(|retained| retained.generation_ref < incoming.generation_ref)
            {
                entry.key = None;
                entry.authorize_event_id = None;
                entry.expires_at_ms = now;
            }
        }
    }
    if let Some(previous) = guard.get_mut(&inserted)
        && let (Some(incoming), Some(retained)) =
            (&verified_projection, &previous.verified_projection)
    {
        if incoming.position() < retained.position() {
            return false;
        }
        if incoming.position() == retained.position() {
            if incoming.projection_digest != retained.projection_digest {
                previous.key = None;
                previous.authorize_event_id = None;
                previous.expires_at_ms = now.saturating_add(NEGATIVE_TTL_MS);
                return false;
            }
            if previous.key.is_none() {
                return false;
            }
        }
    }
    let verified_projection = verified_projection.or_else(|| {
        guard
            .get(&inserted)
            .and_then(|previous| previous.verified_projection.clone())
    });
    guard.insert(
        inserted.clone(),
        CacheEntry {
            key,
            authorize_event_id,
            verified_projection,
            expires_at_ms,
            last_accessed_ms: now,
        },
    );
    while guard.len() > MAX_CACHE_ENTRIES {
        let victim = guard
            .iter()
            .filter(|(candidate, _)| *candidate != &inserted)
            .min_by_key(|(_, entry)| (entry.last_accessed_ms, entry.expires_at_ms))
            .map(|(key, _)| key.clone())
            .or_else(|| guard.keys().next().cloned());
        let Some(victim) = victim else { break };
        guard.remove(&victim);
    }
    true
}

pub fn public_key_from_directory_value(value: &str) -> Option<PublicKeyMaterial> {
    let multibase = value
        .trim()
        .strip_prefix("did:key:")
        .unwrap_or(value.trim());
    if !multibase.starts_with('z') {
        return None;
    }
    let material = PublicKeyMaterial::Ed25519Multibase {
        value: multibase.to_owned(),
    };
    material.ed25519_bytes().ok()?;
    Some(material)
}

struct AcceptedDeviceEvidence {
    key: PublicKeyMaterial,
    authorize_event_id: arkret_sdk::EventId,
    projection_expires_at_ms: u64,
    version: VerifiedProjectionVersion,
}

fn accepted_device_evidence(
    outcome: &arkret_models_crypto::KeysQueryResponseBody,
    account_id: &arkret_sdk::AccountId,
    device: &str,
) -> Option<AcceptedDeviceEvidence> {
    account_id.validate().ok()?;
    let device = arkret_sdk::DeviceId::new(device.to_owned()).ok()?;
    let record = outcome.devices_for(account_id)?.get(&device)?;
    let generation = outcome.generation_for(account_id)?;
    if !record.is_usable_in_generation(Some(generation)) {
        return None;
    }
    let projection = validate_self_device_row(record).ok()?;
    let now = arkret_canonical::Timestamp::now();
    if !projection_observation_is_fresh(projection, now)
        || !projection_authorization_window_contains(projection, now)
    {
        return None;
    }
    Some(AcceptedDeviceEvidence {
        key: public_key_from_directory_value(projection.device_signing_key_did.as_str())?,
        authorize_event_id: projection.device_authorize_event_id.clone(),
        projection_expires_at_ms: u64::try_from(projection.expires_at.as_millisecond()).ok()?,
        version: projection_version(account_id, &device, projection)?,
    })
}

pub(crate) fn cache_accepted_device_evidence_from_outcome(
    expected_epoch: u64,
    outcome: &arkret_models_crypto::KeysQueryResponseBody,
    account_id: &arkret_sdk::AccountId,
    device: &str,
) -> Option<PublicKeyMaterial> {
    let resolved = accepted_device_evidence(outcome, account_id, device);
    let key = resolved.as_ref().map(|resolved| resolved.key.clone());
    let stored = store_entry_at_epoch(
        expected_epoch,
        &account_id.to_string(),
        device,
        key.clone(),
        resolved
            .as_ref()
            .map(|resolved| resolved.authorize_event_id.clone()),
        resolved
            .as_ref()
            .map(|resolved| resolved.projection_expires_at_ms),
        resolved.map(|resolved| resolved.version),
    );
    stored.then_some(key).flatten()
}

pub async fn resolve_device_signing_key(
    api: &TransportClient,
    actor: &str,
    device: &str,
) -> anyhow::Result<Option<PublicKeyMaterial>> {
    resolve_device_signing_key_with_http(&api.sdk_http_client()?, actor, device).await
}

pub async fn resolve_device_signing_key_with_http(
    sdk_http: &arkret_sdk::http_client::Client,
    actor: &str,
    device: &str,
) -> anyhow::Result<Option<PublicKeyMaterial>> {
    let account_id = account_from_selector(actor).ok_or_else(|| {
        anyhow::anyhow!(
            "device query requires an exact AccountId; a bare DID has no Station binding"
        )
    })?;
    let expected_epoch = cache_epoch();
    let outcome = crate::transport::keys::query_keys(sdk_http, &account_id, device).await?;
    Ok(cache_accepted_device_evidence_from_outcome(
        expected_epoch,
        &outcome,
        &account_id,
        device,
    ))
}

pub fn invalidate_actor(actor: &str) -> usize {
    let actor = actor.trim();
    if actor.is_empty() {
        return 0;
    }
    let mut guard = CACHE.write().unwrap_or_else(|poison| poison.into_inner());
    guard.epoch = guard.epoch.wrapping_add(1);
    let account = account_from_selector(actor);
    let principal = crate::mls_api_helpers::principal_core_id(actor).ok();
    let mut invalidated = 0;
    for ((cached_account, _), entry) in guard.iter_mut() {
        if account
            .as_ref()
            .is_some_and(|account| cached_account == account)
            || principal
                .as_ref()
                .is_some_and(|principal| &cached_account.principal_id == principal)
        {
            entry.key = None;
            entry.authorize_event_id = None;
            entry.expires_at_ms = crate::clock::now_unix_ms();
            invalidated += 1;
        }
    }
    invalidated
}

#[cfg(test)]
fn store_entry(
    actor: &str,
    device: &str,
    key: Option<PublicKeyMaterial>,
    authorize_event_id: Option<arkret_sdk::EventId>,
    expires_at: Option<u64>,
    version: Option<VerifiedProjectionVersion>,
) -> bool {
    store_entry_at_epoch(
        cache_epoch(),
        actor,
        device,
        key,
        authorize_event_id,
        expires_at,
        version,
    )
}

#[cfg(test)]
fn test_account_selector(actor: &str) -> String {
    account_from_selector(actor)
        .map(|account| account.to_string())
        .unwrap_or_else(|| {
            crate::mls_api_helpers::local_account_actor_id(actor)
                .expect("test fixture requires an account actor")
                .to_string()
        })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn expire_device_observation_for_test(
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) {
    CACHE
        .write()
        .unwrap()
        .get_mut(&(account.clone(), device.to_string()))
        .unwrap()
        .expires_at_ms = 0;
}

#[cfg(test)]
pub(crate) fn seed_positive_for_test(actor: &str, device: &str, key: PublicKeyMaterial) {
    store_entry(
        &test_account_selector(actor),
        device,
        Some(key),
        None,
        None,
        None,
    );
}

#[cfg(test)]
pub(crate) fn seed_device_authorization_for_test(
    actor: &str,
    device: &str,
    key: PublicKeyMaterial,
    authorize_event_id: arkret_sdk::EventId,
) {
    store_entry(
        &test_account_selector(actor),
        device,
        Some(key),
        Some(authorize_event_id),
        None,
        None,
    );
}

#[cfg(test)]
mod verification_method_controller_tests;
