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
    if projection.attested_at >= projection.expires_at {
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
    projection.attested_at < projection.expires_at && now < projection.expires_at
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
    now >= window.not_before && window.expires_at.is_none_or(|expires_at| now < expires_at)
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
        || projection.attested_at >= projection.expires_at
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
mod verification_method_controller_tests {
    use super::{cached_device_authorize_event_id, seed_device_authorization_for_test};

    fn self_projection_fixture(
        now: arkret_canonical::Timestamp,
        device_signing_key_did: &str,
    ) -> arkret_models_crypto::VerifiedDeviceProjection {
        arkret_models_crypto::VerifiedDeviceProjection {
            device_signing_key_did: arkret_sdk::DidKey::new(device_signing_key_did.to_owned())
                .unwrap(),
            hpke_key: arkret_sdk::NonEmptyString::new("hpke-test").unwrap(),
            device_authorize_event_id: arkret_sdk::EventId::new(
                "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
            )
            .unwrap(),
            authorized_device_generation: 7,
            device_status: arkret_models_crypto::DeviceStatus::Active,
            authorization_window: arkret_models_crypto::DeviceAuthorizationWindow {
                not_before: now,
                expires_at: None,
            },
            attested_at: now,
            expires_at: now + jiff::SignedDuration::from_mins(5),
        }
    }

    const FIXTURE_SIGNER_EVIDENCE_REF: &str = "ak:signer_evidence:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn self_outcome_fixture(
        account: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        projection: &arkret_models_crypto::VerifiedDeviceProjection,
    ) -> arkret_models_crypto::KeysQueryResponseBody {
        serde_json::from_value(serde_json::json!({
            "device_keys": [{"account_id": account, "device_keys": {
                device.as_str(): {
                    "endpoint_auth_bundle_id":crate::test_support::committed_event::endpoint_anchor().endpoint_auth_bundle.endpoint_auth_bundle_id, "signer_evidence_id": FIXTURE_SIGNER_EVIDENCE_REF,
                    "trust_algorithms": [],
                    "device_projection": projection
                }
            }}],
            "failures": [],
            "device_generations": [{"account_id": account, "generation_state": {
                "current_device_generation": 7
            }}]
        }))
        .unwrap()
    }

    fn projection_fixture_account() -> (arkret_sdk::AccountId, arkret_sdk::DeviceId) {
        (
            arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new("ak:did_core:web:projection-principal.example").unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:projection-station.example").unwrap(),
            ),
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap(),
        )
    }

    #[test]
    fn station_observation_time_is_not_a_device_authorization_lower_bound() {
        let (account, device) = projection_fixture_account();
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let mut projection = self_projection_fixture(
            now + jiff::SignedDuration::from_secs(1),
            "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
        );
        projection.authorization_window.not_before = now - jiff::SignedDuration::from_mins(1);
        assert!(super::projection_observation_is_fresh(&projection, now));
        let generation = crate::identity::authoring_generation::AuthoringGeneration {
            authority_model:
                crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: account.principal_id.clone(),
            generation_ref: "7".to_owned(),
        };
        let outcome = self_outcome_fixture(&account, &device, &projection);
        assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_some());
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &outcome,
                &account,
                &device,
                generation.clone(),
            )
            .is_some()
        );

        assert!(!super::projection_observation_is_fresh(
            &projection,
            projection.expires_at
        ));
        projection.authorization_window.not_before = now + jiff::SignedDuration::from_mins(1);
        let not_yet_authorized = self_outcome_fixture(&account, &device, &projection);
        assert!(
            super::accepted_device_evidence(&not_yet_authorized, &account, device.as_str(),)
                .is_none()
        );
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &not_yet_authorized,
                &account,
                &device,
                generation,
            )
            .is_none()
        );
        projection.expires_at = projection.attested_at;
        assert!(!super::projection_observation_is_fresh(&projection, now));
    }

    #[test]
    fn local_signer_requires_exact_account_device_and_projection_key() {
        let (account, device) = projection_fixture_account();
        let signer = crate::event_signer::build_ed25519_device_signer(
            [43u8; 32],
            "did:web:projection-principal.example",
            device.as_str(),
        );
        let public_key = signer.public_key_multibase().unwrap();
        let projection = self_projection_fixture(
            arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            &format!("did:key:{public_key}"),
        );
        assert!(super::local_signer_matches_device_projection(
            &signer,
            &account,
            &device,
            &projection,
        ));

        let other_device =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
        assert!(!super::local_signer_matches_device_projection(
            &signer,
            &account,
            &other_device,
            &projection,
        ));

        let other_account = arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:other-principal.example").unwrap(),
            account.station_id.clone(),
        );
        assert!(!super::local_signer_matches_device_projection(
            &signer,
            &other_account,
            &device,
            &projection,
        ));

        let wrong_key_projection = self_projection_fixture(
            arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
        );
        assert!(!super::local_signer_matches_device_projection(
            &signer,
            &account,
            &device,
            &wrong_key_projection,
        ));
    }

    #[tokio::test]
    async fn directory_observation_is_bounded_by_the_grant_not_the_client_clock() {
        let f = crate::test_support::committed_event::endpoint_anchor();
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let mut outcome = crate::test_support::committed_event::anchor_directory(
            now + jiff::SignedDuration::from_secs(1),
        );
        let store = garth::MemorySecureKeyStore::default();
        garth::endpoint_auth::verified_directory_device(
            &store,
            &f.account,
            &f.device_id,
            &outcome,
            now,
        )
        .await
        .unwrap();
        let projection = &mut outcome.device_keys[0]
            .device_keys
            .get_mut(&f.device_id)
            .unwrap()
            .device_projection;
        projection.authorization_window.expires_at =
            Some(projection.expires_at - jiff::SignedDuration::from_secs(1));
        assert!(
            garth::endpoint_auth::verified_directory_device(
                &garth::MemorySecureKeyStore::default(),
                &f.account,
                &f.device_id,
                &outcome,
                now
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn ambiguous_directory_generation_does_not_advance_retained_authority() {
        let fixture = crate::test_support::committed_event::endpoint_anchor();
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let mut outcome = crate::test_support::committed_event::anchor_directory(now);
        let duplicate = outcome.device_generations[0].clone();
        outcome.device_generations.make_present().push(duplicate);
        let store = garth::MemorySecureKeyStore::default();
        assert!(
            garth::endpoint_auth::verified_directory_device(
                &store,
                &fixture.account,
                &fixture.device_id,
                &outcome,
                now
            )
            .await
            .is_err()
        );
        assert!(
            garth::endpoint_auth::retained_directory_device(
                &store,
                &fixture.account,
                &fixture.device_id,
                &fixture.unit.founding_authorize().event_id,
                now
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn trusted_device_result_requires_exact_binding_and_current_generation() {
        // Session cache mutations share the signer/scope tests' process-wide fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let fixture = crate::test_support::committed_event::endpoint_anchor();
        let account = fixture.account.clone();
        let device = fixture.device_id.clone();
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let (_guard, trusted) = crate::test_support::retain_anchor(now).await;
        let projection = trusted.device_projection;
        let mut outcome = crate::test_support::committed_event::anchor_directory(now);
        assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_some());
        super::reset_session_cache();
        let directory_epoch = super::cache_epoch();
        assert!(
            super::cache_accepted_device_evidence_from_outcome(
                directory_epoch,
                &outcome,
                &account,
                device.as_str(),
            )
            .is_some()
        );
        assert!(
            super::retained_device_authoring_key(&account.to_string(), device.as_str()).is_some()
        );
        let generation = crate::identity::authoring_generation::AuthoringGeneration {
            authority_model:
                crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: account.principal_id.clone(),
            generation_ref: "1".to_owned(),
        };
        let persisted = super::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &account,
            &device,
            generation.clone(),
        )
        .expect("accepted projection forms durable authoring evidence");
        assert_eq!(persisted.device_projection, projection);
        super::reset_session_cache();
        let epoch = super::cache_epoch();
        assert!(super::restore_persisted_device_authoring_authority(
            epoch, &account, &device, &persisted,
        ));
        crate::identity::authoring_generation::cache_verified_principal_generation(
            &account,
            device.as_str(),
            &generation,
        );
        assert_eq!(
            crate::identity::authoring_generation::cached_principal_authoring_generation(
                &account,
                device.as_str()
            ),
            Some(generation.clone())
        );
        assert_eq!(
            super::retained_device_authoring_key(&account.to_string(), device.as_str()),
            super::public_key_from_directory_value(projection.device_signing_key_did.as_str())
        );
        // A restore is bound to the account and device it was persisted under.
        let other_account = arkret_sdk::AccountId::new(
            account.principal_id.clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        );
        assert!(
            super::accepted_device_evidence(&outcome, &other_account, device.as_str()).is_none()
        );
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &outcome,
                &other_account,
                &device,
                generation.clone(),
            )
            .is_none()
        );
        assert!(!super::restore_persisted_device_authoring_authority(
            epoch,
            &other_account,
            &device,
            &persisted,
        ));
        let other_device =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &outcome,
                &account,
                &other_device,
                generation.clone(),
            )
            .is_none()
        );
        assert!(!super::restore_persisted_device_authoring_authority(
            epoch,
            &account,
            &other_device,
            &persisted,
        ));
        assert!(
            super::accepted_device_evidence(&outcome, &account, other_device.as_str()).is_none()
        );
        outcome.device_generations.make_present()[0]
            .generation_state
            .current_device_generation = 8;
        assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_none());
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &outcome,
                &account,
                &device,
                generation.clone(),
            )
            .is_none()
        );
        let stale_generation = crate::identity::authoring_generation::AuthoringGeneration {
            generation_ref: "8".to_owned(),
            ..generation.clone()
        };
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &outcome,
                &account,
                &device,
                stale_generation,
            )
            .is_none()
        );
        outcome.device_generations.make_present()[0]
            .generation_state
            .current_device_generation = 1;
        // A closed authorization window fences the device even while the
        // Station's observation of the projection is still fresh.
        let closed_window = arkret_models_crypto::VerifiedDeviceProjection {
            authorization_window: arkret_models_crypto::DeviceAuthorizationWindow {
                not_before: now - jiff::SignedDuration::from_mins(10),
                expires_at: Some(now - jiff::SignedDuration::from_mins(1)),
            },
            ..projection.clone()
        };
        let mut closed = outcome.clone();
        closed.device_keys[0]
            .device_keys
            .get_mut(&device)
            .unwrap()
            .device_projection = closed_window;
        assert!(super::accepted_device_evidence(&closed, &account, device.as_str()).is_none());
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &closed,
                &account,
                &device,
                crate::identity::authoring_generation::AuthoringGeneration {
                    authority_model: crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
                    authority_principal_id: account.principal_id.clone(),
                    generation_ref: "1".to_owned(),
                },
            )
            .is_none()
        );
        outcome.device_keys[0]
            .device_keys
            .get_mut(&device)
            .unwrap()
            .device_projection
            .expires_at = now;
        assert!(super::accepted_device_evidence(&outcome, &account, device.as_str()).is_none());
        super::reset_session_cache();
        crate::identity::authoring_generation::reset_verified_authoring_generations();
    }

    /// The persisted self authority is a Station-verified projection, not
    /// portable evidence: the client never received the origin proof.
    #[test]
    fn persisted_self_projection_does_not_embed_portable_origin_proof() {
        let (account, device) = projection_fixture_account();
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let projection = self_projection_fixture(
            now,
            "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
        );
        let outcome = self_outcome_fixture(&account, &device, &projection);
        let persisted = super::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &account,
            &device,
            crate::identity::authoring_generation::AuthoringGeneration {
                authority_model:
                    crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
                authority_principal_id: account.principal_id.clone(),
                generation_ref: "7".to_owned(),
            },
        )
        .expect("accepted projection forms durable authoring evidence");

        let serialized = serde_json::to_string(&persisted).unwrap();
        assert!(!serialized.contains("device_projection_attestation"));
        assert!(!serialized.contains("\"proof\""));
        assert!(!serialized.contains("\"jws\""));
    }

    #[test]
    fn self_device_authoring_rejects_missing_evidence_and_revoked_projection() {
        let (account, device) = projection_fixture_account();
        let now = arkret_sdk::canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        );
        let projection = self_projection_fixture(
            now,
            "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
        );
        let outcome = self_outcome_fixture(&account, &device, &projection);
        let mut missing_evidence = serde_json::to_value(&outcome).unwrap();
        missing_evidence["device_keys"][0]["device_keys"][device.as_str()]
            .as_object_mut()
            .unwrap()
            .remove("signer_evidence_id");
        assert!(
            serde_json::from_value::<arkret_models_crypto::KeysQueryResponseBody>(missing_evidence)
                .is_err()
        );

        let mut revoked_wire = serde_json::to_value(&outcome).unwrap();
        revoked_wire["device_keys"][0]["device_keys"][device.as_str()]["device_projection"]["device_status"] =
            serde_json::json!("revoked");
        assert!(
            serde_json::from_value::<arkret_models_crypto::KeysQueryResponseBody>(revoked_wire)
                .is_err(),
            "self keys/query cannot carry a revoked device projection"
        );
        let mut revoked = outcome;
        revoked.device_keys[0].device_keys.remove(&device);
        assert!(super::accepted_device_evidence(&revoked, &account, device.as_str()).is_none());
        let generation = crate::identity::authoring_generation::AuthoringGeneration {
            authority_model:
                crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: account.principal_id.clone(),
            generation_ref: "7".to_owned(),
        };
        assert!(
            super::persisted_device_authoring_authority_from_outcome(
                &revoked, &account, &device, generation,
            )
            .is_none()
        );
    }

    #[test]
    fn authoring_retains_verified_key_past_lookup_ttl_until_revocation() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let account = arkret_sdk::AccountId::new(
            "ak:did_core:web:retained-author.example".parse().unwrap(),
            "ak:did_core:web:retained-station.example".parse().unwrap(),
        )
        .to_string();
        let device = "ak:device:0196419b-0000-7000-8000-000000000081";
        let key = super::public_key_from_directory_value(
            "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
        )
        .unwrap();
        let now = arkret_canonical::Timestamp::now();
        let version = super::VerifiedProjectionVersion {
            generation_ref: 1,
            attested_at: now,
            projection_digest: "active".to_owned(),
        };
        assert!(super::store_entry_at_epoch(
            super::cache_epoch(),
            &account,
            device,
            Some(key.clone()),
            Some(arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [81; 32]
            )),
            Some(crate::clock::now_unix_ms() + 60_000),
            Some(version.clone()),
        ));
        {
            let mut cache = super::CACHE.write().unwrap();
            cache
                .get_mut(&super::cache_key(&account, device).unwrap())
                .unwrap()
                .expires_at_ms = 0;
        }
        assert!(matches!(
            super::cached_device_signing_key(&account, device),
            super::CacheLookup::Miss
        ));
        assert_eq!(
            super::retained_device_authoring_key(&account, device),
            Some(key)
        );
        let revoked = super::VerifiedProjectionVersion {
            attested_at: now + jiff::SignedDuration::from_secs(1),
            projection_digest: "revoked".to_owned(),
            ..version
        };
        assert!(super::store_entry_at_epoch(
            super::cache_epoch(),
            &account,
            device,
            None,
            None,
            None,
            Some(revoked),
        ));
        assert!(super::known_device_revoked(&account, device));
        assert!(super::retained_device_authoring_key(&account, device).is_none());
    }

    #[test]
    fn verified_projection_cache_rejects_rollback_conflict_and_revoked_replay() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let account = arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:cache-watermark.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station-watermark.example").unwrap(),
        )
        .to_string();
        let key = super::public_key_from_directory_value(
            "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
        )
        .unwrap();
        let at = arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap();
        let insert = |device: &str, generation_ref, offset, digest: &str| {
            super::store_entry(
                &account,
                device,
                Some(key.clone()),
                None,
                None,
                Some(super::VerifiedProjectionVersion {
                    generation_ref,
                    attested_at: at + jiff::SignedDuration::from_secs(offset),
                    projection_digest: digest.to_owned(),
                }),
            )
        };
        assert!(insert("first", 7, 0, "first-7"));
        assert!(insert("second", 8, 1, "second-8"));
        assert!(!matches!(
            super::cached_device_signing_key(&account, "first"),
            super::CacheLookup::Hit(_)
        ));
        assert!(!insert("first", 7, 2, "late-generation-7"));
        assert!(!insert("second", 8, 0, "late-time"));
        assert!(!insert("second", 8, 1, "conflicting-projection"));
        assert!(!insert("second", 8, 1, "second-8"));
        assert!(insert("second", 8, 2, "fresh-projection"));
        super::invalidate_actor(&account);
        assert!(!insert("second", 8, 2, "fresh-projection"));
        assert!(insert("second", 8, 3, "after-invalidation"));
        assert!(!super::store_entry(
            &account,
            "expired",
            Some(key),
            None,
            Some(crate::clock::now_unix_ms().saturating_sub(1)),
            None
        ));
        super::invalidate_actor(&account);
    }

    #[test]
    fn device_authorization_cache_binds_the_exact_account() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let full = "did:webvh:zfixture:alice.example";
        let core = crate::mls_api_helpers::principal_core_id(full).expect("core id");
        let device = "ak:device:01904100-0000-7000-8000-0000000000a1";
        let event_id = arkret_sdk::EventId::new(
            "ak:event:AYvJpYtKqkEnnh-tjkBxu6DGwtce4dQAf8RyXfTIRLIj".to_owned(),
        )
        .expect("event id");
        let key = super::public_key_from_directory_value(
            "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
        )
        .expect("key");

        seed_device_authorization_for_test(full, device, key, event_id.clone());
        let account = arkret_sdk::AccountId::new(
            core.clone(),
            crate::operation::authoring_station_id().unwrap(),
        );
        let other = arkret_sdk::AccountId::new(
            core.clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        );

        assert_eq!(
            cached_device_authorize_event_id(&account.to_string(), device),
            Some(event_id)
        );
        assert_eq!(
            cached_device_authorize_event_id(&other.to_string(), device),
            None
        );
        assert_eq!(
            cached_device_authorize_event_id(core.as_str(), device),
            None
        );
        assert_eq!(cached_device_authorize_event_id(full, device), None);
    }
}
