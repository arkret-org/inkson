//! Authorized co-member Actor Profile reads behind the Contact identity
//! surfaces.
//!
//! The protocol orchestration — request shape, per-row validation, and the
//! fresh / stale / unavailable verdict — belongs to
//! [`garth::ActorProfileDirectory`]. This module is only the host adapter: one
//! process-wide cache, a session reset hook, and a spawn helper that feeds the
//! authenticated SDK client into it.
//!
//! The authorization basis is a shared Collaboration Realm, so a Contact row
//! can only resolve its peer once the pair has a Direct Conversation Realm. A
//! Contact with no shared Realm yet has no reachable profile, which is the same
//! `unknown` a UI must not read as "this peer has not renamed".

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, RwLock};

use arkret_models_collaboration::actor_profile_resolution::ConfirmedDisplayNameState;

use crate::account_data::ContactRemark;

type RealmReads = tokio::sync::Mutex<BTreeMap<arkret_sdk::ActorId, arkret_canonical::Timestamp>>;

#[derive(Default)]
struct ProfileDirectory {
    overrides: BTreeMap<(arkret_sdk::RealmId, arkret_sdk::ActorId), String>,
    rows: garth::ActorProfileDirectory,
    readers: BTreeMap<arkret_sdk::RealmId, Arc<RealmReads>>,
}

static DIRECTORY: LazyLock<RwLock<ProfileDirectory>> = LazyLock::new(Default::default);

/// Forget every cached row on logout or account switch.
///
/// The rows were authorized by one holder's memberships, so they must not
/// survive into another session.
pub(crate) fn reset_session_cache() {
    *DIRECTORY
        .write()
        .unwrap_or_else(|poison| poison.into_inner()) = ProfileDirectory::default();
}

/// Drop the rows a Realm membership authorized, after leaving or suspension.
pub(crate) fn forget_realm(realm_id: &arkret_sdk::RealmId) {
    let mut directory = DIRECTORY
        .write()
        .unwrap_or_else(|poison| poison.into_inner());
    directory.rows.forget_realm(realm_id);
    directory
        .overrides
        .retain(|(realm, _), _| realm != realm_id);
    directory.readers.remove(realm_id);
}

/// Current verified profile display for a peer, fresh or stale.
///
/// This is the live secondary label a row renders when the holder has no
/// petname; it is not the confirmation baseline.
pub(crate) fn current_display_name(
    realm_id: &arkret_sdk::RealmId,
    actor_id: &arkret_sdk::ActorId,
) -> Option<String> {
    let directory = DIRECTORY
        .read()
        .unwrap_or_else(|poison| poison.into_inner());
    directory
        .rows
        .view(realm_id, actor_id, arkret_canonical::Timestamp::now())
        .displayable()
        .map(|profile| {
            directory
                .overrides
                .get(&(realm_id.clone(), actor_id.clone()))
                .unwrap_or(&profile.display_name)
                .clone()
        })
}

/// Compare the holder's confirmation baseline against current evidence.
pub(crate) fn confirmed_display_name_state(
    realm_id: &arkret_sdk::RealmId,
    actor_id: &arkret_sdk::ActorId,
    remark: Option<&ContactRemark>,
) -> ConfirmedDisplayNameState {
    DIRECTORY
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .rows
        .confirmed_display_name_state(
            realm_id,
            actor_id,
            remark,
            arkret_canonical::Timestamp::now(),
        )
}

/// Resolve the actors in `realm_id` that are due for a read and install every
/// outcome, including the failures.
///
/// The freshness decision and the row validation both stay in garth; the reason
/// the round trip is spelled out here rather than calling
/// [`garth::ActorProfileDirectory::refresh`] is that the authenticated client
/// only exists inside `with_authed_sdk_client`, and holding the cache lock
/// across that await would serialize every render behind one network call.
pub(crate) async fn refresh(
    base_url: &str,
    api_token: String,
    realm_id: arkret_sdk::RealmId,
    actor_ids: Vec<arkret_sdk::ActorId>,
) -> anyhow::Result<()> {
    let gate = DIRECTORY
        .write()
        .unwrap_or_else(|poison| poison.into_inner())
        .readers
        .entry(realm_id.clone())
        .or_default()
        .clone();
    let mut retry_at = gate.lock().await;
    let current = |directory: &ProfileDirectory| {
        directory
            .readers
            .get(&realm_id)
            .is_some_and(|entry| Arc::ptr_eq(entry, &gate))
    };
    let now = arkret_canonical::Timestamp::now();
    retry_at.retain(|_, deadline| *deadline > now);
    let pending = {
        let directory = DIRECTORY
            .read()
            .unwrap_or_else(|poison| poison.into_inner());
        if !current(&directory) {
            return Ok(());
        }
        directory.rows.pending_refresh(&realm_id, &actor_ids, now)
    };
    let targets: Vec<_> = pending
        .into_iter()
        .filter(|peer| !retry_at.contains_key(peer))
        .collect();
    let mut first_error = None;
    for chunk in targets
        .chunks(arkret_models_identity::actor_profile_operations::ACTOR_PROFILE_RESOLVE_MAX_ACTORS)
    {
        let request =
            arkret_sdk::ActorProfileResolveRequestBody::new(realm_id.clone(), chunk.to_vec());
        let outcome =
            crate::transport::auth::with_authed_sdk_client(base_url, api_token.clone(), |http| {
                let request = request.clone();
                let realm = realm_id.clone();
                async move {
                    let response = http.actor_profile_resolve(&request).await?;
                    let mut overrides = BTreeMap::new();
                    if let Ok(client) =
                        crate::transport::own_station_results::client_for_http(&http).await
                    {
                        for row in &response.profiles {
                            if let Ok(Some(name)) =
                                garth::own_station_results::realm_display_override(
                                    &client, &realm, row,
                                )
                                .await
                            {
                                overrides.insert((realm.clone(), row.actor_id.clone()), name);
                            }
                        }
                    }
                    Ok((response, overrides))
                }
            })
            .await;
        let mut directory = DIRECTORY
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        if !current(&directory) {
            return Ok(());
        }
        match outcome {
            Ok((response, overrides)) => {
                for peer in chunk {
                    directory
                        .overrides
                        .remove(&(realm_id.clone(), peer.clone()));
                }
                directory.overrides.extend(overrides);
                directory.rows.record(
                    &realm_id,
                    chunk,
                    response,
                    arkret_canonical::Timestamp::now(),
                );
            }
            Err(error) => {
                let wire = crate::api_error::api_error_status_and_envelope(error.inner());
                if error.is_auth_expired()
                    || wire
                        .as_ref()
                        .is_some_and(|(status, _)| matches!(status.as_u16(), 401 | 403))
                {
                    directory.rows.forget_realm(&realm_id);
                    directory
                        .overrides
                        .retain(|(realm, _), _| realm != &realm_id);
                }
                let delay = crate::api_error::retry_floor_ms(error.inner())
                    .unwrap_or(u64::MAX)
                    .max(30_000);
                let deadline = arkret_canonical::Timestamp::now()
                    .checked_add(jiff::SignedDuration::from_millis(
                        delay.min(i64::MAX as u64 / 2) as i64,
                    ))
                    .unwrap_or(arkret_canonical::Timestamp::MAX);
                for peer in chunk {
                    retry_at.insert(peer.clone(), deadline);
                }
                first_error.get_or_insert_with(|| anyhow::anyhow!("{}", error.display()));
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// The display name a fresh, validated row carries, if any.
///
/// Contact accept uses this as the confirmation baseline: a value here means the
/// accept surface actually held verified profile evidence, which is the only
/// condition under which the baseline may be initialized at all.
pub(crate) fn current_verified_display_name(
    realm_id: &arkret_sdk::RealmId,
    actor_id: &arkret_sdk::ActorId,
) -> Option<String> {
    DIRECTORY
        .read()
        .unwrap_or_else(|poison| poison.into_inner())
        .rows
        .view(realm_id, actor_id, arkret_canonical::Timestamp::now())
        .current_evidence()
        .map(|evidence| evidence.actor_profile.display_name.clone())
}
