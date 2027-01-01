//! Refresh only the existing local holder's short-lived directory observation.
//! The request never includes search text, selected Realms, or Call metadata.
use std::rc::Rc;

use arkret_canonical::Timestamp;
use glory::{Cage, Scope};

use crate::config::ActiveAccountContext;
use crate::identity::device_directory as directory;
use crate::presentation::InksonContext;
use crate::state::{LocalStateStore, PersistedDeviceAuthoringAuthority as Evidence};

#[derive(Clone, PartialEq)]
struct Observation {
    lead: jiff::SignedDuration,
    grant: arkret_sdk::SessionGrantRef,
    prior: Evidence,
}

// Expired observation is distinct from expired authorization. Never restore a
// missing device, pending revocation, expired grant or closed authorization.
fn expired(
    store: &LocalStateStore,
    account: &ActiveAccountContext,
    now: Timestamp,
) -> Option<Observation> {
    due(store, account, now, jiff::SignedDuration::ZERO)
}

fn due(
    store: &LocalStateStore,
    account: &ActiveAccountContext,
    now: Timestamp,
    lead: jiff::SignedDuration,
) -> Option<Observation> {
    if store.active_authority().as_ref() != Some(&account.authority)
        || store.current_reset_required()
        || store.local_device_refresh_pending()
        || store.persist_error().is_some()
    {
        return None;
    }
    store.with_unoverlaid_account_fields(|state| {
        let grant = state.session_grant.as_ref()?;
        let prior = state.device_authoring_authority.as_ref()?;
        let projection = &prior.device_projection;
        (projection.expires_at - now <= lead
            && grant.account_id == account.authority
            && grant.device_id == account.device_id
            && grant.audience_id == account.authority.station_id
            && grant.station_url == account.server_url
            && grant.grant_expires_at? > now
            && prior.account_id == account.authority
            && prior.device_id == account.device_id
            && directory::projection_authorization_window_contains(projection, now)
            && crate::identity::authoring_generation::cached_principal_authoring_generation(
                &account.authority,
                account.device_id.as_str(),
            )
            .is_none_or(|generation| generation == prior.authoring_generation))
        .then(|| Observation {
            lead,
            grant: grant.grant_ref.clone(),
            prior: prior.clone(),
        })
    })
}

fn same_device(prior: &Evidence, next: &Evidence, now: Timestamp) -> bool {
    let a = &prior.device_projection;
    let b = &next.device_projection;
    prior.account_id == next.account_id
        && prior.device_id == next.device_id
        && prior.authoring_generation == next.authoring_generation
        && a.device_authorize_event_id == b.device_authorize_event_id
        && a.device_signing_key_did == b.device_signing_key_did
        && a.authorized_device_generation == b.authorized_device_generation
        && a.hpke_key == b.hpke_key
        && a.authorization_window == b.authorization_window
        && b.attested_at > a.attested_at
        && b.expires_at > now
        && directory::projection_observation_is_fresh(b, now)
        && directory::projection_authorization_window_contains(b, now)
}

async fn refresh(
    ctx: Rc<InksonContext>,
    account: ActiveAccountContext,
    generation: u64,
    observation: Observation,
) -> anyhow::Result<()> {
    let original = Some(account.clone());
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let epoch = directory::cache_epoch();
    let current = || {
        ctx.session_matches(generation, &original)
            && ctx.sync_bootstrap_complete.get_untracked()
            && fence.check_session_identity().is_ok()
            && fence.belongs_to_account(&account.authority)
            && fence.signer.device_id() == Some(account.device_id.as_str())
            && directory::cache_epoch() == epoch
    };
    anyhow::ensure!(
        current()
            && ctx.state_store.read(|store| {
                due(store, &account, Timestamp::now(), observation.lead).as_ref()
                    == Some(&observation)
            }),
        "device changed"
    );
    let http = crate::transport::auth::authed_api_ready(
        account.server_url.as_str(),
        ctx.token.get_untracked(),
    )
    .await?
    .sdk_http_client()?;
    let own = crate::transport::own_station_results::client_for_http(&http).await?;
    let session = own.session()?;
    anyhow::ensure!(
        current()
            && session.account_id() == &account.authority
            && session.grant_ref() == &observation.grant,
        "holder replaced"
    );
    let Some(next) = directory::authenticated_device_authoring_authority(
        &http,
        &account.authority,
        &account.device_id,
        fence.signer.as_ref(),
    )
    .await?
    else {
        return Ok(());
    };
    own.check_session()?;
    anyhow::ensure!(current(), "device changed");
    ctx.state_store.write(|store| {
        let now = Timestamp::now();
        if due(store, &account, now, observation.lead).as_ref() == Some(&observation)
            && same_device(&observation.prior, &next, now)
            && directory::restore_persisted_device_authoring_authority(
                epoch,
                &account.authority,
                &account.device_id,
                &next,
            )
        {
            store.set_device_authoring_authority(Some(next));
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            tracing::warn!(stage = "attestation_updated", "Local device observation");
        }
    });
    Ok(())
}

/// Run independently of the media watchdog. A slow query must never delay a
/// track shutdown or allow an expired attestation to authorize new media.
pub(super) async fn maintain_for_call(
    ctx: Rc<InksonContext>,
    account: ActiveAccountContext,
    generation: u64,
    live: impl Fn() -> bool,
) {
    let original = Some(account.clone());
    let lead = jiff::SignedDuration::from_secs(10);
    let mut attempted = None;
    while live() && ctx.session_matches(generation, &original) {
        let observation = ctx
            .state_store
            .read(|store| due(store, &account, Timestamp::now(), lead));
        if let Some(observation) = observation
            && attempted.as_ref() != Some(&observation)
        {
            attempted = Some(observation.clone());
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            tracing::warn!(stage = "attestation_due", "Call media admission");
            refresh_with_retries(&ctx, &account, generation, &observation, &live).await;
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(1)).await;
    }
}

async fn refresh_with_retries(
    ctx: &Rc<InksonContext>,
    account: &ActiveAccountContext,
    generation: u64,
    observation: &Observation,
    live: impl Fn() -> bool,
) {
    for attempt in 0..=3 {
        if !live() {
            return;
        }
        let Err(error) = refresh(
            ctx.clone(),
            account.clone(),
            generation,
            observation.clone(),
        )
        .await
        else {
            return;
        };
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        tracing::warn!(
            stage = "attestation_refresh_failed",
            "Local device observation"
        );
        let Some(hint) = crate::transport::auth::read_retry_hint(&error) else {
            return;
        };
        let backoff = std::time::Duration::from_secs(1 << attempt);
        let delay = backoff.max(hint.unwrap_or_default());
        if attempt == 3 || delay.as_millis() > i32::MAX as u128 {
            return;
        }
        crate::runtime_helpers::sleep_for(delay).await;
    }
}

pub(super) fn install(scope: &Scope, context: Rc<InksonContext>, clock: Cage<u64>) {
    let owner = scope.downgrade();
    let mut attempted = None;
    scope.effect(move || {
        let _ = clock.get();
        let _ = context.state_revision.get();
        let generation = context.session_generation.get();
        if !context.sync_bootstrap_complete.get() || context.token.get().is_empty() {
            return;
        }
        let Some(account) = context.active_account.get() else {
            return;
        };
        let Some(observation) = context
            .state_store
            .read(|store| expired(store, &account, Timestamp::now()))
        else {
            return;
        };
        // Store writes and search keystrokes cannot loop or retrigger a failed
        // lookup for the same expired observation.
        let key = (
            generation,
            observation.grant.clone(),
            observation.prior.device_projection.expires_at,
        );
        if attempted.as_ref() == Some(&key) {
            return;
        }
        attempted = Some(key);
        let Some(scope) = owner.upgrade() else { return };
        let ctx = context.clone();
        if let Err(error) = scope.spawn(async move {
            refresh_with_retries(&ctx, &account, generation, &observation, || true).await;
        }) {
            scope.report_error(error);
        }
    });
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{due, expired, same_device};
    use crate::state::current_index::search::tests::authorized_store;

    #[tokio::test(flavor = "current_thread")]
    async fn only_the_expired_observation_of_a_still_authorized_holder_is_refreshable() {
        let (_dir, mut store, account, _) = authorized_store().await;
        let snapshot = store.load();
        let prior = snapshot.device_authoring_authority.clone().unwrap();
        let end = prior.device_projection.expires_at;
        assert!(expired(&store, &account, end - jiff::SignedDuration::from_millis(1)).is_none());
        let lead = jiff::SignedDuration::from_secs(10);
        assert!(
            due(
                &store,
                &account,
                end - lead - jiff::SignedDuration::from_millis(1),
                lead
            )
            .is_none()
        );
        let early = due(&store, &account, end - lead, lead).unwrap();
        let old = expired(&store, &account, end).unwrap();
        assert!(early.prior == old.prior);
        assert!(
            store
                .search_session_valid_until(&account.authority, &account.device_id, end)
                .is_none()
        );
        assert!(!same_device(&prior, &prior, end));
        let mut next = prior.clone();
        next.device_projection.attested_at = end;
        next.device_projection.expires_at = crate::test_support::fixture_expiry(
            end,
            arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation,
        );
        assert!(same_device(&prior, &next, end));
        store.set_device_authoring_authority(Some(next.clone()));
        assert!(expired(&store, &account, end).is_none());
        assert!(
            store
                .search_session_valid_until(&account.authority, &account.device_id, end)
                .is_some()
        );
        next.device_projection.authorized_device_generation += 1;
        assert!(!same_device(&old.prior, &next, end));
        let mut closed = prior.clone();
        closed.device_projection.authorization_window.expires_at = Some(end);
        store.set_device_authoring_authority(Some(closed));
        assert!(expired(&store, &account, end).is_none());
        store.set_device_authoring_authority(None);
        assert!(expired(&store, &account, end).is_none());
        store.save(snapshot.clone());
        store.set_local_device_refresh_pending(true);
        assert!(due(&store, &account, end - lead, lead).is_none());
        assert!(expired(&store, &account, end).is_none());
        let mut revoked = snapshot;
        revoked.session_grant.as_mut().unwrap().grant_expires_at = Some(end);
        store.save(revoked);
        assert!(expired(&store, &account, end).is_none());
    }
}
