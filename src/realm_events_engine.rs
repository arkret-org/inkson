//! Per-stream `ak.self.committed_event.read.scan.v1` tail-follow engine.
//!
//! This is the Realm-scoped counterpart to [`crate::sync_engine`]. The account
//! engine drives `/_arkret/self/account/subscribe` (the account-aggregate
//! stream); this engine drives `POST /_arkret/self/streams/scan` for every
//! independent commit stream of the currently-selected Realm.
//!
//! Why a SECOND engine instead of reusing the account stream's cursor: the
//! account aggregate need not carry every Realm Event visible to the account,
//! while an authority commit stream is the durable Realm history itself. The
//! two are also cursor-incompatible: the account cursor is an opaque
//! subscription cursor, and a commit-stream cursor is that stream's own
//! `stream_position`.
//!
//! Each Realm and personal Sidecar owns an **independent** commit stream
//! ([`arkret_wire::StreamRef`]). There is no Realm-global order, no
//! Realm-global position and no Realm-global cursor to hold; this engine keeps
//! one durable position per stream ref ([`garth::CursorScope::CommitStream`])
//! and advances each of them on its own. A stream is drained by repeating the
//! scan while the Station reports `truncated`.
//!
//! The Station answers a scan with [`arkret_wire::CommittedEventView`] values,
//! preserving withheld disclosure without inventing a replacement Event.

mod own_live;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use own_live::private_cut;
mod own_station;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use own_station::refresh_read_only_history;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[cfg(test)]
use arkret_sdk::EventPayloadExt;
#[cfg(test)]
use garth::RealmReplica;
use garth::current_ingest::committed_views_to_client_events;
#[cfg(test)]
use garth::current_ingest::validate_floor_product_rows;
use garth::history_recovery::require_exact_claimed_rows;
use garth::{ClientEvent, CommittedEventView, RetrySchedule, StreamRef, StreamScanRequestBody};
pub(crate) use own_station::{
    refresh_accepted_sidecar, refresh_joined_realm, refresh_sidecar_history,
};

use crate::config::MultiProfileConfig;
// Native hosts share the app's verifier and durable projector through these
// narrow adapters, without exposing UI or the rest of the transport internals.
pub use crate::runtime::effects::{EffectKey, EffectOwner, EffectRegistry};
pub use crate::runtime::input::{StateStoreHandle, ValueCell, ValueReader};
pub use crate::state::LocalStateStore;
pub use crate::transport::websocket_rail::{SharedConnection, WebSocketRail};

/// Cancellation checks while the bounded subscription waits for a live hint.
const SUBSCRIBE_CANCEL_POLL: Duration = Duration::from_millis(250);

/// Runtime inputs consumed by the realm events engine. UI frameworks are
/// confined to the app adapter that constructs these handles.
#[derive(Clone)]
pub struct RealmEventsEngineContext {
    pub websocket_rail: crate::transport::websocket_rail::WebSocketRail,
    pub base_url: crate::runtime::input::ValueReader<String>,
    pub token: crate::runtime::input::ValueCell<String>,
    pub state_store: crate::runtime::input::StateStoreHandle,
    /// The realm the kanban view is currently showing. The engine exits when
    /// this no longer matches the realm it was spawned for, so a realm switch
    /// retires the old loop while `app` spawns a fresh one for the new realm.
    pub selected_realm_id: crate::runtime::input::ValueReader<String>,
    /// Whether the current route actually consumes a Realm stream. This lets a
    /// stream spawned on Board/Chat exit when navigation returns to Home.
    pub route_enabled: crate::runtime::input::ValueReader<bool>,
    /// Bumped once per pass that folded >= 1 new operation into the local
    /// store, so the kanban panel can re-project off a signal that is NOT the
    /// (cross-member-lossy) account `sync_cursor`.
    pub realm_live_epoch: crate::runtime::input::ValueCell<u64>,
    /// Removes transient message previews only after the matching final Event
    /// has been durably folded by this projector.
    pub message_stream_hub: Option<crate::views::message_streams::MessageStreamHub>,
    /// Active multi-profile config — the engine exits when the active profile
    /// rotates (mirrors the account engine's profile guard).
    pub profiles: crate::runtime::input::ValueReader<MultiProfileConfig>,
    pub effect: crate::runtime::effects::EffectHandle,
}

/// Shared product projection handles for a fully verified Realm replay.
struct RealmIngestProjector {
    reconcile_history_keys: bool,
    state_store: crate::runtime::input::StateStoreHandle,
    realm_id: String,
    digest_suite: arkret_sdk::DigestSuite,
    realm_live_epoch: crate::runtime::input::ValueCell<u64>,
    message_stream_hub: Option<crate::views::message_streams::MessageStreamHub>,
}

fn ingest_realm_batch(
    store: &mut crate::state::LocalStateStore,
    realm_id: &str,
    batch: &[ClientEvent],
) -> usize {
    crate::sync_engine::ingest_kanban_events(store, realm_id, batch)
        + crate::sync_engine::ingest_message_events(store, realm_id, batch)
        + crate::sync_engine::ingest_membership_events(store, realm_id, batch)
        + crate::sync_engine::ingest_moderation_events(store, batch)
}

/// Extract the verified sender endpoint from a service-accepted direct Message Event.
///
/// The Realm stream contains the canonical Event only after the Station's
/// normal schema, proof, authorization and admission gates. This function does
/// not invent a second ordinary proof verifier. Agent finals additionally
/// require locally verified historical signer evidence so a new runtime key
/// cannot terminate a preview authored by an older key.
pub(crate) fn accepted_direct_message_final<'a>(
    client_event: &'a ClientEvent,
    digest_suite: arkret_sdk::DigestSuite,
    store: &crate::state::LocalStateStore,
) -> Option<(&'a arkret_sdk::Event, arkret_sdk::SignalSequenceEndpoint)> {
    let event = client_event.reducer_input()?;
    if event.kind != arkret_sdk::EventKind::MessageCreate
        || event
            .validate_proof_bindings_with_digest_suite(digest_suite)
            .is_err()
    {
        return None;
    }
    if event.account_device_producer().ok().flatten().is_none() {
        let endpoint =
            crate::identity::agent_signer_evidence::verified_cached_agent_event_endpoint(
                event, store,
            )?;
        return Some((event, endpoint));
    }
    let method = event.producer_proof.as_ref()?.verification_method.as_str();
    let (controller, device) = method.rsplit_once('#')?;
    let controller = crate::mls_api_helpers::principal_core_id(controller).ok()?;
    if Some(&controller) != event.actor_id.signing_principal_id() {
        return None;
    }
    let device = arkret_sdk::DeviceId::new(device.to_owned()).ok()?;
    Some((
        event,
        arkret_sdk::SignalSequenceEndpoint::AccountDevice { device_id: device },
    ))
}

/// The Realm's live digest suite.
///
/// A Realm id is the suite-tagged digest of its own `ak.realm.create`, so the
/// suite every later Event in that Realm is bound under is readable from the
/// id itself. The former Seal-frontier `live_digest_suite` read is gone with
/// the Seal family.
fn realm_live_digest_suite(realm_id: &arkret_sdk::RealmId) -> arkret_sdk::DigestSuite {
    realm_id.digest_suite_code().digest_suite()
}

/// Run the Realm commit-stream follow loop for `realm_id` until the generation
/// is bumped, the active profile rotates, or the selected realm changes.
pub async fn run_realm_events_engine(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    realm_id: String,
    ctx: RealmEventsEngineContext,
) {
    run_realm_events_engine_with_transport(
        start_generation,
        generation,
        realm_id,
        ctx,
        |station: String| async move {
            crate::identity::session_refresh::provide_authenticated_sdk_client(&station).await
        },
    )
    .await;
}

/// Run the same verifier, follower and durable projector with a host-provided
/// authenticated SDK transport. Native hosts can supply their trust store;
/// the default app entry point retains the shared session provider.
pub async fn run_realm_events_engine_with_transport<P, F>(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    realm_id: String,
    ctx: RealmEventsEngineContext,
    provide: P,
) where
    P: Fn(String) -> F,
    F: std::future::Future<Output = anyhow::Result<arkret_sdk::http_client::Client>>,
{
    if realm_id.trim().is_empty() {
        return;
    }
    let start_profile_id = ctx.profiles.get().active_profile_id;
    let realm_id_typed = match arkret_sdk::RealmId::new(realm_id.clone()) {
        Ok(realm_id) => realm_id,
        Err(error) => {
            tracing::warn!(error = %error, realm_id, "invalid realm id for stream follow");
            return;
        }
    };
    let is_active = || {
        !ctx.effect.is_cancelled()
            && generation.get() == start_generation
            && ctx.profiles.get().active_profile_id == start_profile_id
            && ctx.selected_realm_id.get() == realm_id
            && ctx.route_enabled.get()
            && !ctx.base_url.get().trim().is_empty()
            && !ctx.token.get().trim().is_empty()
    };
    let projector = RealmIngestProjector {
        reconcile_history_keys: true,
        state_store: ctx.state_store.clone(),
        realm_id: realm_id.clone(),
        digest_suite: realm_live_digest_suite(&realm_id_typed),
        realm_live_epoch: ctx.realm_live_epoch.clone(),
        message_stream_hub: ctx.message_stream_hub,
    };
    let mut backoff = garth::ReconnectScope::Realm(&realm_id_typed).schedule();
    let mut replica = garth::own_station_results::OwnStationReplica::new(realm_id_typed.clone());
    let mut replica_session = None;
    let mut subscription_state = own_live::SubscriptionState::default();

    while is_active() {
        let http = match provide(ctx.base_url.get()).await {
            Ok(http) => http,
            Err(error) => {
                if !retry_after(
                    &mut backoff,
                    &is_active,
                    &crate::runtime_helpers::stream_error(error),
                )
                .await
                {
                    break;
                }
                continue;
            }
        };
        if !is_active() {
            break;
        }
        let own = match crate::transport::own_station_results::client_for_http(&http).await {
            Ok(own) => own,
            Err(error) => {
                if !retry_after(&mut backoff, &is_active, &error).await {
                    break;
                }
                continue;
            }
        };
        let session = match own.session().map_err(garth::Error::from) {
            Ok(session) => session.clone(),
            Err(error) => {
                if !retry_after(&mut backoff, &is_active, &error).await {
                    break;
                }
                continue;
            }
        };
        if replica_session.as_ref() != Some(&session) {
            replica = garth::own_station_results::OwnStationReplica::new(realm_id_typed.clone());
            replica_session = Some(session);
            subscription_state.reset();
        }
        match own_live::subscription(
            &own,
            &http,
            &realm_id_typed,
            &projector,
            &ctx,
            &is_active,
            &mut replica,
            &mut subscription_state,
            &mut backoff,
        )
        .await
        {
            Ok(hint) => {
                if !is_active()
                    || !crate::runtime_helpers::wait_for_reconnect(
                        backoff.next_delay_with_hint(hint),
                        &is_active,
                    )
                    .await
                {
                    break;
                }
            }
            Err(error) => {
                if !is_active() {
                    break;
                }
                if garth::classify_error(&error) == garth::RunErrorClass::Unauthorized {
                    match crate::identity::session_refresh::refresh_authenticated_session_after_unauthorized(
                        &ctx.base_url.get(),
                    )
                    .await
                    {
                        Ok(_) => continue,
                        Err(refresh_error)
                            if crate::api_error::is_terminal_session_grant_refresh_error(&refresh_error) =>
                        {
                            break;
                        }
                        Err(refresh_error) => {
                            if !retry_after(&mut backoff, &is_active, &crate::runtime_helpers::stream_error(refresh_error))
                                .await
                            {
                                break;
                            }
                            continue;
                        }
                    }
                }
                if !retry_after(&mut backoff, &is_active, &error).await {
                    break;
                }
            }
        }
    }
}

async fn retry_after<F: Fn() -> bool>(
    backoff: &mut RetrySchedule,
    is_active: &F,
    error: &garth::Error,
) -> bool {
    if !is_active() {
        return false;
    }
    let delay = backoff.next_delay_with_hint(error.reconnect_hint());
    tracing::warn!(
        %error,
        retry_delay_ms = delay.as_millis(),
        "Realm stream follow interrupted; retrying"
    );
    crate::runtime_helpers::wait_for_reconnect(delay, is_active).await
}

/// Read the private scope's MLS current from a complete authority-signed cut.
/// Parent Realm state and a shape-only Sidecar GET cannot supply this binding.
pub(crate) async fn verified_sidecar_mls_current(
    api: &crate::transport::TransportClient,
    scope: &arkret_sdk::ScopeRef,
) -> garth::Result<(
    arkret_wire::MlsGroupValue,
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
)> {
    let arkret_sdk::ScopeRef::Realm { realm_id } = scope else {
        return Err(protocol(
            "Sidecar current read requires its native effective scope",
        ));
    };
    let stream = StreamRef::from_scope(scope, None)?;
    let http = api.http();
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let response = client.snapshot_head(&stream).await?;
    let mut replica = garth::own_station_results::OwnStationReplica::for_sidecar(realm_id.clone());
    replica.install_bound_snapshot(&response)?;
    let snapshot = response.value()?;
    if !snapshot
        .visible_stream_heads
        .iter()
        .any(|head| head.stream_ref == stream)
    {
        return Err(protocol(
            "authorized current Snapshot does not cover this Sidecar stream",
        ));
    }
    let current =
        crate::current_projection::current_mls_group(&snapshot.current_state_entries, scope)
            .ok_or_else(|| protocol("verified Sidecar Snapshot has no current MLS group"))?;
    client.check_session()?;
    Ok((current, client))
}

#[cfg(test)]
fn holder_pcr_root_authorization(
    bundle: &arkret_sdk::RealmAuthorityBundle,
    realm: &arkret_sdk::RealmId,
    actor: &arkret_sdk::ActorId,
) -> garth::Result<arkret_sdk::AuthorizationRef> {
    let event = &bundle.genesis_event;
    let commit = &bundle.genesis_commit;
    let payload = event
        .typed_payload::<arkret_wire::event_spec::RealmCreate>()
        .map_err(protocol)?;
    if bundle.realm_id != *realm
        || event.realm_id().as_ref() != Some(realm)
        || event.kind != arkret_sdk::EventKind::RealmCreate
        || event.scope_ref != arkret_sdk::ScopeRef::RealmGenesis
        || event.actor_id != *actor
        || actor.as_account_id().is_none()
        || payload.object.purpose != arkret_sdk::RealmPurpose::PrincipalControl
        || arkret_sdk::RealmId::from_event_id(&event.event_id) != *realm
        || commit.event_ref != event.event_id
        || commit.realm_id() != Some(realm)
        || commit.stream_position != 0
        || commit.previous_commit_ref.is_some()
        || commit.stream_ref
            != (StreamRef::Realm {
                realm_id: realm.clone(),
            })
    {
        return Err(protocol(
            "root authorization does not bind this holder's exact human PCR genesis",
        ));
    }
    payload.object.validate().map_err(protocol)?;
    arkret_sdk::AuthorizationRef::new(event.event_id.to_string()).map_err(protocol)
}

/// Verify the original scope create under the current Realm authority and a
/// continuous parent stream ending at the signed current snapshot cut.
pub(crate) async fn verified_creator_create(
    http: &arkret_sdk::http_client::Client,
    intent: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent,
) -> garth::Result<(
    arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate,
    arkret_sdk::RealmStateSnapshot,
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
)> {
    for attempt in 0..3 {
        let result = verified_creator_create_at_cut(http, intent).await;
        if !creator_cut_changed(&result) || attempt == 2 {
            return result;
        }
        crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
    }
    unreachable!("the bounded creator-cut loop always returns")
}

fn creator_cut_changed<T>(result: &garth::Result<T>) -> bool {
    matches!(result, Err(garth::Error::AuthorityCutBehind))
        || matches!(result, Err(garth::Error::Api { status: 503, error, .. })
            if error.error_code() == Some(arkret_wire::ErrorCode::RealmStateSnapshotUnavailable))
}

async fn verified_creator_create_at_cut(
    http: &arkret_sdk::http_client::Client,
    intent: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent,
) -> garth::Result<(
    arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate,
    arkret_sdk::RealmStateSnapshot,
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
)> {
    let (client, response, cut) = creator_own_station_cut(http, intent).await?;
    // client-sync, founding original disclosure: the exact founding original is disclosed to a
    // current member even when position zero precedes its history floor.
    let realm = intent.effective_scope().require_realm_id()?;
    if intent.scope_create_event_id() != &realm.event_id() {
        return Err(protocol("creator intent names another Realm genesis"));
    }
    let original =
        garth::own_station_results::read_collaboration_realm_genesis(&client, realm).await?;
    let full = match original.value()? {
        CommittedEventView::Full(full) => full.clone(),
        _ => return Err(protocol("creator original Create is withheld")),
    };
    let accepted =
        arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate::new(
            intent,
            full.event,
            full.commit,
            realm.digest_suite_code().digest_suite(),
            cut,
        )?;
    creator_own_station_unchanged(&client, &response).await?;
    Ok((accepted, response.into_value()?, client))
}

pub(crate) type CreatorOwnSnapshot =
    arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
        arkret_sdk::StreamRef,
        arkret_sdk::RealmStateSnapshot,
    >;

async fn creator_own_station_cut(
    http: &arkret_sdk::http_client::Client,
    intent: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent,
) -> garth::Result<(
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    CreatorOwnSnapshot,
    arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAuthority,
)> {
    use arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAuthority;
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let realm_id = intent.effective_scope().require_realm_id()?;
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let response = client.snapshot_head(&realm_stream).await?;
    garth::own_station_results::consume_bound_snapshot(&response, &realm_stream)?;
    let snapshot = response.value()?;
    own_station::validate_current_product(snapshot, realm_id)?;
    let genesis = snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmGenesis,
                value,
                ..
            } => Some(value),
            _ => None,
        })
        .ok_or_else(|| protocol("creator current original omits Realm Genesis"))?;
    let genesis: arkret_sdk::RealmGenesis =
        serde_json::from_value(genesis.clone()).map_err(protocol)?;
    let session = response.session();
    let sequence = garth::mls::creator::next_creator_read_sequence()?;
    let cut = MlsCreatorBootstrapAuthority::own_station(
        snapshot.clone(),
        genesis,
        session.account_id().clone(),
        session.grant_ref().clone(),
        session.epoch(),
        sequence,
    )?;
    client.check_session()?;
    Ok((client, response, cut))
}

async fn creator_own_station_unchanged(
    client: &arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    before: &CreatorOwnSnapshot,
) -> garth::Result<()> {
    let after = client.snapshot_head(before.request()).await?;
    garth::own_station_results::consume_bound_snapshot(&after, before.request())?;
    if before.value()?.governance_generation != after.value()?.governance_generation
        || before.value()?.visible_stream_heads != after.value()?.visible_stream_heads
    {
        return Err(garth::Error::AuthorityCutBehind);
    }
    client.check_session()?;
    Ok(())
}

/// Exact creator query at a complete independently verified current cut.
/// Missing disclosure, an incomplete chain or a changed cut is unavailable,
/// never evidence that a queued Genesis can be replaced.
pub(crate) async fn verified_creator_genesis(
    http: &arkret_sdk::http_client::Client,
    intent: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent,
    pinned_create: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate,
) -> garth::Result<(
    arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAuthority,
    arkret_sdk::RealmStateSnapshot,
    Option<arkret_sdk::CommittedEventFullView>,
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
)> {
    for attempt in 0..3 {
        let result = verified_creator_genesis_at_cut(http, intent, pinned_create).await;
        if !creator_cut_changed(&result) || attempt == 2 {
            return result;
        }
        // This is only a read retry. No absence or winner is published until
        // new own-Station originals and their complete chain agree.
        crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
    }
    unreachable!("the bounded creator-cut loop always returns")
}

async fn verified_creator_genesis_at_cut(
    http: &arkret_sdk::http_client::Client,
    intent: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent,
    pinned_create: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAcceptedCreate,
) -> garth::Result<(
    arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapAuthority,
    arkret_sdk::RealmStateSnapshot,
    Option<arkret_sdk::CommittedEventFullView>,
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
)> {
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let read = garth::mls::creator::read_creator_scope(&client, intent).await?;
    own_station::validate_current_product(
        &read.snapshot,
        intent.effective_scope().require_realm_id()?,
    )?;
    if read.accepted_create.accepted_event() != pinned_create.accepted_event()
        || read.accepted_create.covering_commit() != pinned_create.covering_commit()
        || read.accepted_create.digest_suite() != pinned_create.digest_suite()
    {
        return Err(protocol(
            "creator current differs from its pinned founding original",
        ));
    }
    client.check_session()?;
    Ok((read.authority, read.snapshot, read.genesis, client))
}

/// Pull one stream forward from its durable position until the Station stops
/// reporting a truncated window.
pub(crate) async fn resolve_stream_agent_keys(
    http: &arkret_sdk::http_client::Client,
    state_store: &crate::runtime::input::StateStoreHandle,
    projection_changed: bool,
) -> garth::Result<bool> {
    let changed = crate::identity::agent_signer_evidence::prefetch_durable_historical_agent_keys(
        http,
        state_store,
    )
    .await;
    state_store
        .read(|store| store.begin_durable_flush())
        .map_err(|error| garth::Error::Protocol(error.to_string()))?
        .wait()
        .await
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
    Ok(changed || projection_changed)
}

#[derive(Default)]
pub struct VerifiedAccountFrame {
    /// Recoverable stream-local interruption; no complete Account cut exists.
    stream_interruption: Option<garth::Error>,
    own_pages: Vec<garth::own_station_results::OwnStationScanPage>,
    own_replicas: BTreeMap<StreamRef, garth::own_station_results::OwnStationReplica>,
    own_client: Option<arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    own_windows: Vec<(
        arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
        usize,
    )>,
    current_snapshots: BTreeMap<String, VerifiedCurrentSnapshot>,
    pub(crate) private_snapshots: BTreeMap<arkret_sdk::RealmId, VerifiedCurrentSnapshot>,
    pub(crate) private_audience: Option<crate::sidecar::VerifiedAudience>,
    pub(crate) pin_disclosures: BTreeMap<String, PinDisclosureTransition>,
    genesis_roles: BTreeMap<
        String,
        Option<arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose>,
    >,
    /// `preview_only` windows whose whole readable prefix this client
    /// replayed from genesis through a verified scan: exact from here on.
    resolved_preview_streams: BTreeSet<StreamRef>,
    /// `preview_only` windows that stay display-only in this frame.
    preview_streams: BTreeSet<StreamRef>,
}

/// Live reader cuts for Pin disclosure continuity and independently admitted
/// history windows for interrupted batches. Neither is serialized as wire evidence.
#[derive(Default)]
pub(crate) struct AccountRecoveryHistory {
    current_by_realm: BTreeMap<
        arkret_sdk::RealmId,
        (
            arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot,
            garth::own_station_results::OwnStationReplica,
        ),
    >,
    windows: BTreeMap<StreamRef, RecoveredAccountWindow>,
}

struct RecoveredAccountWindow {
    session: arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot,
    window: arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
    replica: garth::own_station_results::OwnStationReplica,
    pages: Vec<garth::own_station_results::OwnStationScanPage>,
}

impl AccountRecoveryHistory {
    /// Only committed reader cuts carry over to the next independent Account batch.
    pub(crate) fn retain_complete_cuts(&mut self) {
        self.windows.clear();
    }
    pub(crate) fn retain(&mut self, proof: &mut VerifiedAccountFrame) -> garth::Result<()> {
        proof.check_session()?;
        let Some(client) = &proof.own_client else {
            return Ok(());
        };
        let session = client.session()?.clone();
        let mut pages = std::mem::take(&mut proof.own_pages).into_iter();
        for (window, count) in std::mem::take(&mut proof.own_windows) {
            let pages: Vec<_> = pages.by_ref().take(count).collect();
            if proof
                .own_replicas
                .get(&window.stream_ref)
                .is_some_and(|replica| replica.is_sidecar())
            {
                continue;
            }
            if let Some(replica) = proof.own_replicas.remove(&window.stream_ref) {
                self.windows.insert(
                    window.stream_ref.clone(),
                    RecoveredAccountWindow {
                        session: session.clone(),
                        window,
                        replica,
                        pages,
                    },
                );
            }
        }
        // Retention is bounded across the entire batch, not per Realm/window.
        let mut bytes = 0usize;
        for window in self.windows.values() {
            if let Some(snapshot) = window.replica.snapshot() {
                bytes = bytes.saturating_add(
                    serde_json::to_vec(snapshot)
                        .map_err(|error| garth::Error::Protocol(error.to_string()))?
                        .len(),
                );
            }
            for page in &window.pages {
                bytes = bytes.saturating_add(
                    serde_json::to_vec(page.rows()?)
                        .map_err(|error| garth::Error::Protocol(error.to_string()))?
                        .len(),
                );
            }
        }
        if bytes > 64 * 1024 * 1024 || self.windows.len() > 128 {
            self.windows.clear();
        }
        Ok(())
    }
}

/// A successful Garth continuity check between complete head snapshots in one live reader session.
#[derive(Clone)]
pub(crate) struct PinDisclosureTransition {
    pub(crate) previous: arkret_wire::RealmSnapshotId,
    pub(crate) incoming: arkret_wire::RealmSnapshotId,
}

impl PinDisclosureTransition {
    fn install(
        replica: &mut garth::own_station_results::OwnStationReplica,
        response: &CreatorOwnSnapshot,
    ) -> garth::Result<Option<Self>> {
        let previous = replica
            .snapshot()
            .map(|snapshot| snapshot.snapshot_id.clone());
        replica.install_bound_snapshot(response)?;
        let incoming = &response.value()?.snapshot_id;
        Ok(previous
            .filter(|previous| previous != incoming)
            .map(|previous| Self {
                previous,
                incoming: incoming.clone(),
            }))
    }
}

/// Complete current material at a signature-verified head. Only the fetch
/// below constructs this capability; an Account current subset cannot.
pub(crate) struct VerifiedCurrentSnapshot {
    snapshot: arkret_wire::RealmStateSnapshot,
}

impl VerifiedCurrentSnapshot {
    pub(crate) fn snapshot(&self) -> &arkret_wire::RealmStateSnapshot {
        &self.snapshot
    }
}

pub(crate) fn snapshot_covers_account_cut(
    snapshot: &arkret_wire::RealmStateSnapshot,
    current: &arkret_models_collaboration::sync_frames::current_states::AccountStateView,
) -> bool {
    &snapshot.realm_id == &current.realm_id
        && snapshot.governance_generation >= current.governance_generation
        && current.stream_heads.iter().all(|old| {
            snapshot.visible_stream_heads.iter().any(|new| {
                new.stream_ref == old.stream_ref
                    && (new.stream_position > old.stream_position
                        || (new.stream_position == old.stream_position
                            && new.commit_id == old.commit_id))
            })
        })
}

impl VerifiedAccountFrame {
    #[cfg(test)]
    pub(crate) fn test_own_context(
        client: arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    ) -> Self {
        Self {
            own_client: Some(client),
            ..Self::default()
        }
    }

    pub(crate) fn stage_own_checkpoints(
        &self,
        store: &mut crate::state::LocalStateStore,
    ) -> Result<(), String> {
        self.stage_own_checkpoints_for(store, false)
    }

    pub(crate) fn require_current_own_checkpoints(
        &self,
        store: &mut crate::state::LocalStateStore,
        public_only: bool,
    ) -> anyhow::Result<()> {
        if let Some(client) = &self.own_client {
            self.check_session()?;
            for (stream, replica) in &self.own_replicas {
                if public_only && replica.is_sidecar() {
                    continue;
                }
                store.require_own_station_checkpoint_current(client, replica, stream)?;
            }
        }
        Ok(())
    }

    fn stage_own_checkpoints_for(
        &self,
        store: &mut crate::state::LocalStateStore,
        public_only: bool,
    ) -> Result<(), String> {
        if let Some(client) = &self.own_client {
            self.check_session().map_err(|error| error.to_string())?;
            for (stream, replica) in &self.own_replicas {
                if public_only && replica.is_sidecar() {
                    continue;
                }
                store.stage_own_station_commit_stream_checkpoint(
                    client,
                    replica,
                    stream,
                    &self.own_pages,
                )?;
            }
        }
        Ok(())
    }

    /// The caller holds the batch's verified projection transaction.
    pub(crate) fn stage_independent_public_history(
        &self,
        store: &mut crate::state::LocalStateStore,
    ) -> Result<(), String> {
        self.check_session().map_err(|error| error.to_string())?;
        for page in &self.own_pages {
            let rows = page.rows().map_err(|error| error.to_string())?;
            // Private Sidecar history/current always crosses one same-cut
            // barrier. Public history alone does not assert typed current.
            if rows.is_empty()
                || rows.iter().any(|row| {
                    self.own_replicas
                        .get(&row.commit().stream_ref)
                        .is_some_and(|replica| replica.is_sidecar())
                })
            {
                continue;
            }
            store.ingest_verified_message_history(page)?;
            crate::identity::agent_signer_evidence::index_verified_committed_page(store, page)?;
        }
        self.stage_own_checkpoints_for(store, true)
    }

    pub(crate) fn take_stream_interruption(&mut self) -> Option<garth::Error> {
        self.stream_interruption.take()
    }

    pub(crate) fn own_pages(&self) -> &[garth::own_station_results::OwnStationScanPage] {
        &self.own_pages
    }
    pub(crate) fn check_session(&self) -> garth::Result<()> {
        if let Some(client) = &self.own_client {
            client.check_session()?;
        }
        Ok(())
    }

    pub(crate) fn project_transaction<R>(
        &self,
        store: &mut crate::state::LocalStateStore,
        body: impl FnOnce(&mut crate::state::LocalStateStore) -> Result<R, String>,
    ) -> Result<R, String> {
        store.verified_projection_transaction(|store| {
            self.check_session().map_err(|error| error.to_string())?;
            if let Some(client) = &self.own_client
                && store.active_authority().as_ref()
                    != Some(
                        client
                            .session()
                            .map_err(|error| error.to_string())?
                            .account_id(),
                    )
            {
                return Err("ordinary frame belongs to another account store".into());
            }
            body(store)
        })
    }

    pub(crate) fn current_snapshots(&self) -> &BTreeMap<String, VerifiedCurrentSnapshot> {
        &self.current_snapshots
    }

    pub(crate) fn genesis_roles(
        &self,
    ) -> &BTreeMap<
        String,
        Option<arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose>,
    > {
        &self.genesis_roles
    }

    /// Preview windows the verified genesis replay settled as exact.
    pub fn resolved_preview_streams(&self) -> &BTreeSet<StreamRef> {
        &self.resolved_preview_streams
    }

    /// Preview windows that remain display-only.
    pub fn preview_streams(&self) -> &BTreeSet<StreamRef> {
        &self.preview_streams
    }

    /// The frame the product layer may consume. An entry whose current cut,
    /// rows or baseline coverage read a still-preview stream loses its
    /// current and baseline unless a separately verified signed Snapshot
    /// covers that cut. Preview committed rows remain display-only.
    pub fn product_frame(
        &self,
        frame: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    ) -> arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame {
        let mut product = frame.clone();
        if let Some(realms) = product.realms_page.as_mut() {
            for (realm, entry) in &mut realms.entries {
                if !self.current_snapshots.contains_key(realm)
                    && crate::state::current_index::current_reads_preview_stream(
                        entry,
                        &self.resolved_preview_streams,
                    )
                {
                    entry.current = None;
                    entry.baseline = None;
                }
            }
        }
        product
    }
}

fn protocol(error: impl std::fmt::Display) -> garth::Error {
    garth::Error::Protocol(error.to_string())
}

/// Strictly parse every current row of an exact signed single-stream
/// snapshot as its registered typed family. The rows are committed by the
/// Station signature Garth verified with the historical key of the snapshot's
/// governing tenure; their covering Commits lie at or before the signed head.
///
/// - Every row names this Realm stream as its `source_stream_ref` at a position no later than the
///   signed head.
/// - `realm_genesis` and `realm_authority_root` are the genesis projections: their covering Commit
///   is the verified bundle's exact genesis Commit, the genesis value is the genesis Event's
///   `object`, and the root is the generation-zero creator controller.
/// - Other admitted families are the ordinary bootstrap closure a single governing Station issues:
///   profile, policy bundle (including a join policy the Station evaluated at admission), join rule
///   (a restricted mode needs an automatic gate in that bundle), history access (equal to the
///   signed floor's `history_access`), discovery, the alias and plaintext-visible-services facets,
///   member state, Realm-scoped Strand and the default-Strand pointer, which must name a Strand in
///   the same signed cut, the `message_revision` of each message (a create carrier's Strand must be
///   present in the cut; its mutable current revision is not its creation Commit), and the
///   `object_redaction` of a Message or Event, whose every assertion names that exact subject.
///
/// MLS, Space structural siblings, placement, Invite registers and grants
/// use their existing SDK value types and retain their exact Realm subjects.
/// Missing structural siblings, unknown families and cross-row mismatches
/// reject the whole snapshot.
#[cfg(test)]
fn validate_signed_floor_rows(
    realm_id: &arkret_sdk::RealmId,
    bundle: &arkret_sdk::RealmAuthorityBundle,
    signed_head: &arkret_wire::CommitStreamHead,
    history_access: arkret_sdk::HistoryAccess,
    rows: &[arkret_wire::CurrentState],
) -> garth::Result<()> {
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let genesis_commit = &bundle.genesis_commit;
    if bundle.realm_id != *realm_id
        || signed_head.stream_ref != realm_stream
        || genesis_commit.stream_ref != realm_stream
        || genesis_commit.stream_position != 0
        || genesis_commit.event_ref != bundle.genesis_event.event_id
    {
        return Err(protocol(
            "signed floor snapshot is not this Realm stream's verified genesis chain",
        ));
    }
    let genesis_revision = arkret_wire::CurrentRevision {
        commit_id: genesis_commit.commit_id.clone(),
        stream_position: 0,
    };
    let payload = serde_json::to_value(&bundle.genesis_event.payload).map_err(protocol)?;
    let object = payload
        .get("object")
        .ok_or_else(|| protocol("Genesis has no object"))?;
    validate_floor_product_rows(
        realm_id,
        signed_head,
        history_access,
        rows,
        &genesis_revision,
        object,
        &bundle.genesis_event.actor_id,
    )
}

/// Bind one aggregate frame to the current authenticated own-Station session.
/// Current rows must match a covering own-Station snapshot, and each exact
/// history window must match its independent accepted stream scan. Limited
/// preview history stays display-only until its window is independently admitted.
pub async fn verify_account_frame_commits(
    http: &arkret_sdk::http_client::Client,
    frame: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
) -> garth::Result<VerifiedAccountFrame> {
    verify_account_frame_recovering(http, frame, &mut AccountRecoveryHistory::default()).await
}

pub(crate) async fn verify_account_frame_recovering(
    http: &arkret_sdk::http_client::Client,
    frame: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    recovery: &mut AccountRecoveryHistory,
) -> garth::Result<VerifiedAccountFrame> {
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    own_station::account_frame(client, frame, recovery).await
}

/// Committed rows of one Realm entry grouped by their exact stream, each
/// stream named by exactly one window of the entry.
fn claimed_rows_by_stream<'a>(
    realm_id: &arkret_sdk::RealmId,
    entry: &'a arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
) -> garth::Result<BTreeMap<StreamRef, Vec<&'a CommittedEventView>>> {
    let mut windows = BTreeSet::new();
    for window in entry.streams.iter().flatten() {
        if window.stream_ref.realm_id() != Some(realm_id) {
            return Err(garth::Error::Protocol(
                "account frame stream window belongs to another Realm".to_owned(),
            ));
        }
        if !windows.insert(&window.stream_ref) {
            return Err(garth::Error::Protocol(
                "account frame repeats a stream window".to_owned(),
            ));
        }
    }
    let mut by_stream: BTreeMap<StreamRef, Vec<&CommittedEventView>> = BTreeMap::new();
    let mut seen_rows = BTreeSet::new();
    for row in entry.committed_events.iter().flatten() {
        if row.commit().realm_id() != Some(realm_id) {
            return Err(garth::Error::Protocol(
                "account frame Commit belongs to another Realm".to_owned(),
            ));
        }
        if !seen_rows.insert((
            row.commit().stream_ref.clone(),
            row.commit().stream_position,
        )) {
            return Err(garth::Error::Protocol(
                "account frame repeats a committed stream position".to_owned(),
            ));
        }
        if !windows.contains(&row.commit().stream_ref) {
            return Err(garth::Error::Protocol(
                "account frame Commit has no exact stream window head".to_owned(),
            ));
        }
        by_stream
            .entry(row.commit().stream_ref.clone())
            .or_default()
            .push(row);
    }
    Ok(by_stream)
}

#[cfg(test)]
mod tests;
