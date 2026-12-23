//! `EventSubmitter` — the authenticated producer-submission engine.
//!
//! A user write is one producer Event or one registered atomic unit. Authoring finalizes each
//! content-bound `event_id` exactly once: there is no chain position, no
//! predecessor, no basis and no precondition to resolve, so nothing after the
//! authoring boundary can change the identity. The frozen
//! [`arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody`] is what the
//! durable queue stores, and the current governance Station's authority-signed
//! [`arkret_wire::StreamCommit`] is the only finality signal.
//!
//! Retry, backoff and terminal classification belong to
//! [`garth::OutboundEngine`]. This module owns the host-side concerns the
//! engine deliberately does not have: the replay generation fence, the
//! post-commit local actions, and the join back to the optimistic UI row.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock as SyncOnceLock, PoisonError};
use std::time::Duration;

use anyhow::Context;
use arkret_wire::event_kind_str;
use garth::{
    OutboundEngine, OutboundEngineOutcome, OutboundQueueStore as _, QueuedSubmission,
    SendQueueStatus,
};
use serde_json::Value;

use crate::ephemeral::ensure_authority_accepted;
use crate::identity::authoring_generation::{
    GenerationFenceDecision, ResolvedQueueGenerationFence,
};
use crate::models::{BackfillView, EventSubmissionProgress};
use crate::operation::{EventIntent, LocalOperation};
use crate::outbound_store::{InksonOutboundStore, OutboundLane};

mod authoring_unit;
mod authority;
mod card_placement;
#[cfg(all(not(target_arch = "wasm32"), feature = "spec-conformance"))]
pub(crate) mod conformance_transport;
mod message_authoring;
pub(crate) use message_authoring::SendTiming;
mod metadata;
mod outbound_recovery;
pub(crate) mod recovery;
mod strand_watch;
#[cfg(test)]
pub(crate) use authoring_unit::author_event_unit_for_test;
use authoring_unit::{UnitAuthoringChain, validate_authored_unit_shape};
#[cfg(test)]
pub(crate) use authority::creator_cache_belongs_to_closed_attempt;
#[cfg(test)]
pub(crate) use authority::verify_creator_genesis_producer;
use authority::*;
pub(crate) use authority::{original_creator_checkpoint_secret, restored_creator_artifacts};
#[cfg(test)]
pub(crate) use message_authoring::retry_frozen_message;
pub(crate) use message_authoring::{MessageSendAttempt, drive_message_send};
pub(crate) use strand_watch::ensure_strand_watch_settled;
#[cfg(test)]
pub(crate) use tests::queue_message_operation_for_test;

/// Largest page one stream scan asks for. The wire ceiling is 1000.
const STREAM_SCAN_PAGE: u16 = 500;

/// Host wall clock for the durable outbound engine.
///
/// The engine's retry ledger is persisted in milliseconds, so it has to read
/// the same clock the rest of the client does rather than `arkret_canonical::Timestamp::now`
/// directly: on wasm that reading goes through the platform-safe shim.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct InksonHostClock;

impl garth::HostClock for InksonHostClock {
    fn now(&self) -> arkret_canonical::Timestamp {
        crate::clock::now_utc()
    }
}

type InksonOutboundEngine = OutboundEngine<InksonOutboundStore, InksonHostClock>;
#[cfg(not(all(not(target_arch = "wasm32"), feature = "spec-conformance")))]
type InksonAuthorityClient =
    garth::AuthorityClient<arkret_sdk::http_client::own_station_results::OwnStationStateClient>;
#[cfg(all(not(target_arch = "wasm32"), feature = "spec-conformance"))]
type InksonAuthorityClient = garth::AuthorityClient<conformance_transport::ObservedTransport>;

/// The write is safely persisted and will be retried.
///
/// It is keyed by the holder-local operation id rather than by the Event id:
/// the user's operation is what the optimistic row and the interface are
/// talking about, and it stays put across every transport attempt.
#[derive(Debug, thiserror::Error)]
#[error(
    "operation {operation_id} is durably queued for retry{detail}",
    detail = reason
        .as_deref()
        .map(|reason| format!(": {reason}"))
        .unwrap_or_default()
)]
pub(crate) struct DurablyQueuedError {
    pub(crate) operation_id: String,
    pub(crate) reason: Option<String>,
}

pub(crate) fn is_durably_queued_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<DurablyQueuedError>().is_some()
}

pub(crate) fn is_own_station_session_changed(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<arkret_sdk::http_client::Error>(),
            Some(arkret_sdk::http_client::Error::OwnStationSessionChanged)
        ) || matches!(
            cause.downcast_ref::<garth::Error>(),
            Some(garth::Error::OwnStationSessionChanged)
        )
    })
}

/// Read the accepted membership original selected by a bound project snapshot.
pub(crate) async fn join_original(
    submitter: &crate::event_submit::EventSubmitter,
    realm: &arkret_sdk::RealmId,
    member: &arkret_sdk::ActorId,
    snapshot: &arkret_sdk::RealmStateSnapshot,
) -> anyhow::Result<arkret_sdk::Event> {
    let revision = snapshot
        .active_realm_member_revision(member)
        .ok_or_else(|| anyhow::anyhow!("No verified current joined membership"))?;
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let page = submitter
        .scan_stream(&stream, revision.stream_position.checked_sub(1), 1)
        .await?;
    let row = page
        .0
        .committed_events
        .first()
        .ok_or_else(|| anyhow::anyhow!("Accepted membership original is unavailable"))?;
    anyhow::ensure!(
        row.commit().commit_id == revision.commit_id
            && row.commit().stream_position == revision.stream_position
            && row.commit().stream_ref == stream,
        "Membership original differs from current revision"
    );
    let event = row
        .reducer_input()
        .ok_or_else(|| anyhow::anyhow!("Membership original is withheld"))?;
    anyhow::ensure!(
        event.realm_id().as_ref() == Some(realm),
        "Membership original belongs to another Realm"
    );
    Ok(event.clone())
}

/// Scan one independent commit stream from an authenticated HTTP client.
///
/// [`EventSubmitter::scan_stream`] is the ordinary entry point; this free form
/// exists for the identity and pairing paths that authenticate an Event before
/// a submitter (which needs a bound account authority) can be built.
///
/// There is deliberately no Realm-wide cursor: the Realm and each
/// Sidecar have their own stream, and the caller drives the tail of each one it
/// is entitled to read.
pub(crate) async fn scan_stream_with(
    http: &arkret_sdk::http_client::Client,
    stream_ref: &arkret_wire::StreamRef,
    after_position: Option<u64>,
    limit: u16,
) -> anyhow::Result<BackfillView> {
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(after_position),
        limit: limit.clamp(1, 1000),
    };
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    Ok(BackfillView::from(
        garth::AuthorityClient::new(client)
            .scan(&request)
            .await
            .map_err(anyhow::Error::from)?,
    ))
}

/// Compare a producer-authored Event with its accepted projection.
///
/// Acceptance retains the exact producer envelope: the current governance
/// Station answers an Event with its own signed `StreamCommit` and never appends
/// an admission proof to, or rewrites any signed field of, the Event itself.
/// Callers that re-read an Event they authored use this to prove that.
pub(crate) fn accepted_event_preserves_authored_envelope(
    accepted: &arkret_sdk::Event,
    authored: &arkret_sdk::Event,
    digest_suite: arkret_sdk::DigestSuite,
) -> anyhow::Result<bool> {
    Ok(accepted.event_id == authored.event_id
        && arkret_sdk::Hash::new(accepted.event_digest_with_digest_suite(digest_suite)?)?
            == arkret_sdk::Hash::new(authored.event_digest_with_digest_suite(digest_suite)?)?
        && accepted == authored)
}

/// One stage of an atomic unit, built from the members already authored before
/// it. A stage may yield several intents when none of them names another.
/// See [`EventSubmitter::author_event_unit`].
pub(crate) type EventUnitStep =
    Box<dyn FnOnce(&[arkret_sdk::AuthoredEvent]) -> anyhow::Result<Vec<EventIntent>> + Send>;

/// What the host still owes after the Station returns an accepted commit.
///
/// garth's engine has no post-accept hook: a commit ends the queue item's
/// life, and anything else that has to happen is the host's, run here while
/// the accepted commit is in hand.
enum PostAccept {
    /// Nothing beyond the optimistic-row join every submission does.
    None,
    /// Install the MLS group state this device staged while authoring the
    /// commit. `authority_hints` carry the checked KeyPackage claim evidence
    /// for every leaf the commit newly occupies.
    InstallMlsCommit {
        authority: arkret_sdk::AccountId,
        device_id: arkret_sdk::DeviceId,
        authority_hints: Vec<crate::mls::governance_proof::MlsLeafAuthorityHint>,
        state_store: crate::runtime::input::StateStoreHandle,
    },
}

/// Everything one durable submission needs besides its frozen request.
struct QueuedWrite {
    lane: OutboundLane,
    submission: QueuedSubmission,
    local_operation_id: String,
    post_accept: PostAccept,
    retry_scope: InteractiveRetryScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InteractiveRetryScope {
    Ordinary,
    RealmBootstrap,
}

pub(crate) struct CommittedRealmBootstrap {
    pub(crate) realm_id: arkret_sdk::RealmId,
    pub(crate) first_commit: arkret_wire::StreamCommit,
}

/// The closed local selector is derived before any scope-create write. It never
/// becomes a field of the Realm-create payload or an authority assertion.
pub(crate) fn creator_intent_for_submission(
    submission: &garth::QueuedSubmission,
    device_id: arkret_sdk::DeviceId,
) -> anyhow::Result<arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent> {
    let create = submission.primary_event();
    let scope = match create.kind {
        arkret_sdk::EventKind::RealmCreate => arkret_sdk::ScopeRef::Realm {
            realm_id: create.require_realm_id()?,
        },
        _ => anyhow::bail!("creator intent requires a Realm create"),
    };
    let proof = create
        .producer_proof
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("creator intent requires a signed scope-create unit"))?;
    Ok(
        arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent::new(
            create.actor_id.clone(),
            scope.clone(),
            device_id,
            proof.verification_method.clone(),
            arkret_sdk::MlsGovernanceBindingPayload::new(scope, None, 0, 0, 0)?,
            submission.request.clone(),
        )?,
    )
}

/// A browser runtime has multiple outbound triggers: the foreground writer and
/// the account-sync drain. Engines opened on the same durable store do not
/// share an in-memory lease, so forwarding needs a runtime single-writer gate.
/// Durable enqueue uses the store's own mutation gate and must not wait for a
/// network attempt or its retry delay.
fn outbound_submit_lock(lane: OutboundLane) -> &'static tokio::sync::Mutex<()> {
    static STANDARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static MLS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    match lane {
        OutboundLane::Standard => &STANDARD,
        OutboundLane::MlsCommit => &MLS,
    }
}

struct OutboundWriter {
    lane: OutboundLane,
    guard: Option<tokio::sync::MutexGuard<'static, ()>>,
}

impl OutboundWriter {
    async fn acquire() -> Self {
        Self::for_lane(OutboundLane::Standard).await
    }

    async fn for_lane(lane: OutboundLane) -> Self {
        Self {
            lane,
            guard: Some(outbound_submit_lock(lane).lock().await),
        }
    }

    async fn wait_for_retry(&mut self, delay: Duration) {
        drop(self.guard.take());
        crate::runtime_helpers::sleep_for(delay).await;
        self.guard = Some(outbound_submit_lock(self.lane).lock().await);
    }
}

#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
struct OutboundWriterTrace(&'static str);

#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
impl OutboundWriterTrace {
    fn acquired(operation: &'static str) -> Self {
        tracing::warn!(operation, stage = "acquired", "outbound writer scope");
        Self(operation)
    }

    fn stage(&self, stage: &'static str) {
        tracing::warn!(operation = self.0, stage, "outbound writer scope");
    }
}

#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
impl Drop for OutboundWriterTrace {
    fn drop(&mut self) {
        self.stage("released");
    }
}

/// How long an interactive caller should wait before looking at the durable
/// queue again, for failures the engine does not classify for us.
#[cfg(test)]
fn outbound_retry_delay(error: &anyhow::Error) -> Option<Duration> {
    match crate::api_error::retry_hint(error) {
        arkret_wire::problem_details::RetryHint::MalformedOrOverflow => return None,
        arkret_wire::problem_details::RetryHint::FloorMs(ms) => {
            return Some(Duration::from_millis(ms.max(1000)));
        }
        arkret_wire::problem_details::RetryHint::Absent => {}
    }
    let rendered = format!("{error:#}");
    if crate::api_error::is_auth_expired_error(error)
        || rendered.contains("no active signer configured")
    {
        return Some(Duration::from_secs(1));
    }
    // Browser fetch failures can cross the WASM/runtime-service boundary as a
    // string-only anyhow context, losing the concrete http-client Error in the
    // source chain. Its stable transport prefix still distinguishes a
    // retryable network failure from protocol and admission rejections.
    if rendered.contains("HTTP request failed:") {
        return Some(Duration::from_secs(1));
    }
    if let Some(retry_after_ms) = crate::api_error::rate_limited_retry_after(error) {
        return Some(Duration::from_millis(retry_after_ms.max(1_000)));
    }
    error.chain().find_map(|cause| {
        if let Some(error) = cause.downcast_ref::<arkret_sdk::http_client::Error>() {
            return match error {
                arkret_sdk::http_client::Error::Http(_) => Some(Duration::from_secs(1)),
                arkret_sdk::http_client::Error::Api { status, .. }
                    if *status == 408 || *status == 429 || *status >= 500 =>
                {
                    Some(Duration::from_secs(1))
                }
                _ => None,
            };
        }
        cause
            .downcast_ref::<arkret_sdk::Error>()
            .and_then(|error| match error {
                arkret_sdk::Error::Http(_) => Some(Duration::from_secs(1)),
                arkret_sdk::Error::Api { status, .. }
                    if *status == 408 || *status == 429 || *status >= 500 =>
                {
                    Some(Duration::from_secs(1))
                }
                _ => None,
            })
    })
}

fn verified_recovery_gate_cache() -> &'static Mutex<BTreeSet<String>> {
    static CACHE: SyncOnceLock<Mutex<BTreeSet<String>>> = SyncOnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeSet::new()))
}

pub(crate) fn remember_verified_recovery_gate(authority: &arkret_sdk::AccountId, device_id: &str) {
    let Some(key) = recovery_gate_account_cache_key(authority, device_id) else {
        return;
    };
    let mut cache = verified_recovery_gate_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    cache.insert(key);
}

fn recovery_gate_account_cache_key(
    authority: &arkret_sdk::AccountId,
    device_id: &str,
) -> Option<String> {
    let device = arkret_sdk::DeviceId::new(device_id.to_owned()).ok()?;
    Some(format!(
        "{}\u{1f}{}\u{1f}{device}",
        authority.principal_id, authority.station_id
    ))
}

fn recovery_gate_cache_key(
    authority: &arkret_sdk::AccountId,
    intent: &EventIntent,
) -> Option<String> {
    let authority_principal = intent
        .executed_by()
        .unwrap_or_else(|| intent.actor_id())
        .signing_principal_id()?
        .as_str();
    let signer = crate::event_signer::active_signer()?;
    let device_id = signer.device_id()?;
    (authority.principal_id.as_str() == authority_principal)
        .then(|| recovery_gate_account_cache_key(authority, device_id))
        .flatten()
}

pub(crate) fn reset_verified_recovery_gates() {
    let mut cache = verified_recovery_gate_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    cache.clear();
}

/// The producer Event a queue item is carrying, whichever submission shape it
/// took.
fn queued_event(item: &garth::SendQueueItem) -> &arkret_sdk::Event {
    item.submission.primary_event()
}

/// An item that has not reached a terminal authority answer yet.
fn is_unsettled(status: SendQueueStatus) -> bool {
    !status.is_terminal()
}

/// A frozen controller control remains the retry identity until the signed
/// history exposes its terminal result. Never seal a second close merely
/// because the response to the first submission was lost.
pub(crate) async fn retained_sidecar_control_request(
    authority: &arkret_sdk::AccountId,
    sidecar: &arkret_sdk::RealmId,
    request: &arkret_sdk::EventId,
    store: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<bool> {
    let outbound = OutboundEngine::new(
        InksonOutboundStore::open(authority, OutboundLane::Standard)?,
        InksonHostClock,
    );
    let snapshot = outbound.snapshot().await?;
    for item in &snapshot.items {
        if matches!(
            item.submission.state,
            garth::SubmissionState::Rejected { .. }
        ) {
            continue;
        }
        let event = queued_event(item);
        if event.kind != arkret_sdk::EventKind::SidecarExchangeControl
            || !matches!(&event.scope_ref, arkret_sdk::ScopeRef::Realm { realm_id, .. } if realm_id == sidecar)
            || event.actor_id.as_account_id() != Some(authority)
        {
            continue;
        }
        let payload: arkret_sdk::SidecarExchangeControlPayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        payload.validate()?;
        let control: arkret_sdk::SidecarExchangeControl = if let Some(clear) =
            payload.plaintext_control
        {
            clear
        } else {
            let digest = payload
                .encrypted_payload
                .as_ref()
                .ok_or_else(|| {
                    anyhow::anyhow!("Sidecar control needs a protected or plaintext body")
                })?
                .payload_digest()?;
            let plaintext = store
                .read(|store| store.mls_decrypted_plaintext_for(sidecar.as_str(), digest.as_str()))
                .ok_or_else(|| {
                    anyhow::anyhow!("frozen Sidecar control awaits its retained authored plaintext")
                })?;
            serde_json::from_slice(&plaintext)?
        };
        control.validate_shape()?;
        if &control.request_event_id == request {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A Direct confirmation has one durable authoring attempt until its terminal
/// outcome is known; a lost response cannot produce a second bound Event.
async fn ensure_direct_confirmation_settled(
    authority: &arkret_sdk::AccountId,
    realm: &arkret_sdk::RealmId,
) -> anyhow::Result<()> {
    let outbound = OutboundEngine::new(
        InksonOutboundStore::open(authority, OutboundLane::Standard)?,
        InksonHostClock,
    );
    for item in &outbound.snapshot().await?.items {
        let event = queued_event(item);
        if event.kind == arkret_sdk::EventKind::DirectConversationBound
            && event.realm_id().as_ref() == Some(realm)
            && item.status != SendQueueStatus::Committed
            && !item.is_definitively_rejected()
        {
            return Err(DurablyQueuedError {
                operation_id: event.event_id.to_string(),
                reason: Some(
                    "original Direct confirmation awaits its exact terminal outcome".to_owned(),
                ),
            }
            .into());
        }
    }
    Ok(())
}

fn pending_consent_replacement_from_snapshot(
    snapshot: &garth::SendQueueSnapshot,
    authority: &arkret_sdk::AccountId,
    peer: &arkret_sdk::ConsentPeer,
) -> anyhow::Result<Option<arkret_sdk::EventId>> {
    for item in &snapshot.items {
        let event = queued_event(item);
        if event.kind != arkret_sdk::EventKind::ConsentReplace
            || event.actor_id.as_account_id() != Some(authority)
            || item.status == SendQueueStatus::Committed
            || item.is_definitively_rejected()
        {
            continue;
        }
        let payload: arkret_sdk::ConsentReplacePayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        if &payload.peer == peer {
            return Ok(Some(event.event_id.clone()));
        }
    }
    Ok(None)
}

fn requeue_original_consent(
    queue: &mut garth::SendQueue,
    authority: &arkret_sdk::AccountId,
    peer: &arkret_sdk::ConsentPeer,
    original: &QueuedSubmission,
    now: arkret_canonical::Timestamp,
    check: impl Fn() -> anyhow::Result<()>,
) -> garth::Result<bool> {
    let invalid = |error: anyhow::Error| garth::Error::Protocol(error.to_string());
    check().map_err(invalid)?;
    original.validate_queued_request()?;
    let event = original.primary_event();
    if event.kind != arkret_sdk::EventKind::ConsentReplace
        || event.actor_id.as_account_id() != Some(authority)
    {
        return Err(garth::Error::Protocol(
            "Consent recovery original belongs to another Account or Event kind".into(),
        ));
    }
    let payload: arkret_sdk::ConsentReplacePayload =
        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
    if &payload.peer != peer {
        return Err(garth::Error::Protocol(
            "Consent recovery original belongs to another peer".into(),
        ));
    }
    let current = queue
        .get(&original.event_id)
        .ok_or_else(|| garth::Error::Storage("pending Consent original disappeared".into()))?;
    ensure_exact_queued_request(&current.submission, original).map_err(invalid)?;
    check().map_err(invalid)?;
    queue.retry_unknown(&original.event_id, now)
}

/// An unknown replacement retains its original Event across editor remounts
/// and process restart. The ordinary queue must settle before a new edit.
pub(crate) async fn ensure_consent_replacement_settled(
    authority: &arkret_sdk::AccountId,
    peer: &arkret_sdk::ConsentPeer,
) -> anyhow::Result<()> {
    let outbound = OutboundEngine::new(
        InksonOutboundStore::open(authority, OutboundLane::Standard)?,
        InksonHostClock,
    );
    if let Some(event) =
        pending_consent_replacement_from_snapshot(&outbound.snapshot().await?, authority, peer)?
    {
        return Err(DurablyQueuedError {
            operation_id: event.to_string(),
            reason: Some(
                "previous Consent replacement awaits its exact terminal outcome".to_owned(),
            ),
        }
        .into());
    }
    Ok(())
}

fn pending_chat_items<'a>(
    snapshot: &'a garth::SendQueueSnapshot,
    realm_id: &'a str,
    strand_id: &'a str,
) -> impl Iterator<Item = &'a garth::SendQueueItem> {
    snapshot.items.iter().filter(move |item| {
        let event = queued_event(item);
        is_unsettled(item.status)
            && event.kind == arkret_sdk::EventKind::MessageCreate
            && event.realm_id().is_some_and(|id| id.as_str() == realm_id)
            && event.payload.get("strand_id").and_then(Value::as_str) == Some(strand_id)
    })
}

/// Project the pending chat sends of one Strand directly from the durable
/// queue.
///
/// Each final content-bound Event id is joined back to its holder-local
/// operation when that identity record exists. A queued send is counted once,
/// even while the optimistic bubble still carries its local id.
pub(crate) async fn pending_chat_outbound_local_operation_ids(
    authority: &arkret_sdk::AccountId,
    realm_id: &str,
    strand_id: &str,
    state_store: &crate::runtime::input::StateStoreHandle,
) -> anyhow::Result<BTreeSet<String>> {
    let outbound = OutboundEngine::new(
        InksonOutboundStore::open(authority, OutboundLane::Standard)?,
        InksonHostClock,
    );
    let snapshot = garth::SendQueueSnapshot {
        items: outbound.store().unsettled_items().await?,
    };
    // Enqueue may finish its holder-local identity join during the async read.
    // Project with that latest durable mapping, not a pre-await UI snapshot.
    Ok(state_store.read(|store| {
        pending_chat_local_operation_ids_from_snapshot(
            &snapshot,
            realm_id,
            strand_id,
            &store.load(),
        )
    }))
}

fn pending_chat_local_operation_ids_from_snapshot(
    snapshot: &garth::SendQueueSnapshot,
    realm_id: &str,
    strand_id: &str,
    state: &crate::state::ClientLocalState,
) -> BTreeSet<String> {
    pending_chat_items(snapshot, realm_id, strand_id)
        .map(|item| {
            item.local_operation_id
                .clone()
                .or_else(|| local_operation_for_event(&state.raw_operations, item.event_id()))
                .unwrap_or_else(|| item.event_id().to_string())
        })
        .collect()
}

fn pending_mls_commit_for_realm_from_snapshot(
    snapshot: &garth::SendQueueSnapshot,
    realm_id: &str,
    installed: impl Fn(&arkret_sdk::Event) -> bool,
) -> bool {
    snapshot.items.iter().any(|item| {
        let event = queued_event(item);
        event.realm_id().is_some_and(|id| id.as_str() == realm_id)
            && (is_unsettled(item.status)
                || (item.status == SendQueueStatus::Committed && !installed(event))
                || (matches!(
                    item.status,
                    SendQueueStatus::Failed | SendQueueStatus::Cancelled
                ) && !item.is_definitively_rejected()))
    })
}

fn durable_mls_genesis_for_realm_from_snapshot(
    snapshot: &garth::SendQueueSnapshot,
    realm_id: &str,
) -> bool {
    snapshot
        .items
        .iter()
        .filter(|item| is_unsettled(item.status) || item.status == SendQueueStatus::Committed)
        .any(|item| {
            let event = queued_event(item);
            event.kind == arkret_sdk::EventKind::MlsGenesis
                && matches!(&event.scope_ref, arkret_sdk::ScopeRef::Realm { realm_id: scope_realm } if scope_realm.as_str() == realm_id)
        })
}

/// Stamp the final Event identity onto the optimistic row that stands for this
/// write.
///
/// Authoring is one-shot, so this runs at enqueue time rather than after the
/// Station answers: from the moment the write is durable, the row already
/// carries the identity the committed Event will have, and a later backfill
/// keyed by that identity merges into the same row instead of appearing beside
/// it as a second create.
fn record_queued_operation_identity(
    state_store: &mut crate::state::LocalStateStore,
    local_operation_id: &str,
    event: &arkret_sdk::Event,
) -> bool {
    // Materialize earlier local projection commands before establishing the
    // durable queue-to-operation join. An ordinary chat bubble may exist only
    // in memory; its identity record must still survive queue replay.
    state_store.project_pending_local_commands();
    let rows = state_store.raw_operation_records();
    if let Some(row) = rows
        .iter()
        .find(|row| row.operation_id == local_operation_id)
    {
        let stamp = row.payload.get("event_id").and_then(Value::as_str);
        if row.payload.get("producer_proof").is_some()
            || row.payload.get("replaces_event_id").and_then(Value::as_str)
                == Some(event.event_id.as_str())
            || stamp.is_some_and(|id| id != event.event_id.as_str())
        {
            return false;
        }
        if event.kind == arkret_sdk::EventKind::MessageCreate
            && row.payload.get("event").is_none()
            && row.payload.get("redacted") != Some(&Value::Bool(true))
        {
            let mut payload = row.payload.clone();
            payload["event"] = serde_json::json!(event);
            payload["event_id"] = serde_json::json!(event.event_id);
            if stamp.is_none() {
                payload["write_state"] = serde_json::json!("queued");
            }
            return state_store.upsert_raw_operation(
                local_operation_id,
                event
                    .scope_ref
                    .effective_scope_key()
                    .ok()
                    .map(str::to_owned),
                payload,
            );
        }
        if stamp.is_some() {
            // The holder already has this exact binding. Leave its newer
            // receipt and error metadata intact.
            return true;
        }
        return state_store.update_raw_operation_write_state(
            local_operation_id,
            "queued",
            Some(event.event_id.to_string()),
            None,
        );
    }
    if rows.iter().any(|row| {
        row.operation_id == event.event_id.as_str()
            || row.payload.get("event_id").and_then(Value::as_str) == Some(event.event_id.as_str())
    }) {
        return false;
    }
    if event.kind != arkret_sdk::EventKind::MessageCreate {
        return false;
    }
    // Ordinary chat can reach the durable queue before a holder projection
    // exists. Keep its signed bytes separate from local lifecycle metadata.
    state_store.upsert_raw_operation(
        local_operation_id,
        event
            .scope_ref
            .effective_scope_key()
            .ok()
            .map(str::to_owned),
        serde_json::json!({
            "event": event,
            "event_id": event.event_id,
            "write_state": "queued",
        }),
    )
}

/// The holder-local operation whose optimistic row already names this Event.
///
/// Also resolves submissions frozen without a holder key when the row already
/// contains the exact Event identity.
fn local_operation_for_event(
    rows: &[crate::state::RawOperationRecord],
    event_id: &arkret_sdk::EventId,
) -> Option<String> {
    rows.iter()
        .find(|record| {
            // A signed Event row names its own id but is not a holder-local
            // operation row.
            record.payload.get("producer_proof").is_none()
                && record.payload.get("event_id").and_then(Value::as_str) == Some(event_id.as_str())
        })
        .map(|record| record.operation_id.clone())
}

/// Stream backfill replaces the queue envelope with the complete original,
/// retaining the holder operation key outside the signed bytes. This join
/// establishes identity only. The timeline still determines acceptance.
pub(crate) fn bound_chat_message_event(
    record: &crate::state::RawOperationRecord,
) -> Option<arkret_sdk::Event> {
    let original = record.payload.get("event").unwrap_or(&record.payload);
    let event: arkret_sdk::Event = serde_json::from_value(original.clone()).ok()?;
    if event.kind != arkret_sdk::EventKind::MessageCreate
        || record.payload.get("event_id")?.as_str()? != event.event_id.as_str()
        || record.realm_id.as_deref()? != event.scope_ref.effective_scope_key().ok()?
    {
        return None;
    }
    event
        .verify_event_id_matches_content_with_digest_suite(
            event.event_id.digest_suite_code().digest_suite(),
        )
        .ok()?;
    Some(event)
}

/// Join the durable queue's holder IDs to the frozen Event identities used
/// by the timeline fold. The queue count still counts holder operations once.
pub(crate) fn pending_chat_message_identities(
    local_ids: &BTreeSet<String>,
    state: &crate::state::ClientLocalState,
) -> BTreeSet<String> {
    let mut identities = local_ids.clone();
    for record in &state.raw_operations {
        if !local_ids.contains(&record.operation_id) {
            continue;
        }
        let Some(event) = bound_chat_message_event(record) else {
            continue;
        };
        identities.insert(event.event_id.to_string());
        identities.insert(arkret_sdk::MessageId::from_event_id(&event.event_id).to_string());
    }
    identities
}

/// Move the optimistic row to its terminal write state once the Station has
/// answered for the Event it names.
fn reconcile_settled_outbound_item(
    state_store: &mut crate::state::LocalStateStore,
    item: &garth::SendQueueItem,
) -> bool {
    let event_id = item.event_id().clone();
    let (write_state, error) = match item.status {
        SendQueueStatus::Committed
            if item
                .commit()
                .is_none_or(|commit| commit.event_ref != event_id) =>
        {
            (
                "unconfirmed",
                Some("submission has no covering Commit for its Event".to_owned()),
            )
        }
        SendQueueStatus::Committed
            if queued_event(item).kind == arkret_sdk::EventKind::MessageCreate =>
        {
            ("committed", None)
        }
        SendQueueStatus::Committed => ("accepted", None),
        SendQueueStatus::Rejected
            if item.local_operation_id.is_some() && !item.is_definitively_rejected() =>
        {
            ("unconfirmed", item.last_error.clone())
        }
        SendQueueStatus::Rejected => (
            "rejected",
            Some(
                item.rejection_reason_code()
                    .unwrap_or("rejected")
                    .to_owned(),
            ),
        ),
        // A local failure cannot exclude an earlier lost acceptance. Keep the
        // original holder identity and withhold re-authoring until resolved.
        SendQueueStatus::Failed
            if item.local_operation_id.is_some()
                && (queued_event(item).kind != arkret_sdk::EventKind::MessageCreate
                    || item.last_problem.is_none()) =>
        {
            ("unconfirmed", item.last_error.clone())
        }
        // A typed API refusal is a definite holder-local failure even when
        // it is not an authority-submit Rejected response. Preserve the
        // frozen submission; only its local display metadata changes. Without
        // an API answer the acceptance outcome remains unknown.
        SendQueueStatus::Failed if item.last_problem.is_some() => (
            "rejected",
            item.last_error.clone().or_else(|| {
                item.last_problem
                    .as_ref()
                    .map(|problem| problem.code().to_owned())
            }),
        ),
        SendQueueStatus::AwaitingConfirmation if item.local_operation_id.is_some() => {
            ("unconfirmed", item.last_error.clone())
        }
        SendQueueStatus::Withdrawn | SendQueueStatus::Cancelled
            if item.local_operation_id.is_some() =>
        {
            ("cancelled", item.last_error.clone())
        }
        _ => return false,
    };
    if let Some(owner) = item.local_operation_id.as_deref() {
        record_queued_operation_identity(state_store, owner, queued_event(item));
        // A late outcome for an earlier attempt must not overwrite its replacement.
        if let Some(row) = state_store
            .raw_operation_records()
            .iter()
            .find(|row| row.operation_id == owner)
            && (row.payload.get("replaces_event_id").and_then(Value::as_str)
                == Some(event_id.as_str())
                || row
                    .payload
                    .get("event_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id != event_id.as_str()))
        {
            return false;
        }
    }
    let event = queued_event(item);
    let tracks_list_create = event.kind == arkret_sdk::EventKind::SpaceCreate
        && event
            .payload
            .get("object")
            .and_then(|object| object["kind"].as_str())
            == Some("list");
    let tracks_kanban_display = tracks_list_create
        || matches!(
            queued_event(item).kind,
            arkret_sdk::EventKind::StrandUpdate
                | arkret_sdk::EventKind::StrandMove
                | arkret_sdk::EventKind::StrandReorder
        )
        || (queued_event(item).kind == arkret_sdk::EventKind::SpaceUpdate
            && queued_event(item)
                .payload
                .get("patch")
                .and_then(|patch| patch.get("rank"))
                .is_some());
    let rows = state_store.raw_operation_records();
    if let Some(row) = rows
        .iter()
        .find(|row| row.payload.get("event_id").and_then(Value::as_str) == Some(event_id.as_str()))
    {
        let current = row.payload.get("write_state").and_then(Value::as_str);
        if tracks_kanban_display
            && write_state == "accepted"
            && matches!(current, Some("synced" | "effective"))
            && row.payload.get("producer_proof").is_none()
            && !row
                .payload
                .get("card_display_commit")
                .is_some_and(Value::is_object)
            && let Some(commit) = item.commit()
        {
            let owner = row.operation_id.clone();
            state_store.record_card_display_commit(&owner, commit);
            return true;
        }
        if row.payload.get("producer_proof").is_some()
            || matches!(current, Some("synced" | "effective"))
            || (!matches!(write_state, "accepted" | "committed")
                && matches!(current, Some("accepted" | "committed")))
            || (current == Some(write_state)
                && row.payload.get("error").and_then(Value::as_str) == error.as_deref()
                && (!tracks_kanban_display
                    || row
                        .payload
                        .get("card_display_commit")
                        .is_some_and(Value::is_object)))
        {
            return false;
        }
    }
    let operation_id = local_operation_for_event(rows, &event_id);
    let committed_message = write_state == "committed";
    if committed_message {
        // Keep the exact signed Event separate from holder-local write metadata.
        // A committed sender must be able to project its own message before
        // account or Realm stream backfill echoes it. The queue's committed
        // transition already checked the covering Commit for these frozen bytes.
        let event = queued_event(item);
        return state_store.upsert_raw_operation(
            operation_id.unwrap_or_else(|| event_id.to_string()),
            event
                .scope_ref
                .effective_scope_key()
                .ok()
                .map(str::to_owned),
            serde_json::json!({
                "event": event,
                "event_id": event_id,
                "write_state": write_state,
            }),
        );
    }
    let Some(operation_id) = operation_id else {
        return false;
    };
    if write_state == "accepted"
        && tracks_kanban_display
        && let garth::SubmissionState::Committed { commit, .. } = &item.submission.state
    {
        state_store.record_card_display_commit(&operation_id, commit);
    }
    state_store.update_raw_operation_write_state(
        &operation_id,
        write_state,
        Some(event_id.to_string()),
        error,
    )
}

/// Turn one settled queue item into the caller-facing result, or into the
/// typed authority refusal.
fn settled_outbound_result(item: &garth::SendQueueItem) -> anyhow::Result<EventSubmissionProgress> {
    match &item.submission.state {
        garth::SubmissionState::Committed { status, commit } => {
            ensure_authority_accepted(arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: *status,
                commit: (**commit).clone(),
            })
            .map(|commit| EventSubmissionProgress::committed(item.event_id().to_string(), commit))
        }
        garth::SubmissionState::UnitCommitted { .. } => Err(anyhow::anyhow!(
            "aggregate unit requires its complete Commit result"
        )),
        garth::SubmissionState::Rejected {
            status,
            reason_code,
        } => ensure_authority_accepted(arkret_wire::AuthoritySubmitResponseBody::Rejected {
            status: *status,
            reason_code: reason_code.clone(),
        })
        .map(|commit| EventSubmissionProgress::committed(item.event_id().to_string(), commit)),
        garth::SubmissionState::Queued => Err(DurablyQueuedError {
            operation_id: item.event_id().to_string(),
            reason: item.last_error.clone(),
        }
        .into()),
    }
}

/// Authenticated producer-submission engine, constructed per authenticated
/// call from the shared SDK http-client (see
/// `crate::transport::auth::with_event_submitter`).
pub struct EventSubmitter {
    http: arkret_sdk::http_client::Client,
    /// Exact account authority captured when this submitter is constructed.
    /// Durable queue operations never re-read the process-global active scope.
    authority: Option<arkret_sdk::AccountId>,
    state_store: Option<crate::runtime::input::StateStoreHandle>,
    /// A freshly committed Realm has no complete local projection yet, but its
    /// setup flow must still append the deterministic default-Strand
    /// follow-ups. This only bypasses the local-detail freshness guard for
    /// that exact Realm; producer proofs and Station admission remain
    /// mandatory.
    founding_realm: Option<arkret_sdk::RealmId>,
}

/// Exact Relation state returned by the governing Station and validated
/// against the locally installed governance generation. Its fields stay
/// private so callers cannot manufacture a CAS basis from a projection.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedRelationCurrent {
    primary_conflict_domain: arkret_sdk::RelationPrimaryConflictDomain,
    revision: Option<arkret_wire::CurrentRevision>,
    value: Option<arkret_sdk::Relation>,
}

impl VerifiedRelationCurrent {
    #[cfg(test)]
    pub(crate) fn never_written_for_test(
        primary_conflict_domain: arkret_sdk::RelationPrimaryConflictDomain,
    ) -> Self {
        Self {
            primary_conflict_domain,
            revision: None,
            value: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn present_for_test(
        primary_conflict_domain: arkret_sdk::RelationPrimaryConflictDomain,
        revision: arkret_wire::CurrentRevision,
        value: arkret_sdk::Relation,
    ) -> Self {
        Self {
            primary_conflict_domain,
            revision: Some(revision),
            value: Some(value),
        }
    }

    pub(crate) fn expected_commit_id_for_create(
        &self,
        domain: &arkret_sdk::RelationPrimaryConflictDomain,
    ) -> anyhow::Result<Option<arkret_wire::StreamCommitId>> {
        anyhow::ensure!(
            &self.primary_conflict_domain == domain,
            "verified Relation current basis belongs to another primary conflict domain"
        );
        Ok(self
            .revision
            .as_ref()
            .map(|revision| revision.commit_id.clone()))
    }

    pub(crate) fn present(
        &self,
        domain: &arkret_sdk::RelationPrimaryConflictDomain,
    ) -> anyhow::Result<(&arkret_wire::CurrentRevision, &arkret_sdk::Relation)> {
        anyhow::ensure!(
            &self.primary_conflict_domain == domain,
            "verified Relation current basis belongs to another primary conflict domain"
        );
        match (&self.revision, &self.value) {
            (Some(revision), Some(value)) => Ok((revision, value)),
            _ => anyhow::bail!(
                "Relation tombstone requires an exact present current result; never_written is valid only for create"
            ),
        }
    }
}

/// Exact moderation state returned by the governing Station and validated
/// against the locally installed governance generation.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedModerationCurrent {
    target_ref: arkret_models_applet::exact_current_state::ExactModerationTargetRef,
    revision: arkret_wire::CurrentRevision,
    assertions: Vec<arkret_models_applet::exact_current_state::ModerationDecisionEntry>,
}

impl VerifiedModerationCurrent {
    #[cfg(test)]
    pub(crate) fn for_test(
        target_ref: &str,
        revision: arkret_wire::CurrentRevision,
        assertions: Vec<arkret_models_applet::exact_current_state::ModerationDecisionEntry>,
    ) -> Self {
        Self {
            target_ref: arkret_models_applet::exact_current_state::ExactModerationTargetRef::new(
                target_ref.to_owned(),
            )
            .unwrap(),
            revision,
            assertions,
        }
    }

    /// Resolve the complete active review set for one original candidate.
    pub(crate) fn review_basis(
        self,
        target: &str,
        selected: &arkret_sdk::EventId,
    ) -> anyhow::Result<(
        arkret_wire::StreamCommitId,
        arkret_sdk::Hash,
        Vec<arkret_sdk::EventId>,
    )> {
        use arkret_models_applet::exact_current_state::{
            ModerationAssertionValue, ModerationStateValue,
        };
        anyhow::ensure!(
            self.target_ref.as_str() == target,
            "moderation target changed"
        );
        let state = ModerationStateValue {
            assertions: self.assertions,
        };
        let now = crate::clock::now_utc_millis();
        let digest = state
            .assertions
            .iter()
            .find_map(|row| match &row.value {
                ModerationAssertionValue::Decision(d)
                    if row.tag_id.event_id() == selected && d.target_ref == target =>
                {
                    Some(d.request_canonical_digest.clone())
                }
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("review decision is absent"))?;
        let mut refs = Vec::new();
        for row in &state.assertions {
            let id = row.tag_id.event_id();
            if let ModerationAssertionValue::Decision(d) = &row.value
                && d.target_ref == target
                && d.request_canonical_digest == digest
                && state.active_decision_at(id, now) == Some("require_review")
            {
                refs.push(id.clone());
            }
        }
        anyhow::ensure!(refs.contains(selected), "review is no longer pending");
        refs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        refs.dedup();
        Ok((self.revision.commit_id, digest, refs))
    }

    pub(crate) fn commit_id_for_decision(
        &self,
        target_ref: &str,
        decision_ref: &arkret_sdk::EventId,
    ) -> anyhow::Result<arkret_wire::StreamCommitId> {
        anyhow::ensure!(
            self.target_ref.as_str() == target_ref,
            "verified moderation current basis belongs to another target"
        );
        let state = arkret_models_applet::exact_current_state::ModerationStateValue {
            assertions: self.assertions.clone(),
        };
        let decision_is_current = matches!(
            state.active_decision_at(decision_ref, crate::clock::now_utc_millis()),
            Some("quarantine" | "hard_deny")
        );
        anyhow::ensure!(
            decision_is_current,
            "moderation decision is not present in the governing Station's exact current result"
        );
        Ok(self.revision.commit_id.clone())
    }
}

mod authority_context;
mod await_application_current;
mod creator_bootstrap_records;
mod current_stream_head_for;
mod ensure_device_authoring_fence;
mod prepare_frozen_mls_checkpoint;
mod retained_terminal_item;

/// What the replay fence decides about one queued Event.
///
/// A queued submission is frozen bytes, so the only authoring fact still
/// readable from it is its producer proof. The verification method in that
/// proof names the exact device key the write was signed under: replacing a
/// device generation replaces that key, so a queued Event whose proof no
/// longer names this device's current signing method is quarantined instead of
/// being forwarded under an authority the principal has withdrawn.
fn queued_event_generation_decision(
    event: &arkret_sdk::Event,
) -> anyhow::Result<GenerationFenceDecision> {
    let signer = crate::event_signer::active_signer().ok_or_else(|| {
        anyhow::anyhow!("no active signer configured for a generation-fenced replay")
    })?;
    let signer_principal = arkret_sdk::Did::new(signer.signer_did().to_owned())
        .ok()
        .and_then(|did| arkret_sdk::project_did_to_core_id(&did).ok())
        .ok_or_else(|| {
            anyhow::anyhow!("the active signer DID does not project to a principal id")
        })?;
    Ok(generation_decision_for_signer(
        &signer_principal,
        signer.verification_method(),
        event,
    ))
}

/// [`queued_event_generation_decision`] against an explicit signer identity.
///
/// A write authored by another principal (an Agent acting for its controller,
/// say) is left alone: this device has nothing to compare it against, and
/// guessing would cancel work it does not own.
fn generation_decision_for_signer(
    signer_principal: &arkret_sdk::DidCoreId,
    signer_verification_method: &str,
    event: &arkret_sdk::Event,
) -> GenerationFenceDecision {
    let authoring_principal = event
        .executed_by
        .as_ref()
        .unwrap_or(&event.actor_id)
        .signing_principal_id();
    if authoring_principal != Some(signer_principal) {
        return GenerationFenceDecision::Current;
    }
    let Some(proof) = event.producer_proof.as_ref() else {
        return GenerationFenceDecision::Quarantine {
            reason: "queued_event_has_no_producer_proof".to_owned(),
        };
    };
    if proof.verification_method.as_str() == signer_verification_method {
        GenerationFenceDecision::Current
    } else {
        GenerationFenceDecision::Quarantine {
            reason: "authoring_generation_superseded".to_owned(),
        }
    }
}

fn local_detail_blocks_authoring(
    founding_realm: Option<&arkret_sdk::RealmId>,
    realm_id: &str,
    invalidated_without_projection: bool,
) -> bool {
    !founding_realm.is_some_and(|founding| founding.as_str() == realm_id)
        && invalidated_without_projection
}

// The queue lifecycle is nonterminal even while retaining the authority's
// exact typed retryable outcome for diagnosis and interactive retry policy.
fn is_retryable_authority_item(item: &garth::SendQueueItem) -> bool {
    matches!(
        &item.submission.state,
        garth::SubmissionState::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::RetryableUnavailable,
            ..
        }
    )
}

fn ensure_exact_queued_request(
    existing: &QueuedSubmission,
    attempted: &QueuedSubmission,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        arkret_sdk::canonical::canonical_json_bytes(&existing.request)?
            == arkret_sdk::canonical::canonical_json_bytes(&attempted.request)?,
        "local dispatch invariant: an existing Event identity has different signed submission bytes"
    );
    Ok(())
}

/// The host supplies the signer; the shared engine freezes every Event kind.
fn sign_finalized_event(
    event: &mut arkret_sdk::AuthoredEvent,
    sign: impl FnOnce(&mut arkret_sdk::AuthoredEvent) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    *event =
        garth::event_authoring::EventAuthoringSession::new(event.clone())?.sign_with(|event| {
            sign(event).map_err(|error| garth::Error::Protocol(error.to_string()))
        })?;
    Ok(())
}

pub(crate) use garth::event_authoring::event_submission;

pub(crate) fn creator_genesis_submission(
    record: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapRecord,
    signed: &arkret_sdk::AuthoredEvent,
) -> garth::Result<QueuedSubmission> {
    let unit = record
        .epoch_zero()
        .ok_or_else(|| garth::Error::Storage("creator lost its epoch-zero material".into()))?;
    garth::event_authoring::genesis_submission(
        signed,
        arkret_wire::MlsGroupStateMaterial::from_bytes(
            unit.group_info_bytes(),
            unit.ratchet_tree_bytes(),
        ),
    )
}

#[cfg(test)]
fn account_authority_http_client(
    authority_origin: &str,
) -> anyhow::Result<arkret_sdk::http_client::Client> {
    let base_url = url::Url::parse(authority_origin)?;
    arkret_sdk::http_client::ClientBuilder::new(base_url)
        // Account enrollment and refresh already use the same exception. It is
        // restricted by the SDK to loopback hosts, so production HTTP origins
        // remain rejected while the joint local stack can complete the
        // controller-approved Agent runtime authorization.
        .allow_insecure_localhost()
        .build()
        .map_err(anyhow::Error::from)
}

/// Validate the inner capability artifact before the outer Event is signed.
///
/// The Event envelope proof is the sole durable issuer signature; nested grant
/// proofs are intentionally absent from the v1 wire shape, so this reduces to
/// proving the artifact names the Event's own actor as issuer.
pub(crate) fn validate_capability_grant_payload(intent: &EventIntent) -> anyhow::Result<()> {
    if intent.kind() != &arkret_sdk::EventKind::CapabilityGrant {
        return Ok(());
    }
    let payload: arkret_sdk::CapabilityGrantPayload = serde_json::from_value(
        serde_json::to_value(intent.payload())
            .map_err(|error| anyhow::anyhow!("encode capability grant payload: {error}"))?,
    )
    .map_err(|error| anyhow::anyhow!("decode capability grant payload: {error}"))?;
    if &payload.grant.issuer_id != intent.actor_id() {
        anyhow::bail!("capability grant issuer must equal the Event actor");
    }
    Ok(())
}

use garth::event_authoring::validate_signed_event as validate_signed_sdk_event_for_submit;

fn mls_genesis_event_id_from_events(
    events: &[arkret_sdk::Event],
    realm_id: &str,
) -> Option<arkret_sdk::EventId> {
    events
        .iter()
        .find(|event| {
            event.realm_id().is_some_and(|id| id.as_str() == realm_id)
                && event.kind == arkret_sdk::EventKind::MlsGenesis
        })
        .map(|event| event.event_id.clone())
}

#[cfg(test)]
mod tests;
