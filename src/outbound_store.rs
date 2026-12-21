//! Product storage adapter for garth's durable outbound queue.
//!
//! One queue item is one `AuthoritySubmitRequestBody` frozen at authoring time plus
//! its retry ledger. Physical queues are partitioned by the exact
//! [`arkret_sdk::AccountId`] that owns the authenticated session and by lane;
//! actor ids never serve as account-storage coordinates.
//!
//! Native clients persist an atomically replaced JSON file under the app data
//! directory. Web clients persist the same `SendQueueSnapshot` shape in the
//! IndexedDB + non-extractable SubtleCrypto entries store — the tier the
//! per-account main state already uses — so a queue of signed, not-yet-committed
//! Events is ciphertext at rest and is not charged against the ~5 MB
//! localStorage per-origin quota that a single queue can exhaust on its own.

mod agent_provision;
pub(crate) mod applet_audit;
pub(crate) mod applet_configuration;
mod attachments;
pub(crate) mod card_placement;
mod creator_discussion;
pub(crate) mod creator_protection;
mod creator_quarantine;
mod pages;
use arkret_models_collaboration::mls_creator_bootstrap::{
    MlsCreatorBootstrapIntent, MlsCreatorBootstrapRecord, MlsCreatorBootstrapRejection,
    MlsCreatorBootstrapVerifiedAbsence,
};
pub(crate) use creator_discussion::CreatorDiscussionStep;
use garth::OutboundQueueStore;
use garth::outbound::BoxOutboundFuture;

/// Unified `0806` client error classification backed by `arkret_wire::recovery::select`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OutboundOperationFailureClass {
    /// Transport timeout / uncertain outcome or transient 408/429/5xx: retain the
    /// exact pre-signed bytes and `Idempotency-Key` / `request_id` without re-signing.
    RetainAndReplayExactIntent,
    /// Single-attempt protocol-registered automatic recovery action (`Recovery::Once`).
    AutomaticOnce(&'static str),
    /// Explicit terminal protocol rejection, manual action, exhausted budget, or
    /// mismatched HTTP status / malformed `Problem`: mark failed and stop immediately.
    TerminalStop { manual_action: Option<&'static str> },
}

pub(crate) fn classify_outbound_operation_error(
    operation: arkret_wire::ServiceOperationId,
    mode: &str,
    http_error: Option<(u16, &arkret_wire::Problem)>,
    request_evidence: &std::collections::BTreeMap<String, serde_json::Value>,
    prior_automatic_retries: u32,
) -> OutboundOperationFailureClass {
    use arkret_wire::recovery::{Recovery, select};
    let Some((http_status, problem)) = http_error else {
        return OutboundOperationFailureClass::RetainAndReplayExactIntent;
    };
    if http_status != problem.status || problem.validate().is_err() {
        return OutboundOperationFailureClass::TerminalStop {
            manual_action: None,
        };
    }
    match select(
        operation,
        mode,
        http_status,
        problem,
        request_evidence,
        prior_automatic_retries,
    ) {
        Some(Recovery::Once(action)) => OutboundOperationFailureClass::AutomaticOnce(action),
        Some(Recovery::Manual(action)) => OutboundOperationFailureClass::TerminalStop {
            manual_action: Some(action),
        },
        None => {
            if http_status == 408 || http_status == 429 || http_status >= 500 {
                OutboundOperationFailureClass::RetainAndReplayExactIntent
            } else {
                OutboundOperationFailureClass::TerminalStop {
                    manual_action: None,
                }
            }
        }
    }
}

/// Storage-key prefix for one durable outbound queue:
/// `<prefix><authority digest>.<lane>`.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
pub(crate) const OUTBOUND_QUEUE_KEY_PREFIX: &str = "inkson.outbound.v1::";

/// The hardened entries store, or a refusal.
///
/// Fail closed rather than degrade to localStorage: the queue holds signed
/// Events, and the Ed25519 seed that authored them already requires this same
/// tier, so any caller that reaches here with work to persist finds it ready.
#[cfg(target_arch = "wasm32")]
fn secure_outbound_store()
-> garth::Result<std::sync::Arc<dyn crate::secure_key_store::SecureKeyStore + Send + Sync>> {
    if !crate::secure_key_store::wasm_secure_store_ready() {
        return Err(garth::Error::Protocol(
            "durable outbound queue requires an initialised IndexedDB secure tier".to_owned(),
        ));
    }
    Ok(crate::secure_key_store::default_secure_key_store("inkson"))
}

/// Serialize asynchronous read-modify-write operations to prevent lost updates.
fn outbound_write_gate(lane: OutboundLane) -> &'static tokio::sync::Mutex<()> {
    static STANDARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static MLS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    match lane {
        OutboundLane::Standard => &STANDARD,
        OutboundLane::MlsCommit => &MLS,
    }
}

fn committed_changes() -> &'static tokio::sync::watch::Sender<u64> {
    static CHANGES: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> =
        std::sync::OnceLock::new();
    CHANGES.get_or_init(|| tokio::sync::watch::channel(0).0)
}

#[cfg(test)]
pub(crate) fn subscribe_committed_changes() -> tokio::sync::watch::Receiver<u64> {
    committed_changes().subscribe()
}

fn notify_committed_change() {
    committed_changes().send_modify(|revision| *revision = revision.wrapping_add(1));
}

fn creator_committed_changes() -> &'static tokio::sync::watch::Sender<u64> {
    static CHANGES: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> =
        std::sync::OnceLock::new();
    CHANGES.get_or_init(|| tokio::sync::watch::channel(0).0)
}

pub(crate) fn subscribe_creator_committed_changes() -> tokio::sync::watch::Receiver<u64> {
    creator_committed_changes().subscribe()
}

fn notify_creator_committed_change() {
    creator_committed_changes().send_modify(|revision| *revision = revision.wrapping_add(1));
}

type ScheduledDispatches =
    std::collections::BTreeMap<arkret_identifiers::ScheduledSendId, arkret_sdk::EventId>;

/// Holder-private dispatch identities share the queue's single durable write.
/// This adds no protocol wire field or second storage key.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableOutboundState {
    items: Vec<garth::SendQueueItem>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    card_placements: std::collections::BTreeMap<arkret_sdk::EventId, card_placement::CardPlacement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<crate::attachments::AttachmentObject>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    agent_provision_records: Vec<crate::agent_identity::provision::ProvisionCeremony>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    applet_configurations: Vec<applet_configuration::ConfigurationRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    applet_audits: Vec<applet_audit::AuditRecord>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    mls_commit_checkpoints: std::collections::BTreeMap<
        arkret_sdk::EventId,
        garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    >,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    mls_rejection_cleanup_intents: std::collections::BTreeMap<arkret_sdk::EventId, String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    scheduled_dispatches: ScheduledDispatches,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    scheduled_candidates:
        std::collections::BTreeMap<arkret_identifiers::ScheduledSendId, ScheduledCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    creator_bootstrap_records: Vec<MlsCreatorBootstrapRecord>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    creator_realm_discussions:
        std::collections::BTreeMap<arkret_sdk::RealmId, creator_discussion::CreatorRealmDiscussion>,
    #[serde(default)]
    commit_position: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    creator_ready_index:
        Vec<arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapReadyReceipt>,
}

impl DurableOutboundState {
    fn settle_creator_rejections(
        &mut self,
        decision: &Option<(
            arkret_sdk::EventId,
            MlsCreatorBootstrapVerifiedAbsence,
            Option<arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
        )>,
    ) -> garth::Result<()> {
        for record in &mut self.creator_bootstrap_records {
            let Some(queued) = record.queued_genesis() else {
                continue;
            };
            let Some(item) = self
                .items
                .iter()
                .find(|item| item.event_id() == queued.signed_genesis().event_id())
            else {
                continue;
            };
            let terminal_problem = item.last_problem.as_deref().filter(|problem| {
                item.status == garth::SendQueueStatus::Failed
                    && MlsCreatorBootstrapRejection::terminal_problem_reason(problem).is_some()
            });
            let reason = match &item.submission.state {
                garth::SubmissionState::Rejected {
                    status: arkret_wire::AuthorityRejectionStatus::Rejected,
                    reason_code,
                } if item.status == garth::SendQueueStatus::Rejected => Some(reason_code),
                _ if terminal_problem.is_some() => None,
                _ => continue,
            };
            let Some((_, absence, source)) =
                decision.as_ref().filter(|(id, ..)| id == item.event_id())
            else {
                return Err(garth::Error::Storage(
                    "creator rejection has no verified decision for this send attempt".into(),
                ));
            };
            check_creator_own_source(source.as_ref(), record.intent())?;
            let rejection = match terminal_problem {
                Some(problem) => MlsCreatorBootstrapRejection::from_problem(
                    record,
                    problem.clone(),
                    absence.clone(),
                )?,
                None => MlsCreatorBootstrapRejection::new(
                    record,
                    reason
                        .ok_or_else(|| {
                            garth::Error::Storage("typed authority rejection has no reason".into())
                        })?
                        .clone(),
                    absence.clone(),
                )?,
            };
            record.reject(rejection)?;
        }
        Ok(())
    }

    fn validate(&self) -> garth::Result<()> {
        for (index, record) in self.applet_audits.iter().enumerate() {
            record
                .validate()
                .map_err(|error| garth::Error::Storage(error.to_string()))?;
            if self.applet_audits[..index]
                .iter()
                .any(|old| old.key() == record.key())
            {
                return Err(garth::Error::Storage(
                    "duplicate Applet audit attempt".into(),
                ));
            }
        }
        garth::applet_configuration::validate_records(&self.applet_configurations)?;
        for (index, object) in self.attachments.iter().enumerate() {
            object
                .validate()
                .map_err(|e| garth::Error::Storage(format!("attachment vault: {e:#}")))?;
            if self.attachments[..index]
                .iter()
                .any(|other| other.id == object.id || other.salt == object.salt)
            {
                return Err(garth::Error::Storage(
                    "duplicate attachment identity or salt".into(),
                ));
            }
        }
        for (index, record) in self.agent_provision_records.iter().enumerate() {
            record.validate().map_err(|error| {
                garth::Error::Storage(format!("invalid Agent ceremony: {error}"))
            })?;
            if self.agent_provision_records[..index].iter().any(|other| {
                other.operation_id == record.operation_id
                    || (other.authority == record.authority
                        && !other.is_settled()
                        && !record.is_settled())
            }) {
                return Err(garth::Error::Storage(
                    "duplicate Agent ceremony identity or active controller intent".into(),
                ));
            }
        }
        self.validate_creator_discussions()?;
        for (index, record) in self.creator_bootstrap_records.iter().enumerate() {
            record.validate()?;
            let intent = record.intent();
            if self.creator_bootstrap_records[..index]
                .iter()
                .any(|other| other.intent().effective_scope() == intent.effective_scope())
            {
                return Err(garth::Error::Storage(
                    "duplicate creator bootstrap logical key in authoring vault".into(),
                ));
            }
            if record.quarantine_diagnostic().is_some() {
                continue;
            }
            let item = self
                .items
                .iter()
                .find(|item| item.event_id() == intent.scope_create_event_id())
                .ok_or_else(|| {
                    garth::Error::Storage(
                        "creator intent lost its frozen scope-create queue item".into(),
                    )
                })?;
            if item.request() != intent.signed_scope_create_unit() {
                return Err(garth::Error::Storage(
                    "creator intent disagrees with its frozen scope-create queue item".into(),
                ));
            }
        }
        for record in &self.creator_bootstrap_records {
            if let Some(diagnostic) = record.quarantine_diagnostic() {
                for item in &self.items {
                    let serialized_item = serde_json::to_value(item)?;
                    if creator_quarantine::belongs_to_attempt(
                        &serialized_item,
                        record.intent(),
                        diagnostic.recovery_record(),
                    ) || diagnostic.related_recovery_records().iter().any(|raw| {
                        creator_quarantine::belongs_to_attempt(
                            &serialized_item,
                            record.intent(),
                            raw,
                        )
                    }) {
                        if item.status.is_terminal() {
                            continue;
                        }
                        return Err(garth::Error::Storage(
                            "quarantined creator queue was reactivated".into(),
                        ));
                    }
                }
                continue;
            }
            if record.closed_attempts().iter().any(|closed| {
                self.items
                    .iter()
                    .any(|item| item.event_id() == closed.event_id())
            }) {
                return Err(garth::Error::Storage(
                    "closed creator attempt queue item was reintroduced".into(),
                ));
            }
            if let MlsCreatorBootstrapRecord::Rejected {
                rejection,
                rejected_record,
                ..
            } = record
            {
                let queued = rejected_record.queued_genesis().ok_or_else(|| {
                    garth::Error::Storage("rejected creator lost its signed diagnostic".into())
                })?;
                let expected = crate::event_submit::creator_genesis_submission(
                    rejected_record,
                    queued.signed_genesis(),
                )
                .map_err(|error| garth::Error::Storage(error.to_string()))?;
                let item = self
                    .items
                    .iter()
                    .find(|item| item.event_id() == rejection.event_id())
                    .ok_or_else(|| {
                        garth::Error::Storage("rejected creator lost its stopped queue item".into())
                    })?;
                if item.request() != &expected.request
                    || match rejection.authority_problem() {
                        Some(problem) => {
                            item.status != garth::SendQueueStatus::Failed
                                || item.last_problem.as_deref() != Some(problem)
                        }
                        None => {
                            item.status != garth::SendQueueStatus::Rejected
                                || item.rejection_reason_code() != Some(rejection.reason_code())
                        }
                    }
                    || item.settled_at.is_none()
                {
                    return Err(garth::Error::Storage(
                        "rejected creator disagrees with its original queue outcome".into(),
                    ));
                }
            }
            if let MlsCreatorBootstrapRecord::Superseded {
                loser_genesis: Some((id, _)),
                ..
            } = record
                && self.items.iter().any(|item| item.event_id() == id)
            {
                return Err(garth::Error::Storage(
                    "superseded creator loser queue item was reintroduced".into(),
                ));
            }
            if let Some(queued) = record.queued_genesis() {
                let item = self
                    .items
                    .iter()
                    .find(|item| item.event_id() == queued.outbound_queue_item_id())
                    .ok_or_else(|| {
                        garth::Error::Storage(
                            "creator transaction lost its original Genesis queue item".into(),
                        )
                    })?;
                let expected = crate::event_submit::creator_genesis_submission(
                    record,
                    queued.signed_genesis(),
                )
                .map_err(|error| garth::Error::Storage(error.to_string()))?;
                if item.request() != &expected.request {
                    return Err(garth::Error::Storage(
                        "creator transaction disagrees with its original Genesis queue bytes"
                            .into(),
                    ));
                }
                if let Some(accepted) = record.accepted_genesis()
                    && (item.status != garth::SendQueueStatus::Committed
                        || item.commit() != Some(&accepted.accepted().commit)
                        || item.settled_at.is_none())
                {
                    return Err(garth::Error::Storage(
                        "accepted creator queue is not completed and retained".into(),
                    ));
                }
            }
        }
        for record in &self.creator_bootstrap_records {
            let entries: Vec<_> = self
                .creator_ready_index
                .iter()
                .filter(|receipt| receipt.effective_scope() == record.intent().effective_scope())
                .collect();
            match record.ready_receipt() {
                Some(receipt)
                    if entries.len() == 1
                        && entries[0] == receipt
                        && receipt.ready_commit_position() <= self.commit_position => {}
                None if entries.is_empty() => {}
                _ => {
                    return Err(garth::Error::Storage(
                        "creator ready record and send-gate index disagree".into(),
                    ));
                }
            }
        }
        if self.creator_ready_index.iter().any(|receipt| {
            !self
                .creator_bootstrap_records
                .iter()
                .any(|record| record.ready_receipt() == Some(receipt))
        }) {
            return Err(garth::Error::Storage(
                "orphan creator send-gate index".into(),
            ));
        }
        for event_id in self.scheduled_dispatches.values() {
            let item = self
                .items
                .iter()
                .find(|item| item.event_id() == event_id)
                .ok_or_else(|| {
                    garth::Error::Storage(
                        "scheduled dispatch lost its frozen queue item".to_owned(),
                    )
                })?;
            let arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
                event,
            ) = &item.submission.request
            else {
                return Err(garth::Error::Protocol(
                    "scheduled dispatch requires an ordinary message".to_owned(),
                ));
            };
            garth::FrozenMessageSubmission::from_signed_request(garth::FrozenMessageRequest {
                submission: event.clone(),
            })?;
        }
        Ok(())
    }

    /// First registry cut: retain the whole closed intent and the exact create
    /// queue item in the same durable unit. A second holder can only join it.
    fn freeze_creator_intent(
        &mut self,
        intent: MlsCreatorBootstrapIntent,
        submission: garth::QueuedSubmission,
    ) -> garth::Result<()> {
        intent.validate()?;
        if &submission.request != intent.signed_scope_create_unit() {
            return Err(garth::Error::Protocol(
                "creator intent does not name the exact frozen create submission".into(),
            ));
        }
        if let Some(existing) = self
            .creator_bootstrap_records
            .iter()
            .find(|existing| existing.intent().effective_scope() == intent.effective_scope())
        {
            if existing.quarantine_diagnostic().is_some() {
                return Err(garth::Error::Storage(
                    "quarantined creator cannot reopen its original authoring intent".into(),
                ));
            }
            if existing.intent() != &intent {
                return Err(garth::Error::Protocol(
                    "creator bootstrap already belongs to another immutable intent or holder"
                        .into(),
                ));
            }
        } else {
            self.creator_bootstrap_records
                .push(MlsCreatorBootstrapRecord::new(intent)?);
        }
        let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
            items: std::mem::take(&mut self.items),
        });
        if let Some(existing) = queue.get(&submission.event_id) {
            if existing.request() != &submission.request {
                return Err(garth::Error::Protocol(
                    "creator create identity has different frozen request bytes".into(),
                ));
            }
        } else {
            use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
            let owner = match &submission.request {
                SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => {
                    Some(&unit.idempotency_key)
                }
                SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => {
                    Some(&unit.idempotency_key)
                }
                _ => None,
            }
            .map(|key| key.as_uuid().to_string());
            queue.enqueue_with_local_operation(submission, crate::clock::now_utc(), owner)?;
        }
        self.items = queue.into_snapshot().items;
        Ok(())
    }
}

#[cfg(test)]
fn decode_snapshot(raw: Option<&str>) -> garth::Result<DurableOutboundState> {
    let state: DurableOutboundState = match raw {
        Some(raw) => serde_json::from_str(raw)
            .map_err(|error| garth::Error::Protocol(format!("decode outbound queue: {error}")))?,
        None => DurableOutboundState::default(),
    };
    state.validate()?;
    Ok(state)
}

#[cfg(not(target_arch = "wasm32"))]
fn encode_snapshot(state: &DurableOutboundState) -> garth::Result<String> {
    state.validate()?;
    serde_json::to_string(state)
        .map_err(|error| garth::Error::Protocol(format!("encode outbound queue: {error}")))
}

/// One read-modify-write of a queue against an explicit secure store.
///
/// Only the `SecureKeyStore` port is involved, so this compiles on every target
/// and the native unit tests drive it against in-memory and
/// deliberately-failing stores instead of a browser.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
async fn mutate_queue_in_store<R>(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    storage_key: &str,
    mutation: impl FnOnce(&mut garth::SendQueue) -> garth::Result<R>,
) -> garth::Result<R> {
    mutate_dispatches_in_store(store, storage_key, |queue, _| mutation(queue)).await
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
async fn mutate_dispatches_in_store<R>(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    storage_key: &str,
    mutation: impl FnOnce(&mut garth::SendQueue, &mut ScheduledDispatches) -> garth::Result<R>,
) -> garth::Result<R> {
    mutate_state_in_store(store, storage_key, |state| {
        let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
            items: std::mem::take(&mut state.items),
        });
        let result = mutation(&mut queue, &mut state.scheduled_dispatches)?;
        state.items = queue.into_snapshot().items;
        Ok(result)
    })
    .await
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
async fn mutate_state_in_store<R>(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    storage_key: &str,
    mutation: impl FnOnce(&mut DurableOutboundState) -> garth::Result<R>,
) -> garth::Result<R> {
    mutate_authenticated_state_in_store(store, storage_key, None, mutation).await
}

// A decoded queue is reusable only after a fresh durable read of *the exact
// same bytes*. A revision or a notification alone cannot establish that
// another browser tab has not changed the vault.
struct ValidatedQueue {
    key: String,
    owner: Option<arkret_sdk::AccountId>,
    bytes: arkret_sdk::KeyBytes,
    state: std::sync::Arc<DurableOutboundState>,
}

thread_local! {
    static VALIDATED_QUEUES: std::cell::RefCell<Vec<ValidatedQueue>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) fn clear_validated_queues() {
    VALIDATED_QUEUES.with(|queues| queues.borrow_mut().clear());
}

fn remember_validated_queue(
    key: &str,
    owner: Option<&arkret_sdk::AccountId>,
    bytes: &[u8],
    state: std::sync::Arc<DurableOutboundState>,
) {
    #[cfg(target_arch = "wasm32")]
    if owner.is_some_and(|owner| {
        crate::secure_key_store::active_device_seed_scope()
            .is_none_or(|scope| &scope.authority != owner)
    }) {
        return;
    }
    VALIDATED_QUEUES.with(|queues| {
        let mut queues = queues.borrow_mut();
        queues.retain(|entry| entry.key != key);
        if queues.len() >= 2 {
            queues.remove(0);
        }
        queues.push(ValidatedQueue {
            key: key.to_owned(),
            owner: owner.cloned(),
            bytes: arkret_sdk::KeyBytes::new(bytes.to_vec()),
            state,
        });
    });
}

async fn read_validated_queue(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    key: &str,
    owner: Option<&arkret_sdk::AccountId>,
) -> garth::Result<(
    Option<arkret_sdk::KeyBytes>,
    std::sync::Arc<DurableOutboundState>,
    bool,
)> {
    let mut timing = crate::event_submit::SendTiming::start();
    let mut bytes = store
        .read_secret_bytes_durable(key)
        .await
        .map_err(|error| {
            garth::Error::Storage(format!("read committed outbound queue: {error}"))
        })?;
    for attempt in 0..3 {
        timing.mark("read durable outbound vault");
        let Some(raw) = bytes.as_ref() else {
            return Ok((None, Default::default(), false));
        };
        let cached = VALIDATED_QUEUES.with(|queues| {
            queues
                .borrow()
                .iter()
                .find(|entry| {
                    entry.key == key
                        && entry.owner.as_ref() == owner
                        && entry.bytes.as_slice() == raw.as_slice()
                })
                .map(|entry| entry.state.clone())
        });
        if let Some(state) = cached {
            return Ok((bytes, state, false));
        }
        let text = std::str::from_utf8(raw.as_slice()).map_err(|error| {
            garth::Error::Storage(format!("decode outbound queue bytes: {error}"))
        })?;
        let (state, quarantined) = match pages::decode(store, key, text, owner).await {
            Ok(decoded) => decoded,
            Err(error) if attempt < 2 => {
                // Another tab may publish a new root between the cold root and
                // page reads. Only a different durable root justifies retrying.
                let current = store
                    .read_secret_bytes_durable(key)
                    .await
                    .map_err(|e| garth::Error::Storage(format!("reread outbound root: {e}")))?;
                if current.as_ref().map(arkret_sdk::KeyBytes::as_slice) == Some(raw.as_slice()) {
                    return Err(error);
                }
                bytes = current;
                continue;
            }
            Err(error) => return Err(error),
        };
        let state = std::sync::Arc::new(state);
        timing.mark("validate outbound vault");
        if !quarantined {
            remember_validated_queue(key, owner, raw.as_slice(), state.clone());
        }
        return Ok((bytes, state, quarantined));
    }
    Err(garth::Error::Storage(
        "outbound queue changed during cold read".into(),
    ))
}

async fn mutate_authenticated_state_in_store<R>(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    storage_key: &str,
    authority: Option<&arkret_sdk::AccountId>,
    mutation: impl FnOnce(&mut DurableOutboundState) -> garth::Result<R>,
) -> garth::Result<R> {
    let (stored_bytes, baseline, quarantined) =
        read_validated_queue(store, storage_key, authority).await?;
    let mut state = (*baseline).clone();
    let expected = stored_bytes.as_ref().map(arkret_sdk::KeyBytes::as_slice);
    let root = expected
        .map(serde_json::from_slice::<pages::Root>)
        .transpose()?;
    let before = match &root {
        Some(root) => root.metadata.clone(),
        None => pages::digest(&pages::metadata(&mut state)?),
    };
    let result = if quarantined {
        Err(garth::Error::Storage(
            "creator inconsistency quarantined durably; requested queue mutation stopped".into(),
        ))
    } else {
        let protected = baseline
            .items
            .iter()
            .filter(|item| state.mls_commit_checkpoints.contains_key(item.event_id()))
            .map(|item| (item.event_id(), item.request()))
            .collect::<Vec<_>>();
        let result = mutation(&mut state)?;
        for (id, request) in protected {
            if state.mls_commit_checkpoints.contains_key(id)
                && !state
                    .items
                    .iter()
                    .any(|item| item.event_id() == id && item.request() == request)
            {
                return Err(garth::Error::Storage("frozen MLS recovery material cannot be compacted or rewritten before retirement".into()));
            }
        }
        Ok(result)
    };
    let metadata = pages::metadata(&mut state)?;
    if !quarantined && state.items == baseline.items && pages::digest(&metadata) == before {
        return result;
    }
    state.commit_position = state
        .commit_position
        .checked_add(1)
        .ok_or_else(|| garth::Error::Storage("outbound vault commit position exhausted".into()))?;
    state.validate()?;
    creator_quarantine::check_owner(&state, authority)?;
    // The typed cache must not bypass the wire validators on a changed retry
    // unit. Unchanged units already passed that boundary in the baseline.
    for (i, item) in state.items.iter().enumerate() {
        if baseline.items.get(i).map(|old| &old.submission) != Some(&item.submission) {
            let _: garth::QueuedSubmission =
                serde_json::from_slice(&serde_json::to_vec(&item.submission)?)?;
        }
    }
    let replacement = pages::encode(
        store,
        storage_key,
        root.as_ref(),
        &baseline,
        &state,
        metadata,
        quarantined,
    )
    .await?;
    let committed = store
        .compare_exchange_records_durable(
            storage_key,
            expected,
            &replacement.root,
            &replacement.records,
        )
        .await
        .map_err(|error| {
            garth::Error::Protocol(format!(
                "persist outbound queue ({} item(s), {} encoded bytes): {error}",
                state.items.len(),
                replacement.root.len(),
            ))
        })?;
    if !committed {
        return Err(garth::Error::Storage(
            "outbound queue changed in another holder; retry from its committed snapshot".into(),
        ));
    }
    if quarantined || baseline.creator_bootstrap_records != state.creator_bootstrap_records {
        notify_creator_committed_change();
    }
    remember_validated_queue(
        storage_key,
        authority,
        &replacement.root,
        std::sync::Arc::new(state),
    );
    notify_committed_change();
    result
}

/// One read-modify-write of a queue held in a file that is replaced atomically.
///
/// garth's own `FileStore` covers cursors, the event cache and the signing-stamp
/// floor; the outbound queue is a host-owned durable surface, so its file layout
/// belongs here next to the browser tier it mirrors.
#[cfg(all(test, not(target_arch = "wasm32")))]
async fn mutate_queue_in_file<R>(
    path: &std::path::Path,
    mutation: impl FnOnce(&mut garth::SendQueue) -> garth::Result<R>,
) -> garth::Result<R> {
    mutate_dispatches_in_file(path, |queue, _| mutation(queue)).await
}

#[cfg(all(test, not(target_arch = "wasm32")))]
async fn mutate_dispatches_in_file<R>(
    path: &std::path::Path,
    mutation: impl FnOnce(&mut garth::SendQueue, &mut ScheduledDispatches) -> garth::Result<R>,
) -> garth::Result<R> {
    mutate_state_in_file(path, None, |state| {
        let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
            items: std::mem::take(&mut state.items),
        });
        let result = mutation(&mut queue, &mut state.scheduled_dispatches)?;
        state.items = queue.into_snapshot().items;
        Ok(result)
    })
    .await
}

#[cfg(not(target_arch = "wasm32"))]
async fn mutate_state_in_file<R>(
    path: &std::path::Path,
    protection: Option<(
        &arkret_sdk::AccountId,
        &dyn crate::secure_key_store::SecureKeyStore,
    )>,
    mutation: impl FnOnce(&mut DurableOutboundState) -> garth::Result<R>,
) -> garth::Result<R> {
    // Reload and replace under one OS lock shared by independent processes.
    // Locking the data file itself would release protection after its rename.
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock_path = std::path::PathBuf::from(lock_name);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            garth::Error::Storage(format!(
                "create outbound queue directory {}: {error}",
                parent.display()
            ))
        })?;
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|error| {
            garth::Error::Storage(format!(
                "open outbound lock {}: {error}",
                lock_path.display()
            ))
        })?;
    lock.lock().map_err(|error| {
        garth::Error::Storage(format!("lock outbound queue {}: {error}", path.display()))
    })?;
    let stored = match std::fs::read_to_string(path) {
        Ok(raw) => Some(raw),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(garth::Error::Protocol(format!(
                "read outbound queue {}: {error}",
                path.display()
            )));
        }
    };
    let plaintext = stored
        .as_deref()
        .map(|raw| match protection {
            Some((authority, store)) => creator_protection::open_records(raw, authority, store)
                .map_err(|error| garth::Error::Storage(error.to_string())),
            None => Ok(raw.to_owned()),
        })
        .transpose()?;
    let (mut state, quarantined) = creator_quarantine::decode_for_recovery(
        plaintext.as_deref(),
        protection.map(|(authority, _)| authority),
    )?;
    // decode_for_recovery already validated this exact baseline. Validate the
    // replacement once in encode_snapshot when a mutation actually changes it.
    let before = serde_json::to_string(&state)?;
    let creators_before = state.creator_bootstrap_records.clone();
    let result = if quarantined {
        Err(garth::Error::Storage(
            "creator inconsistency quarantined durably; requested queue mutation stopped".into(),
        ))
    } else {
        let protected = state
            .items
            .iter()
            .filter(|item| state.mls_commit_checkpoints.contains_key(item.event_id()))
            .map(|item| (item.event_id().clone(), item.request().clone()))
            .collect::<Vec<_>>();
        let result = mutation(&mut state)?;
        for (id, request) in protected {
            if state.mls_commit_checkpoints.contains_key(&id)
                && !state
                    .items
                    .iter()
                    .any(|item| item.event_id() == &id && item.request() == &request)
            {
                return Err(garth::Error::Storage("frozen MLS recovery material cannot be compacted or rewritten before retirement".into()));
            }
        }
        Ok(result)
    };
    let changed =
        serde_json::to_string(&state).map_err(|error| garth::Error::Storage(error.to_string()))?;
    if !quarantined && changed == before {
        return result;
    }
    state.commit_position = state
        .commit_position
        .checked_add(1)
        .ok_or_else(|| garth::Error::Storage("outbound vault commit position exhausted".into()))?;
    let encoded = encode_snapshot(&state)?;
    let encoded = match protection {
        Some((authority, store)) => creator_protection::protect_records(&encoded, authority, store)
            .map_err(|error| garth::Error::Storage(error.to_string()))?,
        None => encoded,
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            garth::Error::Protocol(format!(
                "create outbound queue directory {}: {error}",
                parent.display()
            ))
        })?;
    }
    let temporary = path.with_extension("json.tmp");
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut staged = std::fs::File::create(&temporary)?;
        staged.write_all(encoded.as_bytes())?;
        staged.sync_all()
    })();
    write_result.map_err(|error| {
        garth::Error::Protocol(format!(
            "stage outbound queue {}: {error}",
            temporary.display()
        ))
    })?;
    std::fs::rename(&temporary, path).map_err(|error| {
        garth::Error::Protocol(format!(
            "persist outbound queue {}: {error}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| {
                garth::Error::Storage(format!("sync outbound queue directory: {error}"))
            })?;
    }
    if quarantined || creators_before != state.creator_bootstrap_records {
        notify_creator_committed_change();
    }
    notify_committed_change();
    result
}

type CreatorDecision = (
    arkret_sdk::EventId,
    MlsCreatorBootstrapVerifiedAbsence,
    Option<arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
);

#[derive(Clone)]
pub(crate) struct InksonOutboundStore {
    lane: OutboundLane,
    creator_decision: std::sync::Arc<std::sync::Mutex<Option<CreatorDecision>>>,
    #[cfg(not(target_arch = "wasm32"))]
    path: std::path::PathBuf,
    #[cfg(not(target_arch = "wasm32"))]
    protection: Option<(
        arkret_sdk::AccountId,
        std::sync::Arc<dyn crate::secure_key_store::SecureKeyStore + Send + Sync>,
    )>,
    #[cfg(target_arch = "wasm32")]
    authority: arkret_sdk::AccountId,
    #[cfg(target_arch = "wasm32")]
    storage_key: String,
}

/// Durable queues are split by what has to happen after the Station answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboundLane {
    /// Ordinary producer Events. A commit ends the item's life.
    Standard,
    /// `ak.mls.commit` submissions. The commit Event and its Welcome
    /// deliveries are one atomic submission, and an accepted commit still owes
    /// the local install of the staged group state.
    MlsCommit,
}

impl OutboundLane {
    fn suffix(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::MlsCommit => "mls-commit",
        }
    }
}

fn outbound_storage_scope(
    authority: &arkret_sdk::AccountId,
    lane: OutboundLane,
) -> arkret_sdk::Result<String> {
    let authority_digest =
        crate::secure_key_store::account_id_storage_digest(authority).map_err(|error| {
            arkret_sdk::Error::Protocol(format!(
                "derive durable outbound authority namespace: {error}"
            ))
        })?;
    Ok(format!("{authority_digest}.{}", lane.suffix()))
}

fn check_creator_own_source(
    own_client: Option<&arkret_sdk::http_client::own_station_results::OwnStationStateClient>,
    intent: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent,
) -> garth::Result<()> {
    if let Some(client) = own_client {
        let session = client.session()?;
        if intent.owner_actor_id().as_account_id() != Some(session.account_id()) {
            return Err(garth::Error::Protocol(
                "creator durable publication changed the complete holder Account".into(),
            ));
        }
        client.check_session()?;
    }
    Ok(())
}

mod accept_creator_realm_guarded;
mod account_id;

impl OutboundQueueStore for InksonOutboundStore {
    fn outbound_snapshot(&self) -> BoxOutboundFuture<'_, garth::SendQueueSnapshot> {
        Box::pin(self.inspect_state(|state| {
            Ok(garth::SendQueueSnapshot {
                items: state.items.clone(),
            })
        }))
    }

    fn mutate_outbound<'a, R>(
        &'a self,
        mutation: impl FnOnce(&mut garth::SendQueue) -> garth::Result<R> + garth::MaybeSend + 'a,
    ) -> BoxOutboundFuture<'a, R>
    where
        R: garth::MaybeSend + 'a,
    {
        Box::pin(async move {
            let decision = self
                .creator_decision
                .lock()
                .map_err(|_| garth::Error::Storage("creator decision lock poisoned".into()))?
                .clone();
            self.mutate_state(|state| {
                let mut queue = garth::SendQueue::from_snapshot(garth::SendQueueSnapshot {
                    items: std::mem::take(&mut state.items),
                });
                let result = mutation(&mut queue)?;
                state.items = queue.into_snapshot().items;
                for item in &state.items {
                    if !state.attachments.iter().any(|attachment| attachment.uploaded && attachment.submitted_operation.is_none()) {
                        break;
                    }
                    if let arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(submission) = item.request()
                        && submission.event.kind == arkret_sdk::EventKind::MessageCreate
                    {
                        let payload: arkret_sdk::MessageCreatePayload = serde_json::from_value(serde_json::Value::Object(submission.event.payload.clone().into_iter().collect()))
                            .map_err(|e| garth::Error::Storage(format!("queued attachment payload: {e}")))?;
                        for attachment in &mut state.attachments {
                            if attachment.submitted_operation.is_none() && attachment.uploaded
                                && attachment.scope == submission.event.scope_ref
                                && attachment.strand_id == payload.strand_id
                                && attachment.prepared.as_ref().is_some_and(|p| payload.blob_refs.iter().any(|r| r == p.blob_ref.as_str()))
                            {
                                attachment.submitted_operation = Some(item.event_id().to_string());
                            }
                        }
                    }
                }
                state.settle_creator_rejections(&decision)?;
                Ok(result)
            })
            .await
        })
    }
}

/// Browser-contract entry points for `tests/wasm_indexed_db_capacity.rs`.
///
/// The production path takes a process-global store and a process-global gate,
/// neither of which a browser test can substitute. These forward into the same
/// functions with the store passed in, so the contract exercises the real
/// read-modify-write code rather than a copy of it.
///
/// Target-gated, not feature-gated: CI runs the browser tests with no extra
/// features, and a contract that only compiles under an opt-in feature is a
/// contract that never runs. Nothing here weakens a production path — the
/// functions are unreachable from the app, and the wasm build drops them.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod test_api {
    pub async fn freeze_creator_intent(
        store: &dyn crate::secure_key_store::SecureKeyStore,
        storage_key: &str,
        intent: arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent,
        submission: garth::QueuedSubmission,
    ) -> garth::Result<()> {
        super::mutate_state_in_store(store, storage_key, |state| {
            state.freeze_creator_intent(intent, submission)
        })
        .await
    }

    pub async fn creator_intents(
        store: &dyn crate::secure_key_store::SecureKeyStore,
        storage_key: &str,
    ) -> garth::Result<
        Vec<arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapIntent>,
    > {
        super::mutate_state_in_store(store, storage_key, |state| {
            Ok(state
                .creator_bootstrap_records
                .iter()
                .map(|record| record.intent().clone())
                .collect())
        })
        .await
    }
    pub async fn mutate_outbound_queue<R>(
        store: &dyn crate::secure_key_store::SecureKeyStore,
        storage_key: &str,
        mutation: impl FnOnce(&mut garth::SendQueue) -> garth::Result<R>,
    ) -> garth::Result<R> {
        super::mutate_queue_in_store(store, storage_key, mutation).await
    }

    /// Build a queue key exactly as [`super::InksonOutboundStore::open`] does,
    /// so a contract cannot drift from the production key layout.
    #[must_use]
    pub fn outbound_queue_key(namespace: &str, lane: &str) -> String {
        format!("{}{namespace}.{lane}", super::OUTBOUND_QUEUE_KEY_PREFIX)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

/// The account CAS and its candidate are durable together. These records
/// deliberately live outside the send queue until the CAS is confirmed.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScheduledCandidate {
    pub pending_revision: u64,
    pub executor: arkret_sdk::DeviceId,
    pub message_id: arkret_sdk::MessageId,
    pub submission: garth::QueuedSubmission,
    pub lock_event: arkret_wire::Event,
}

impl InksonOutboundStore {
    pub(crate) async fn scheduled_candidate(
        &self,
        id: &arkret_identifiers::ScheduledSendId,
        proposed: Option<ScheduledCandidate>,
    ) -> garth::Result<Option<ScheduledCandidate>> {
        self.mutate_state(|state| {
            if state.scheduled_dispatches.contains_key(id) {
                return Ok(None);
            }
            if let Some(candidate) = proposed {
                state
                    .scheduled_candidates
                    .entry(id.clone())
                    .or_insert(candidate);
            }
            Ok(state.scheduled_candidates.get(id).cloned())
        })
        .await
    }

    pub(crate) async fn discard_unsubmitted_candidate(
        &self,
        id: &arkret_identifiers::ScheduledSendId,
        revision: u64,
    ) -> garth::Result<()> {
        self.mutate_state(|state| {
            if state
                .scheduled_candidates
                .get(id)
                .is_some_and(|c| c.pending_revision < revision)
            {
                state.scheduled_candidates.remove(id);
            }
            Ok(())
        })
        .await
    }
}
