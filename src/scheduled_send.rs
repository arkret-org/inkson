//! Scheduled-send plan dispatch driver (spec `models/personal-productivity.md` §4).
//!
//! A plan lives as encrypted `ak.scheduled_send.<scheduled_send_id>`
//! account data until its `send_at` passes. This module is the expiry
//! trigger: it scans the locally staged plan entries, and for every due plan
//! drives the durable dispatch boundary
//! [`crate::event_submit::EventSubmitter::submit_scheduled_send_event`], which
//! freezes the complete canonical signed Event bytes before the first network
//! submit and replays them verbatim on any retry. A plan is retired (its
//! account-data entry deleted through the CAS binding) only after the durable
//! queue reports the frozen Event as sent; until then the plan stays so a
//! crash or an offline interval cannot lose it.

#[cfg(test)]
use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use serde_json::Value;

use crate::event_submit::EventSubmitter;
use crate::state::LocalStateStore;

/// How often the session shell scans staged plans for `send_at` expiry.
pub(crate) const DISPATCH_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// One decrypted, validated, due scheduled-send plan plus its account-data key.
#[derive(Clone, Debug)]
pub(crate) struct DueScheduledSendPlan {
    pub account_data_key: String,
    pub value: arkret_sdk::ScheduledSendValue,
}

pub(crate) fn scheduled_send_plan_is_due(
    value: &arkret_sdk::ScheduledSendValue,
    now: Timestamp,
) -> anyhow::Result<bool> {
    let send_at = &value
        .send_at
        .parse::<arkret_canonical::Timestamp>()
        .map_err(|error| anyhow::anyhow!("scheduled_send send_at is not RFC 3339: {error}"))?;
    Ok(*send_at <= now)
}

/// Everything a writer needs to stage and push one plan: the validated value
/// (fresh `scheduled_send_id` on create, unchanged id on modify), its
/// account-data key, and the encrypted entry content for the local staging.
pub(crate) struct PreparedScheduledSendPlan {
    pub account_data_key: String,
    pub value: arkret_sdk::ScheduledSendValue,
    pub encrypted_entry: Value,
}

pub(crate) async fn prepare_scheduled_send_plan(
    authority: &arkret_sdk::AccountId,
    existing_scheduled_send_id: Option<&str>,
    send_at: &str,
    message_payload: arkret_sdk::MessageCreatePayload,
) -> anyhow::Result<PreparedScheduledSendPlan> {
    let scheduled_send_id = match existing_scheduled_send_id {
        Some(existing) => arkret_identifiers::ScheduledSendId::new(existing.to_owned())
            .map_err(|error| anyhow::anyhow!(error.to_string()))?,
        None => arkret_identifiers::ScheduledSendId::new_v7_at(crate::clock::now_unix_ms()),
    };
    let scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| anyhow::anyhow!("missing scheduled-send device"))?;
    anyhow::ensure!(
        &scope.authority == authority,
        "scheduled plan account changed"
    );
    let hlc = crate::signing_stamp::issue_station_scoped_hlc(&authority.station_id).await?;
    let value = crate::account_data::build_scheduled_send_value(
        scope.device_id,
        scheduled_send_id.as_str(),
        send_at,
        message_payload,
        hlc.as_str(),
    )?;
    let account_data_key =
        crate::account_data::scheduled_send_account_data_key(scheduled_send_id.as_str())?;
    let encrypted_entry = crate::account_data::encrypt_account_data_value(
        authority,
        &account_data_key,
        &crate::account_data::scheduled_send_account_data_value(&value)?,
    )?;
    Ok(PreparedScheduledSendPlan {
        account_data_key,
        value,
        encrypted_entry,
    })
}

/// Decrypt and validate every staged plan entry, ordered by `send_at`
/// ascending. Entries that do not decrypt, do not validate, or do not bind
/// their own account-data key are skipped: a foreign or corrupt plan must
/// never be dispatched, edited, or deleted by this client.
pub(crate) fn staged_scheduled_send_plans(
    authority: &arkret_sdk::AccountId,
    state_store: &LocalStateStore,
) -> Vec<DueScheduledSendPlan> {
    select_plans(authority, state_store, |_| true)
}

fn select_plans(
    authority: &arkret_sdk::AccountId,
    state_store: &LocalStateStore,
    include: impl Fn(&DueScheduledSendPlan) -> bool,
) -> Vec<DueScheduledSendPlan> {
    let state = state_store.load();
    let mut plans = Vec::new();
    for (account_data_key, content) in &state.scheduled_send_account_data {
        let plan =
            crate::account_data::decrypt_account_data_value(authority, account_data_key, content)
                .and_then(|plaintext| {
                    crate::account_data::scheduled_send_value_from_account_data(&plaintext)
                })
                .and_then(|value| {
                    let value_key = crate::account_data::scheduled_send_account_data_key(
                        value.scheduled_send_id.as_str(),
                    )?;
                    if value_key != *account_data_key {
                        anyhow::bail!(
                            "scheduled_send account-data value does not bind its own key"
                        );
                    }
                    Ok(value)
                });
        match plan {
            Ok(value) => {
                let plan = DueScheduledSendPlan {
                    account_data_key: account_data_key.clone(),
                    value,
                };
                if include(&plan) {
                    plans.push(plan);
                }
            }
            Err(error) => {
                tracing::warn!(
                    key = %account_data_key,
                    error = %format!("{error:#}"),
                    "skipping undecryptable or invalid scheduled-send plan"
                );
            }
        }
    }
    plans.sort_by(|left, right| left.value.send_at.cmp(&right.value.send_at));
    plans
}

/// The subset of [`staged_scheduled_send_plans`] whose `send_at` has passed.
pub(crate) fn due_scheduled_send_plans(
    authority: &arkret_sdk::AccountId,
    state_store: &LocalStateStore,
    now: Timestamp,
) -> Vec<DueScheduledSendPlan> {
    select_plans(
        authority,
        state_store,
        |plan| match scheduled_send_plan_is_due(&plan.value, now) {
            Ok(due) => due,
            Err(error) => {
                tracing::warn!(
                    key = %plan.account_data_key,
                    error = %format!("{error:#}"),
                    "skipping scheduled-send plan with unparsable send_at"
                );
                false
            }
        },
    )
}

/// Resolve the authoring Realm for the plan's target Strand. The spec plan
/// value carries no `realm_id`, so creation records the Strand's home Realm in
/// a local index; a fresh device falls back to scanning the synced Realm
/// projections for the Strand listing.
fn scheduled_send_target_realm(
    state: &crate::state::ClientLocalState,
    value: &arkret_sdk::ScheduledSendValue,
) -> Option<String> {
    let scheduled_send_id = value.scheduled_send_id.as_str();
    if let Some(realm_id) = state.scheduled_send_target_realms.get(scheduled_send_id) {
        return Some(realm_id.clone());
    }
    realm_id_for_strand_from_projections(
        &state.realm_tree_projections,
        value.message_payload.strand_id.as_str(),
    )
}

fn realm_id_for_strand_from_projections(
    projections: &impl crate::state::account_items::ReadMap<Value>,
    strand_id: &str,
) -> Option<String> {
    if let Some(body) = projections.get(strand_id)
        && let Some(realm_id) = body.get("realm_id").and_then(Value::as_str)
    {
        return Some(realm_id.to_owned());
    }
    for (key, body) in projections.iter() {
        if !key.starts_with("ak:realm:") {
            continue;
        }
        let listed = [
            body.pointer("/summary/strands"),
            body.get("strands"),
            body.pointer("/summary/strand"),
        ]
        .into_iter()
        .flatten()
        .any(|entry| {
            entry.as_str() == Some(strand_id)
                || entry.get("strand_id").and_then(Value::as_str) == Some(strand_id)
                || entry.as_array().is_some_and(|entries| {
                    entries.iter().any(|item| {
                        item.as_str() == Some(strand_id)
                            || item.get("strand_id").and_then(Value::as_str) == Some(strand_id)
                    })
                })
        });
        if listed {
            return Some(key.clone());
        }
    }
    None
}

// Never make a pending network operation on plan A block cancellation of B.
async fn plan_guard(
    authority: &arkret_sdk::AccountId,
    key: &str,
) -> tokio::sync::OwnedMutexGuard<()> {
    use std::sync::{Arc, Mutex, OnceLock, Weak};
    type Locks = std::collections::HashMap<(String, String), Weak<tokio::sync::Mutex<()>>>;
    static LOCKS: OnceLock<Mutex<Locks>> = OnceLock::new();
    let lock = {
        let mut locks = LOCKS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
        let slot = locks
            .entry((authority.to_string(), key.to_owned()))
            .or_default();
        slot.upgrade().unwrap_or_else(|| {
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            *slot = Arc::downgrade(&lock);
            lock
        })
    };
    lock.lock_owned().await
}

fn snapshot_plan(
    authority: &arkret_sdk::AccountId,
    key: &str,
    snapshot: &crate::transport::account::AccountDataSnapshot,
) -> anyhow::Result<Option<arkret_sdk::ScheduledSendValue>> {
    let Some(entry) = snapshot.entry.as_ref() else {
        return Ok(None);
    };
    let plain = crate::account_data::decrypt_account_data_entry(authority, key, entry)?;
    let value = crate::account_data::scheduled_send_value_from_account_data(&plain)?;
    anyhow::ensure!(
        crate::account_data::scheduled_send_account_data_key(value.scheduled_send_id.as_str())?
            == key,
        "scheduled plan key mismatch"
    );
    Ok(Some(value))
}

pub(crate) async fn change_plan(
    submitter: &EventSubmitter,
    store: &crate::runtime::input::StateStoreHandle,
    fence: &crate::transport::auth::AuthoringSessionFence,
    id: &str,
    expected_hlc: Option<&str>,
    replacement: Option<&PreparedScheduledSendPlan>,
) -> anyhow::Result<()> {
    use crate::transport::account::{self, AccountDataMergeDecision};
    let authority = submitter.authority()?;
    let key = crate::account_data::scheduled_send_account_data_key(id)?;
    let _guard = plan_guard(authority, &key).await;
    fence.check()?;
    anyhow::ensure!(
        fence.belongs_to_account(authority),
        "scheduled plan account changed"
    );
    let outbound = crate::outbound_store::InksonOutboundStore::open(
        authority,
        crate::outbound_store::OutboundLane::Standard,
    )?;
    let plan_id = arkret_identifiers::ScheduledSendId::new(id.to_owned())?;
    anyhow::ensure!(
        outbound.scheduled_dispatch(&plan_id).await?.is_none(),
        "{}",
        crate::i18n::tr("chat.scheduled_send.frozen")
    );
    let result = account::update_account_data_with_conditional_merge(submitter, &key, |snapshot| {
        fence.check()?;
        let current = snapshot_plan(authority, &key, snapshot)?;
        anyhow::ensure!(
            current
                .as_ref()
                .is_none_or(|v| v.candidate_event_id.is_none()),
            "{}",
            crate::i18n::tr("chat.scheduled_send.frozen")
        );
        if current.is_none() && replacement.is_none() {
            return Ok(AccountDataMergeDecision::Delete);
        }
        anyhow::ensure!(
            current.as_ref().map(|v| v.updated_hlc.as_str()) == expected_hlc,
            "{}",
            crate::i18n::tr("chat.scheduled_send.changed")
        );
        match replacement {
            Some(prepared) => {
                anyhow::ensure!(
                    prepared.account_data_key == key,
                    "scheduled plan key mismatch"
                );
                anyhow::ensure!(
                    prepared.value.candidate_event_id.is_none()
                        && fence.signer.device_id()
                            == Some(prepared.value.executor_device_id.as_str()),
                    "invalid scheduled send executor"
                );
                if let Some(old) = current.as_ref() {
                    anyhow::ensure!(
                        old.executor_device_id == prepared.value.executor_device_id,
                        "cannot reassign an active executor"
                    );
                    anyhow::ensure!(
                        arkret_sdk::compare_hlc(&prepared.value.updated_hlc, &old.updated_hlc)?
                            == std::cmp::Ordering::Greater,
                        "{}",
                        crate::i18n::tr("chat.scheduled_send.changed")
                    );
                }
                Ok(AccountDataMergeDecision::Replace(
                    prepared.encrypted_entry.clone(),
                ))
            }
            None => Ok(AccountDataMergeDecision::Delete),
        }
    })
    .await;
    // A lost response may mean that the written revision already exists.
    let entry = match result {
        Ok(value) => serde_json::from_value::<Option<arkret_sdk::AccountDataEntry>>(value)?,
        Err(error) => {
            fence.check()?;
            let snapshot = account::account_data_snapshot(submitter.http(), &key)
                .await
                .map_err(|_| anyhow::anyhow!(error.to_string()))?;
            let confirmed = serde_json::to_value(snapshot_plan(authority, &key, &snapshot)?)?
                == serde_json::to_value(replacement.map(|p| &p.value))?;
            fence.check()?;
            if !confirmed {
                stage_plan(store, &key, snapshot.entry);
                return Err(error);
            }
            snapshot.entry
        }
    };
    fence.check()?;
    stage_plan(store, &key, entry);
    Ok(())
}

fn stage_plan(
    store: &crate::runtime::input::StateStoreHandle,
    key: &str,
    entry: Option<arkret_sdk::AccountDataEntry>,
) {
    store.write(|local| match entry {
        Some(entry) => local.stage_scheduled_send_account_data_entry(key, entry.content),
        None => local.remove_scheduled_send_account_data_entry(key),
    });
}

async fn retire_scheduled_send_plan(
    submitter: &EventSubmitter,
    state_store: &crate::runtime::input::StateStoreHandle,
    key: &str,
    revision: u64,
    confirmed: &arkret_sdk::ScheduledSendValue,
    fence: &crate::transport::auth::AuthoringSessionFence,
) -> anyhow::Result<()> {
    use crate::transport::account::{self, AccountDataMergeDecision};
    account::update_account_data_with_conditional_merge(submitter, key, |snapshot| {
        fence.check()?;
        let current = snapshot_plan(submitter.authority()?, key, snapshot)?;
        anyhow::ensure!(
            current.is_none()
                || (snapshot.revision == revision
                    && serde_json::to_value(current.as_ref())? == serde_json::to_value(confirmed)?),
            "scheduled dispatch changed before cleanup"
        );
        Ok(AccountDataMergeDecision::Delete)
    })
    .await?;
    fence.check()?;
    stage_plan(state_store, key, None);
    Ok(())
}

/// Dispatch every due plan through the durable freeze boundary. Returns the
/// number of plans whose frozen Event is confirmed sent (and whose account-
/// data entry was retired).
pub(crate) async fn dispatch_due_scheduled_sends(
    submitter: &EventSubmitter,
    authority: &arkret_sdk::AccountId,
    state_store: &crate::runtime::input::StateStoreHandle,
    on_rejected: impl Fn(),
) -> anyhow::Result<usize> {
    if submitter.authority()? != authority {
        anyhow::bail!(
            "scheduled-send authority changed while constructing the durable Event submitter"
        );
    }
    let actor_id = authority.principal_id.as_str();
    // Spec §4: an uncertain or interrupted submit MUST be retried with the
    // persisted canonical signed bytes, never re-authored from the plan. The
    // durable outbound queue owns those bytes.  The account long-poll can end
    // without a committed heartbeat (for example a browser fetch abort at its
    // timeout), so this bounded account-scoped tick is also an independent
    // retry clock for every ordinary durable Event, not only scheduled-send
    // records.  Fresh scheduled-send authoring below still only runs for plans
    // with no dispatch record yet.
    if let Err(error) = submitter.drain_outbound().await {
        tracing::debug!(
            error = %format!("{error:#}"),
            "scheduled-send dispatch: durable outbound drain deferred"
        );
    }
    let due = state_store
        .read(|store| due_scheduled_send_plans(authority, store, crate::clock::now_utc()));
    if due.is_empty() {
        return Ok(0);
    }
    let mut dispatched = 0usize;
    for plan in due {
        match dispatch_due_plan(
            submitter,
            authority,
            actor_id,
            state_store,
            &plan,
            &on_rejected,
        )
        .await
        {
            Ok(true) => dispatched += 1,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    scheduled_send_id = %plan.value.scheduled_send_id,
                    error = %format!("{error:#}"),
                    "scheduled-send dispatch failed; plan stays for the next tick"
                );
            }
        }
    }
    Ok(dispatched)
}

fn current_due_plan(
    current: Option<arkret_sdk::ScheduledSendValue>,
    now: Timestamp,
) -> anyhow::Result<Option<arkret_sdk::ScheduledSendValue>> {
    match current {
        Some(value) if scheduled_send_plan_is_due(&value, now)? => Ok(Some(value)),
        _ => Ok(None),
    }
}

async fn dispatch_due_plan(
    submitter: &EventSubmitter,
    authority: &arkret_sdk::AccountId,
    actor_id: &str,
    state_store: &crate::runtime::input::StateStoreHandle,
    plan: &DueScheduledSendPlan,
    on_rejected: &impl Fn(),
) -> anyhow::Result<bool> {
    let scheduled_send_id = plan.value.scheduled_send_id.clone();
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let _guard = plan_guard(authority, &plan.account_data_key).await;
    fence.check()?;
    anyhow::ensure!(
        fence.belongs_to_account(authority),
        "scheduled plan account changed"
    );
    let outbound = garth::OutboundEngine::new(
        crate::outbound_store::InksonOutboundStore::open(
            authority,
            crate::outbound_store::OutboundLane::Standard,
        )?,
        crate::event_submit::InksonHostClock,
    );
    use crate::transport::account;
    let store = outbound.store();
    let key = &plan.account_data_key;
    let mut snapshot = account::account_data_snapshot(submitter.http(), key).await?;
    fence.check()?;
    let current = snapshot_plan(authority, key, &snapshot)?;
    stage_plan(state_store, key, snapshot.entry.clone());
    if current
        .as_ref()
        .is_none_or(|v| v.candidate_event_id.is_none())
    {
        store
            .discard_unsubmitted_candidate(&scheduled_send_id, snapshot.revision)
            .await?;
    }
    let Some(mut current) = current_due_plan(current, crate::clock::now_utc())? else {
        return Ok(false);
    };
    let executor = current.executor_device_id.clone();
    if fence.signer.device_id() != Some(executor.as_str()) {
        return Ok(false);
    }
    let existing = store.scheduled_dispatch(&scheduled_send_id).await?;
    let submission = if let Some(item) = existing {
        anyhow::ensure!(
            current.matches_dispatch(&scheduled_send_id, &executor, item.event_id()),
            "scheduled queue differs from confirmed plan"
        );
        let committed = item.status == garth::SendQueueStatus::Committed;
        let rejected = matches!(
            item.submission.state,
            garth::SubmissionState::Rejected {
                status: arkret_wire::AuthorityRejectionStatus::Rejected,
                ..
            }
        );
        if committed || rejected {
            if rejected {
                fence.check()?;
                on_rejected();
            }
            retire_scheduled_send_plan(
                submitter,
                state_store,
                key,
                snapshot.revision,
                &current,
                &fence,
            )
            .await?;
            if rejected {
                tracing::warn!(%scheduled_send_id,"scheduled message rejected by authority");
            }
            return Ok(committed);
        }
        if !matches!(
            item.submission.state,
            garth::SubmissionState::Rejected {
                status: arkret_wire::AuthorityRejectionStatus::RetryableUnavailable,
                ..
            }
        ) {
            return Ok(false);
        }
        item.submission
    } else {
        let candidate = match store.scheduled_candidate(&scheduled_send_id, None).await? {
            Some(c) => c,
            None if current.candidate_event_id.is_some() => return Ok(false),
            None => {
                fence.check()?;
                let state = state_store.read(|store| store.load());
                let Some(realm) = scheduled_send_target_realm(&state, &current) else {
                    return Ok(false);
                };
                let operation = scheduled_send_operation(&current, &realm, actor_id)?;
                let signed = submitter.author_for_direct_submission(&operation).await?;
                let submission = crate::event_submit::event_submission(&signed)?;
                let hlc =
                    crate::signing_stamp::issue_station_scoped_hlc(&authority.station_id).await?;
                let proposal =
                    current.dispatch_proposal(&executor, submission.event_id.clone(), hlc)?;
                let content = crate::account_data::encrypt_account_data_value(
                    authority,
                    key,
                    &crate::account_data::scheduled_send_account_data_value(&proposal)?,
                )?;
                fence.check()?;
                let lock_event = account::account_data_set_submission(
                    submitter,
                    key,
                    Some(content),
                    snapshot.revision,
                )
                .await?;
                fence.check()?;
                let candidate = crate::outbound_store::ScheduledCandidate {
                    pending_revision: snapshot.revision,
                    executor: executor.clone(),
                    message_id: arkret_sdk::MessageId::from_event_id(&submission.event_id),
                    submission,
                    lock_event,
                };
                let Some(saved) = store
                    .scheduled_candidate(&scheduled_send_id, Some(candidate))
                    .await?
                else {
                    return Ok(false);
                };
                saved
            }
        };
        anyhow::ensure!(
            candidate.executor == executor
                && candidate.message_id
                    == arkret_sdk::MessageId::from_event_id(&candidate.submission.event_id),
            "scheduled candidate identity changed"
        );
        if current.candidate_event_id.is_none() {
            anyhow::ensure!(
                snapshot.revision == candidate.pending_revision,
                "scheduled dispatch revision changed"
            );
            fence.check()?;
            let body = arkret_wire::ActorPrivateEventSubmitRequestBody::new(candidate.lock_event);
            let result = submitter
                .http()
                .submit_actor_private_event(&submitter.verify_publication(body)?)
                .await?;
            anyhow::ensure!(
                matches!(result, arkret_wire::ActorPrivateEventSubmitResponseBody::AccountDataSet{revision,..} if Some(revision)==snapshot.revision.checked_add(1)),
                "scheduled lock not confirmed"
            );
            snapshot = account::account_data_snapshot(submitter.http(), key).await?;
            fence.check()?;
            current = snapshot_plan(authority, key, &snapshot)?
                .ok_or_else(|| anyhow::anyhow!("scheduled lock no longer present"))?;
            stage_plan(state_store, key, snapshot.entry.clone());
        }
        anyhow::ensure!(
            Some(snapshot.revision) == candidate.pending_revision.checked_add(1)
                && current.matches_dispatch(
                    &scheduled_send_id,
                    &executor,
                    &candidate.submission.event_id
                ),
            "scheduled dispatch not confirmed for the frozen candidate"
        );
        candidate.submission
    };
    fence.check()?;
    submitter
        .submit_scheduled_send_event(scheduled_send_id, submission)
        .await?;
    retire_scheduled_send_plan(
        submitter,
        state_store,
        key,
        snapshot.revision,
        &current,
        &fence,
    )
    .await?;
    Ok(true)
}

/// Build the dispatch write for one plan, pinned to the plan's own `send_at`.
fn scheduled_send_operation(
    value: &arkret_sdk::ScheduledSendValue,
    realm_id: &str,
    actor_id: &str,
) -> anyhow::Result<crate::operation::LocalOperation> {
    let send_at = &value
        .send_at
        .parse::<arkret_canonical::Timestamp>()
        .map_err(|error| anyhow::anyhow!("scheduled_send send_at is not RFC 3339: {error}"))?;
    let operation = crate::operation::TypedOperationBuilder::new::<
        arkret_sdk::event_spec::MessageCreate,
    >(realm_id, actor_id, value.message_payload.clone())
    .target_ref(value.message_payload.strand_id.as_str())
    .build_sdk_event("inkson")?;
    let local_operation_id = operation.local_operation_id().clone();
    Ok(
        crate::operation::LocalOperation::new(operation.into_intent().with_created_at(*send_at))
            .with_local_operation_id(local_operation_id),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn only_the_same_account_and_plan_wait_for_frozen_intent() {
        let account = |station| {
            arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                arkret_sdk::DidCoreId::new(station).unwrap(),
            )
        };
        let first = account("ak:did_core:web:station-a.example");
        let other = account("ak:did_core:web:station-b.example");
        let held = plan_guard(&first, "A").await;
        let mut waiting = std::pin::pin!(plan_guard(&first, "A"));
        let mut ctx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(waiting.as_mut().poll(&mut ctx).is_pending());
        let mut next = std::pin::pin!(plan_guard(&first, "B"));
        assert!(next.as_mut().poll(&mut ctx).is_ready());
        let mut elsewhere = std::pin::pin!(plan_guard(&other, "A"));
        assert!(elsewhere.as_mut().poll(&mut ctx).is_ready());
        drop(held);
        assert!(waiting.as_mut().poll(&mut ctx).is_ready());
    }

    #[test]
    fn unfrozen_dispatch_requires_the_current_due_content() {
        let now: Timestamp = "2026-08-19T00:00:00.000Z".parse().unwrap();
        assert!(current_due_plan(None, now).unwrap().is_none());
        assert!(
            current_due_plan(Some(plan("2026-08-20T00:00:00.000Z")), now)
                .unwrap()
                .is_none()
        );
        let mut edited = plan("2026-08-18T23:59:59.000Z");
        edited.message_payload.content =
            Some(arkret_sdk::ContentBlock::text("edited before dispatch"));
        let selected = current_due_plan(Some(edited), now).unwrap().unwrap();
        assert_eq!(
            selected.message_payload.content.unwrap().body,
            "edited before dispatch"
        );
    }

    fn plan(send_at: &str) -> arkret_sdk::ScheduledSendValue {
        let payload = arkret_sdk::MessageCreatePayload::with_content(
            arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::canonical::DigestSuite::Sha256,
                [0x22; 32],
            )),
            "discussion",
            arkret_sdk::ContentBlock::text("scheduled hello"),
        );
        crate::account_data::build_scheduled_send_value(
            arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000003".to_owned())
                .unwrap(),
            "ak:scheduled_send:01904100-0000-7000-8000-000000000003",
            send_at,
            payload,
            "01970e589d21-0000-a13f9c2e",
        )
        .expect("plan")
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn edited_plan_after_restart_reuses_the_atomic_frozen_dispatch_without_authoring() {
        use garth::OutboundQueueStore as _;
        let directory = std::env::temp_dir().join(format!(
            "inkson-scheduled-binding-{}",
            crate::operation::uuid_v7()
        ));
        let path = directory.join("standard.json");
        let original = plan("2026-08-19T00:00:00.000Z");
        let id = original.scheduled_send_id.clone();
        let operation = scheduled_send_operation(
            &original,
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "did:web:alice.example",
        )
        .unwrap();
        let store = crate::outbound_store::InksonOutboundStore::for_test_path(path.clone());
        let mut author_calls = 0;
        let first = store
            .resolve_scheduled_dispatch(id.clone(), || async {
                author_calls += 1;
                Ok(crate::event_submit::queue_message_operation_for_test(
                    &operation,
                ))
            })
            .await
            .unwrap();
        let expected = arkret_sdk::canonical::canonical_json_bytes(&first.request).unwrap();
        let mut edited = plan("2026-08-20T00:00:00.000Z");
        edited.message_payload.content =
            Some(arkret_sdk::ContentBlock::text("edited after dispatch"));
        let edited_operation = scheduled_send_operation(
            &edited,
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "did:web:alice.example",
        )
        .unwrap();
        assert_ne!(operation.payload(), edited_operation.payload());
        let resumed = crate::outbound_store::InksonOutboundStore::for_test_path(path.clone());
        let after_crash = resumed
            .resolve_scheduled_dispatch(id.clone(), || async {
                author_calls += 1;
                Ok(crate::event_submit::queue_message_operation_for_test(
                    &edited_operation,
                ))
            })
            .await
            .unwrap();
        assert_eq!(
            author_calls, 1,
            "recovery must not reach signing or encryption/authoring"
        );
        assert_eq!(first.event_id, after_crash.event_id);
        assert_eq!(
            expected,
            arkret_sdk::canonical::canonical_json_bytes(&after_crash.request).unwrap()
        );
        assert_eq!(
            resumed
                .scheduled_dispatch(&id)
                .await
                .unwrap()
                .unwrap()
                .event_id(),
            &first.event_id
        );
        // Compaction must not turn a frozen plan back into an unbound plan.
        let durable = std::fs::read(&path).unwrap();
        assert!(
            resumed
                .mutate_outbound(|queue| {
                    *queue = garth::SendQueue::default();
                    Ok(())
                })
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), durable);
        assert_eq!(
            resumed
                .scheduled_dispatch(&id)
                .await
                .unwrap()
                .unwrap()
                .event_id(),
            &first.event_id
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn concurrent_scheduled_dispatches_author_and_sign_once() {
        let directory = std::env::temp_dir().join(format!(
            "inkson-scheduled-race-{}",
            crate::operation::uuid_v7()
        ));
        let store = crate::outbound_store::InksonOutboundStore::for_test_path(
            directory.join("standard.json"),
        );
        let value = plan("2026-08-19T00:00:00.000Z");
        let operation = scheduled_send_operation(
            &value,
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "did:web:alice.example",
        )
        .unwrap();
        let calls = std::cell::Cell::new(0);
        let first = store.resolve_scheduled_dispatch(value.scheduled_send_id.clone(), || async {
            calls.set(calls.get() + 1);
            tokio::task::yield_now().await;
            Ok(crate::event_submit::queue_message_operation_for_test(
                &operation,
            ))
        });
        let second = store.resolve_scheduled_dispatch(value.scheduled_send_id.clone(), || async {
            calls.set(calls.get() + 1);
            Ok(crate::event_submit::queue_message_operation_for_test(
                &operation,
            ))
        });
        let (first, second) = tokio::join!(first, second);
        assert_eq!(calls.get(), 1);
        assert_eq!(first.unwrap().request, second.unwrap().request);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn scheduled_message_dispatch_enters_the_shared_proof_and_durable_queue_seam() {
        let operation = scheduled_send_operation(
            &plan("2026-08-19T00:00:00.000Z"),
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "did:web:alice.example",
        )
        .unwrap();
        crate::event_submit::queue_message_operation_for_test(&operation);
    }

    #[test]
    fn due_check_compares_canonical_send_at_against_now() {
        let now = "2026-08-19T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        assert!(scheduled_send_plan_is_due(&plan("2026-08-18T23:59:59.999Z"), now).unwrap());
        assert!(scheduled_send_plan_is_due(&plan("2026-08-19T00:00:00.000Z"), now).unwrap());
        assert!(!scheduled_send_plan_is_due(&plan("2026-08-19T00:00:00.001Z"), now).unwrap());
    }

    #[test]
    fn projection_scan_finds_strand_listed_in_realm_summary() {
        let strand_id = "ak:strand:AcbFC8Nil95DfV11kMMMvRtzRdEC3g-tFtBE8_VQQ74j";
        let realm_id = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
        let mut projections = BTreeMap::new();
        projections.insert(
            realm_id.to_owned(),
            serde_json::json!({
                "summary": {"strands": [{"strand_id": strand_id}]}
            }),
        );
        assert_eq!(
            realm_id_for_strand_from_projections(&projections, strand_id).as_deref(),
            Some(realm_id)
        );
        assert_eq!(
            realm_id_for_strand_from_projections(
                &projections,
                "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
            ),
            None
        );
    }
}
