//! Reconcile the holder projection with the account's durable standard queue.
//! A local operation key owns one frozen request until an authority rejection.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::operation::ActiveWrite;
use crate::state::{LocalStateStore, RawOperationRecord};

fn pending_draft(row: &RawOperationRecord) -> bool {
    let p = &row.payload;
    matches!(
        p.get("write_state").and_then(Value::as_str),
        Some("optimistic" | "queued" | "submitted")
    ) && (p.get("outbound_draft") == Some(&Value::Bool(true))
        || (p.get("body").is_some()
            && p.get("kind").is_some()
            && ["operation_id", "move_id", "local_target_ref"]
                .iter()
                .any(|key| p.get(key).and_then(Value::as_str) == Some(row.operation_id.as_str()))))
}

/// An unbound submission may predate atomic recording of the holder key.
/// Its metadata can rule out a safe retry, but can never establish a join.
fn could_be_unbound_original(row: &RawOperationRecord, item: &garth::SendQueueItem) -> bool {
    let event = item.submission.primary_event();
    let kind = row
        .payload
        .get("wire_kind")
        .or_else(|| row.payload.get("kind"))
        .and_then(Value::as_str);
    item.local_operation_id.is_none()
        && row
            .realm_id
            .as_deref()
            .is_none_or(|realm| event.realm_id().is_some_and(|id| id.as_str() == realm))
        && kind.is_none_or(|kind| !kind.starts_with("ak.") || kind == event.kind.as_str())
}

pub(crate) async fn recover_on_open(
    store: crate::runtime::input::StateStoreHandle,
    authority: arkret_sdk::AccountId,
) -> anyhow::Result<()> {
    let _writer = super::outbound_submit_lock(super::OutboundLane::Standard)
        .lock()
        .await;
    if !store.read(|s| s.active_authority().as_ref() == Some(&authority)) {
        return Ok(());
    }
    let queue = garth::OutboundEngine::new(
        crate::outbound_store::InksonOutboundStore::open(
            &authority,
            crate::outbound_store::OutboundLane::Standard,
        )?,
        super::InksonHostClock,
    );
    let snapshot = queue.snapshot().await?;
    store.write(|s| {
        if s.active_authority().as_ref() == Some(&authority) {
            recover(s, &snapshot);
        }
    });
    Ok(())
}

pub(super) fn recover(store: &mut LocalStateStore, snapshot: &garth::SendQueueSnapshot) {
    store.project_pending_local_commands();
    let mut latest = HashMap::new();
    let mut by_event = HashMap::new();
    for item in &snapshot.items {
        if let Some(owner) = item.local_operation_id.as_deref() {
            latest.insert(owner, item);
        }
        by_event.insert(item.event_id().as_str(), item);
    }
    // Index the settled messages once. Replaying an idle lane otherwise scans
    // all projection rows several times per historical chat Commit.
    let rows = store.raw_operation_records();
    let mut projected = HashMap::new();
    let mut owners = HashSet::new();
    for row in rows.iter() {
        owners.insert(row.operation_id.clone());
        if let Some(id) = row.payload.get("event_id").and_then(Value::as_str)
            && (row.payload.get("producer_proof").is_some()
                || (row.payload.get("write_state").and_then(Value::as_str) == Some("committed")
                    && row.payload.get("event").is_some()
                    && row.payload.get("error").is_none()))
        {
            projected
                .entry(id.to_owned())
                .or_insert_with(|| row.operation_id.clone());
        }
    }
    let drafts: Vec<_> = rows
        .iter()
        .filter(|row| pending_draft(row))
        .cloned()
        .collect();
    let mut superseded = HashSet::new();
    for row in &drafts {
        let id = row.operation_id.as_str();
        let stamp = row.payload.get("event_id").and_then(Value::as_str);
        let previous = row.payload.get("replaces_event_id").and_then(Value::as_str);
        let bound = latest.get(id).copied();
        if let Some(previous) = previous {
            superseded.insert(previous.to_owned());
        }
        let original = match stamp {
            Some(stamp) => by_event.get(stamp).copied().filter(|item| {
                item.local_operation_id
                    .as_deref()
                    .is_none_or(|owner| owner == id)
            }),
            None => bound.filter(|item| Some(item.event_id().as_str()) != previous),
        };
        if let Some(original) = original {
            if stamp.is_none() {
                super::record_queued_operation_identity(
                    store,
                    id,
                    original.submission.primary_event(),
                );
            }
        } else if !ActiveWrite::contains(id) {
            let uncertain = stamp.is_some()
                || (row.payload.get("outbound_draft") != Some(&Value::Bool(true))
                    && snapshot
                        .items
                        .iter()
                        .any(|item| could_be_unbound_original(row, item)));
            store.update_raw_operation_write_state(
                id,
                if uncertain {
                    "unconfirmed"
                } else {
                    "interrupted"
                },
                stamp.map(str::to_owned),
                None,
            );
        }
    }
    for item in &snapshot.items {
        if superseded.contains(item.event_id().as_str()) {
            continue;
        }
        if let Some(owner) = item.local_operation_id.as_deref() {
            if latest
                .get(owner)
                .is_none_or(|current| current.event_id() != item.event_id())
            {
                continue;
            }
            if !item.status.is_terminal() {
                super::record_queued_operation_identity(
                    store,
                    owner,
                    item.submission.primary_event(),
                );
            }
        }
        if item.status == garth::SendQueueStatus::Committed
            && item.submission.primary_event().kind == arkret_sdk::EventKind::MessageCreate
            && item
                .commit()
                .is_some_and(|commit| &commit.event_ref == item.event_id())
            && projected
                .get(item.event_id().as_str())
                .is_some_and(|row_id| {
                    item.local_operation_id
                        .as_ref()
                        .is_none_or(|owner| owner == row_id || !owners.contains(owner))
                })
        {
            continue;
        }
        super::reconcile_settled_outbound_item(store, item);
    }
}
