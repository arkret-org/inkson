//! Compatibility policy for independently disposable account history.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{ClientLocalState, Record, install_json};
use crate::state::account_items::Change;
use crate::state::{
    MemberHandleCacheEntry, RawOperationRecord, ReadMarkerRecord, StoredNotification,
};

enum Policy {
    Sequence(fn(&Value) -> bool),
    Map(fn(&Value) -> bool),
    Label,
}

fn accepts<T: DeserializeOwned>(value: &Value) -> bool {
    T::deserialize(value).is_ok()
}

// Everything outside this list retains strict account-checkpoint semantics.
// In particular privacy settings, delivery queues, authority and MLS records
// cannot be reconstructed by merely omitting a row.
const HISTORY: &[(&str, Policy)] = &[
    (
        "raw_operations",
        Policy::Sequence(accepts::<RawOperationRecord>),
    ),
    (
        "notification_projection",
        Policy::Sequence(accepts::<StoredNotification>),
    ),
    (
        "member_handle_cache",
        Policy::Map(accepts::<MemberHandleCacheEntry>),
    ),
    (
        "realm_remarks",
        Policy::Map(accepts::<crate::account_data::RealmRemark>),
    ),
    ("read_cursors", Policy::Map(accepts::<ReadMarkerRecord>)),
    ("primary_handle", Policy::Label),
];

pub(super) fn install(
    value: &mut Value,
    path: &[String],
    bytes: &[u8],
    repaired: &mut BTreeSet<&'static str>,
) -> anyhow::Result<()> {
    let Some((field, policy)) = HISTORY.iter().find(|(field, _)| *field == path[0]) else {
        return install_json(value, path, serde_json::from_slice(bytes)?);
    };
    // Older whole-collection records can be read, but must be split before
    // the next incremental edit or removed children could reappear on reopen.
    if path.len() == 1 && !matches!(policy, Policy::Label) {
        repaired.insert(*field);
    }
    if let Ok(row) = serde_json::from_slice::<Value>(bytes) {
        let supported = match (policy, path) {
            (Policy::Map(_), [_]) => row.is_object(),
            (Policy::Sequence(_), [_]) => row.is_array(),
            (Policy::Label, [_]) => row.is_string(),
            (Policy::Map(_), [_, _]) => true,
            (Policy::Sequence(_), [_, index]) => {
                index.len() == 20 && index.bytes().all(|c| c.is_ascii_digit())
            }
            _ => false,
        };
        if supported && install_json(value, path, row).is_ok() {
            return Ok(());
        }
    }
    repaired.insert(*field);
    Ok(())
}

pub(super) fn decode(
    mut value: Value,
    repaired: &mut BTreeSet<&'static str>,
) -> anyhow::Result<ClientLocalState> {
    match ClientLocalState::deserialize(&value) {
        Ok(state) => Ok(state),
        Err(error) => {
            let mut changed = false;
            for (field, policy) in HISTORY {
                let Some(data) = value.get_mut(*field) else {
                    continue;
                };
                let dropped = match policy {
                    Policy::Sequence(accepts) => data.as_array_mut().is_some_and(|rows| {
                        let count = rows.len();
                        rows.retain(accepts);
                        rows.len() != count
                    }),
                    Policy::Map(accepts) => data.as_object_mut().is_some_and(|rows| {
                        let count = rows.len();
                        rows.retain(|_, row| accepts(row));
                        rows.len() != count
                    }),
                    Policy::Label => false,
                };
                if dropped {
                    repaired.insert(*field);
                    changed = true;
                }
            }
            if !changed {
                return Err(error.into());
            }
            Ok(serde_json::from_value(value)?)
        }
    }
}

pub(super) fn repairs(
    state: &ClientLocalState,
    physical: &imbl::OrdMap<Vec<String>, Arc<Record>>,
    repaired: &BTreeSet<&'static str>,
) -> anyhow::Result<Arc<[Change]>> {
    if repaired.is_empty() {
        return Ok(Default::default());
    }
    let mut desired = BTreeMap::new();
    for change in state.durable_changes(&ClientLocalState::default())?.0 {
        if repaired.contains(change.path[0].as_str()) {
            desired.insert(change.path, change.value);
        }
    }
    for (path, record) in physical {
        if repaired.contains(path[0].as_str()) {
            if desired
                .get(path)
                .and_then(Option::as_ref)
                .is_some_and(|bytes| arkret_sdk::canonical::sha256_digest(bytes) == record.digest)
            {
                desired.remove(path);
            } else {
                desired.entry(path.clone()).or_insert(None);
            }
        }
    }
    tracing::warn!(fields = ?repaired, records = desired.len(), "normalized incompatible local history");
    Ok(desired
        .into_iter()
        .map(|(path, value)| Change { path, value })
        .collect())
}
