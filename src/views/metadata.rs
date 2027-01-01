//! Personal display of authenticated standard Space and Strand metadata.

use serde_json::Value;

use crate::identity::metadata::open_metadata;
use crate::state::LocalStateStore;

/// Only the Realm's designated chat gets the default label when untitled.
pub(crate) fn chat_title(
    title: &str,
    strand_id: &str,
    default_id: Option<&arkret_sdk::StrandId>,
) -> String {
    if !title.trim().is_empty() {
        title.to_owned()
    } else if default_id.is_some_and(|id| id.as_str() == strand_id) {
        crate::i18n::tr("chat.default_title")
    } else {
        crate::i18n::tr("route.chat")
    }
}

fn metadata_object(entry: &arkret_sdk::CurrentState) -> Option<(&str, &Value)> {
    let arkret_sdk::CurrentState::Value {
        selector, value, ..
    } = entry;
    match selector {
        arkret_sdk::CurrentSelector::Space { space_id } => Some((space_id.as_str(), value)),
        arkret_sdk::CurrentSelector::Strand { strand_id } => Some((strand_id.as_str(), value)),
        _ => None,
    }
}

fn current_metadata(
    store: &LocalStateStore,
    realm: &str,
    id: &str,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    value: &Value,
) -> Option<Value> {
    let envelope = serde_json::from_value(value.get("encrypted_metadata")?.clone()).ok()?;
    let opened = open_metadata(store, realm, id, &envelope, account, device)?;
    if id.starts_with("ak:strand:") {
        let mut strand: arkret_sdk::Strand = serde_json::from_value(value.clone()).ok()?;
        strand.encrypted_metadata = None;
        strand.metadata = Some(serde_json::from_value(opened.clone()).ok()?);
        strand.validate_profile_activation().ok()?;
    }
    Some(opened)
}

pub(crate) fn current_title(
    store: &LocalStateStore,
    realm: &str,
    id: &str,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> Option<String> {
    let entries = store.realm_current_state_entries(realm);
    let mut matches = entries
        .iter()
        .filter_map(metadata_object)
        .filter(|(target, _)| *target == id);
    let value = matches
        .next()
        .filter(|_| matches.next().is_none())
        .map(|(_, value)| value);
    title_from_value(store, realm, id, account, device, value)
}

/// Look up multiple titles within the same account-scoped render.
pub(crate) fn current_title_lookup<'a>(
    store: &'a LocalStateStore,
    realm: &'a str,
    account: &'a arkret_sdk::AccountId,
    device: &'a arkret_sdk::DeviceId,
    entries: &'a [arkret_sdk::CurrentState],
) -> impl Fn(&str) -> Option<String> + 'a {
    let mut values = std::collections::BTreeMap::new();
    for (target, value) in entries.iter().filter_map(metadata_object) {
        values
            .entry(target)
            .and_modify(|found| *found = None)
            .or_insert(Some(value));
    }
    move |id| {
        title_from_value(
            store,
            realm,
            id,
            account,
            device,
            values.get(id).copied().flatten(),
        )
    }
}

fn title_from_value(
    store: &LocalStateStore,
    realm: &str,
    id: &str,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    value: Option<&Value>,
) -> Option<String> {
    value
        .and_then(|value| current_metadata(store, realm, id, account, device, value))
        .and_then(|metadata| {
            metadata
                .get("title")?
                .as_str()
                .filter(|title| !title.trim().is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            id.starts_with("ak:space:")
                .then(|| {
                    crate::mls::history_exchange::cached_list_title(
                        store, realm, id, account, device,
                    )
                })
                .flatten()
        })
}

/// Navigation may read another Realm's durable current without installing it
/// as the selected product view. Decrypt its title from that same typed row.
pub(crate) fn strand_title(
    store: &LocalStateStore,
    strand: &arkret_sdk::Strand,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> Option<String> {
    let metadata = match &strand.encrypted_metadata {
        Some(envelope) => {
            let opened = open_metadata(
                store,
                strand.realm_id.as_str(),
                strand.id.as_ref()?.as_str(),
                envelope,
                account,
                device,
            )?;
            let mut current = strand.clone();
            current.encrypted_metadata = None;
            current.metadata = Some(serde_json::from_value(opened).ok()?);
            current.validate_profile_activation().ok()?;
            current.metadata
        }
        None => strand.metadata.clone(),
    }?;
    metadata.title.filter(|title| !title.trim().is_empty())
}
