use super::*;

const STORAGE_KEY: &str = "sidebar.expanded_realms.v1";

pub(in crate::app) fn load(store: &LocalStateStore) -> BTreeSet<String> {
    store
        .load_plain_local_data(STORAGE_KEY)
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default()
}

pub(super) fn save(context: &InksonContext, expanded: &BTreeSet<String>) {
    if let Ok(value) = serde_json::to_string(expanded) {
        context
            .state_store
            .write(|store| store.save_plain_local_data(STORAGE_KEY, value));
    }
}
