//! Account-Station-only persistence of personal Board and Chat navigation.
use super::*;
use crate::account_data::{NavigationKind, NavigationMove};

struct Writer(Rc<InksonContext>, String);
impl Drop for Writer {
    fn drop(&mut self) {
        self.0
            .realm_navigation
            .order_writers
            .borrow_mut()
            .remove(&self.1);
    }
}

pub(super) fn flush(app: Rc<InksonContext>) {
    let Some(account) = app.active_account.get_untracked() else {
        return;
    };
    let credential = app.token.get_untracked();
    if credential.is_empty()
        || app
            .state_store
            .read(crate::account_data::pending_navigation_move)
            .is_none()
    {
        return;
    }
    let generation = app.session_generation.get_untracked();
    let key = format!("{}|{generation}", account.authority);
    if !app
        .realm_navigation
        .order_writers
        .borrow_mut()
        .insert(key.clone())
    {
        return;
    }
    let owner = app.clone();
    let guard = Writer(app.clone(), key);
    let _ = owner.spawn(async move {
        let _guard = guard;
        while app.session_matches(generation, &Some(account.clone())) {
            let Some(change) = app.state_store.read(crate::account_data::pending_navigation_move) else { break };
            let result = crate::transport::auth::with_event_submitter(
                account.server_url.as_str(), credential.clone(), |submitter| {
                    let app = app.clone(); let account = account.clone(); let change = change.clone();
                    async move {
                        let bound = crate::transport::own_station_results::client_for_http(submitter.http()).await?;
                        anyhow::ensure!(bound.session()?.account_id() == &account.authority,
                            "navigation preferences belong to another Account Station");
                        crate::transport::account::update_account_data_with_merge(
                            &submitter, arkret_sdk::AccountDataKey::CLIENT_UI_STATE,
                            |snapshot| {
                                anyhow::ensure!(app.session_matches(generation, &Some(account.clone())),
                                    "navigation preference session changed");
                                let mut body = match snapshot.entry.as_ref() {
                                    Some(entry) => crate::account_data::decrypt_account_data_entry(
                                        &account.authority, arkret_sdk::AccountDataKey::CLIENT_UI_STATE, entry)?,
                                    None => serde_json::json!({}),
                                };
                                crate::account_data::apply_client_ui_state_patches(&mut body,
                                    &[crate::account_data::ClientUiStatePatch::Navigation(change.clone())]);
                                crate::account_data::encrypt_account_data_value(
                                    &account.authority, arkret_sdk::AccountDataKey::CLIENT_UI_STATE, &body)
                            },
                        ).await
                    }
                },
            ).await;
            if !app.session_matches(generation, &Some(account.clone())) { break; }
            match result {
                Ok(entry) => {
                    let accepted = crate::account_data::decrypt_account_data_entry(
                        &account.authority, arkret_sdk::AccountDataKey::CLIENT_UI_STATE, &entry);
                    let revision = entry.get("revision").and_then(serde_json::Value::as_u64);
                    match (accepted, revision) {
                        (Ok(body), Some(revision)) => app.state_store.write(|store| {
                            crate::account_data::install_navigation_preferences(store, &body, revision);
                            crate::account_data::acknowledge_navigation_move(store, &change.id);
                        }),
                        _ => { crate::components::toast_warning("realm.navigation_order_pending", vec![]); break; }
                    }
                }
                Err(error) => {
                    tracing::warn!(error = %error.display(), "private navigation order sync pending");
                    // Keep the durable intent and its optimistic overlay. A new
                    // drag or reopened navigation retries it, without an error loop.
                    crate::components::toast_warning("realm.navigation_order_pending", vec![]);
                    break;
                }
            }
        }
    });
}

pub(crate) fn ordered_entries(
    store: &crate::state::LocalStateStore,
    realm: &str,
    kind: NavigationKind,
    mut entries: Vec<NavigationEntry>,
) -> Vec<NavigationEntry> {
    let order = crate::account_data::effective_navigation_order(store, realm, kind);
    entries.sort_by_key(|entry| {
        order
            .iter()
            .position(|id| id == &entry.id)
            .unwrap_or(usize::MAX)
    });
    entries
}

pub(crate) fn move_navigation(
    app: Rc<InksonContext>,
    realm: &str,
    kind: NavigationKind,
    entries: Vec<NavigationEntry>,
    moved: &str,
    target: &str,
    after: bool,
) {
    let change = NavigationMove {
        id: arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms()).to_string(),
        realm: realm.to_owned(),
        kind,
        visible: entries.into_iter().map(|entry| entry.id).collect(),
        moved: moved.to_owned(),
        target: target.to_owned(),
        after,
        reset: false,
    };
    if !change.valid() {
        return;
    }
    app.state_store
        .write(|store| crate::account_data::queue_navigation_move(store, change));
    flush(app);
}

pub(crate) fn reset_navigation(app: Rc<InksonContext>, realm: &str, kind: NavigationKind) {
    let change = NavigationMove {
        id: arkret_sdk::RequestId::new_v7_at(crate::clock::now_unix_ms()).to_string(),
        realm: realm.to_owned(),
        kind,
        visible: vec![],
        moved: String::new(),
        target: String::new(),
        after: false,
        reset: true,
    };
    app.state_store
        .write(|store| crate::account_data::queue_navigation_move(store, change));
    flush(app);
}
