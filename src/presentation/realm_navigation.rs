//! Account-scoped display inventory and device-local discussion order.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use glory::{Cage, Scope};

use super::InksonContext;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NavigationEntry {
    pub id: String,
    pub title: String,
}
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct RealmContents {
    pub boards: Vec<NavigationEntry>,
    pub chats: Vec<NavigationEntry>,
}
#[derive(Clone, Copy)]
pub(crate) struct ContentsState {
    pub data: Cage<Option<Result<RealmContents, String>>>,
    pub refresh: Cage<u64>,
}
struct InventoryOwner {
    scope: Scope,
    state: ContentsState,
}
pub(crate) struct RealmNavigation {
    scope: glory::ui::WeakScope,
    entries: RefCell<BTreeMap<String, InventoryOwner>>,
}
impl RealmNavigation {
    pub(crate) fn new(scope: &Scope) -> Self {
        Self {
            scope: scope.downgrade(),
            entries: RefCell::new(BTreeMap::new()),
        }
    }
    pub(crate) fn retire_session(&self) {
        for (_, owner) in std::mem::take(&mut *self.entries.borrow_mut()) {
            owner.scope.dispose();
        }
    }
    pub(crate) fn contents(&self, app: Rc<InksonContext>, realm: String) -> Option<ContentsState> {
        let account = app.active_account.get_untracked()?;
        let generation = app.session_generation.get_untracked();
        let key = format!(
            "{}|{}|{}|{}|{}",
            account.authority,
            account.device_id,
            app.base_url.get_untracked(),
            generation,
            realm
        );
        if let Some(owner) = self.entries.borrow().get(&key) {
            return Some(owner.state);
        }
        let scope = self.scope.upgrade()?.child().ok()?;
        let state = ContentsState {
            data: scope.cage(None),
            refresh: scope.cage(0),
        };
        let seen = Rc::new(RefCell::new(None));
        let task = Rc::new(RefCell::new(None::<glory::core::TaskToken>));
        let weak = scope.downgrade();
        let current_rows = RefCell::new(Vec::<String>::new());
        scope.effect(move || {
            app.state_revision.get();
            let base = app.base_url.get();
            let credential = app.token.get();
            let revision = state.refresh.get();
            let active = app.active_account.get();
            let allowed = app.session_generation.get() == generation
                && active.as_ref().is_some_and(|active| {
                    active.authority == account.authority
                        && active.device_id == account.device_id
                        && active.profile_id == account.profile_id
                })
                && !credential.is_empty()
                && !app
                    .state_store
                    .read(|store| store.account_scope_read_denied(&realm));
            app.state_store.read(|store| {
                if app.selected_realm_id.get_untracked() != realm {
                    return;
                }
                if let Some(view) = store.current_product_view()
                    && let Some(entries) = view.entries_for(&realm)
                {
                    let mut revisions: Vec<_> = entries
                        .iter()
                        .filter_map(|entry| {
                            let arkret_sdk::CurrentState::Value {
                                selector, revision, ..
                            } = entry;
                            matches!(
                                selector,
                                arkret_sdk::CurrentSelector::Space { .. }
                                    | arkret_sdk::CurrentSelector::Strand { .. }
                            )
                            .then(|| serde_json::to_string(&(selector, revision)).ok())
                            .flatten()
                        })
                        .collect();
                    revisions.sort();
                    *current_rows.borrow_mut() = revisions;
                }
            });
            let stamp = app.state_store.read(|store| {
                store.with_unoverlaid_account_fields(|snapshot| {
                    let operations = snapshot
                        .raw_operations
                        .iter()
                        .filter(|row| {
                            let confirmed = row
                                .payload
                                .get("write_state")
                                .and_then(serde_json::Value::as_str)
                                .and_then(crate::components::WriteState::from_local_state)
                                .is_some_and(|state| {
                                    matches!(
                                        state,
                                        crate::components::WriteState::Accepted
                                            | crate::components::WriteState::Synced
                                    )
                                })
                                || row
                                    .payload
                                    .get("producer_proof")
                                    .is_some_and(serde_json::Value::is_object);
                            confirmed
                                && row.realm_id.as_deref() == Some(&realm)
                                && row
                                    .payload
                                    .get("kind")
                                    .and_then(serde_json::Value::as_str)
                                    .is_some_and(|kind| {
                                        matches!(
                                            kind,
                                            "ak.space.create"
                                                | "ak.space.update"
                                                | "ak.space.archive"
                                                | "ak.space.restore"
                                                | "ak.space.tombstone"
                                                | "ak.strand.create"
                                                | "ak.strand.update"
                                                | "ak.strand.archive"
                                                | "ak.strand.restore"
                                                | "ak.strand.tracks.update"
                                        )
                                    })
                        })
                        .map(|row| {
                            (
                                row.operation_id.clone(),
                                row.payload.get("write_state").cloned(),
                            )
                        })
                        .collect::<Vec<_>>();
                    (store.realm_detail_invalidation_revision(&realm), operations)
                })
            });
            let request = (
                base.clone(),
                credential.clone(),
                revision,
                allowed,
                stamp,
                current_rows.borrow().clone(),
            );
            if seen.borrow().as_ref() == Some(&request) {
                return;
            }
            *seen.borrow_mut() = Some(request);
            if let Some(previous) = task.borrow_mut().take() {
                previous.cancel();
            }
            if !allowed {
                state.data.revise(|data| *data = None);
                return;
            }
            let Some(scope) = weak.upgrade() else { return };
            let app = app.clone();
            let realm = realm.clone();
            let account = account.clone();
            let fence = app
                .state_store
                .read(|store| store.realm_list_read_fence(&realm));
            let future = scope.spawn(async move {
                let result =
                    crate::transport::auth::with_authed_sdk_client(&base, credential, |http| {
                        let realm = realm.clone();
                        let fence = fence.clone();
                        async move {
                            futures_util::future::try_join(
                                crate::transport::realm_read::list_realm_spaces_scoped(
                                    &http, &realm, &fence,
                                ),
                                crate::transport::realm_read::list_realm_strands_scoped(
                                    &http, &realm, &fence,
                                ),
                            )
                            .await
                        }
                    })
                    .await;
                if !app.session_matches(generation, &Some(account.clone())) {
                    return;
                }
                let result = result.map_err(|error| error.display()).and_then(
                    |(mut spaces, mut strands)| {
                        app.state_store.read(|store| {
                            store
                                .require_realm_list_read_fence(&realm, Some(&fence))
                                .map_err(|error| error.to_string())?;
                            if store.account_scope_read_denied(&realm) {
                                return Err("Realm access changed".into());
                            }
                            spaces.retain(|space| {
                                space.kind == "board"
                                    && space.state == arkret_sdk::SpaceState::Active
                            });
                            spaces.sort_by(|a, b| {
                                a.rank
                                    .cmp(&b.rank)
                                    .then_with(|| a.space_id.cmp(&b.space_id))
                            });
                            strands
                                .retain(|strand| strand.state == arkret_sdk::ObjectState::Active);
                            strands.sort_by(|a, b| {
                                a.created_at
                                    .cmp(&b.created_at)
                                    .then_with(|| a.strand_id.cmp(&b.strand_id))
                            });
                            let title = |id: &str, fallback: Option<String>| {
                                crate::views::metadata::current_title(
                                    store,
                                    &realm,
                                    id,
                                    &account.authority,
                                    &account.device_id,
                                )
                                .or(fallback)
                                .filter(|title| !title.trim().is_empty())
                                .unwrap_or_else(|| crate::views::helpers::short_protocol_id(id))
                            };
                            Ok(RealmContents {
                                boards: spaces
                                    .into_iter()
                                    .map(|space| NavigationEntry {
                                        title: title(space.space_id.as_str(), space.title),
                                        id: space.space_id.to_string(),
                                    })
                                    .collect(),
                                chats: strands
                                    .into_iter()
                                    .map(|strand| NavigationEntry {
                                        title: title(strand.strand_id.as_str(), strand.title),
                                        id: strand.strand_id.to_string(),
                                    })
                                    .collect(),
                            })
                        })
                    },
                );
                state.data.revise(|data| *data = Some(result));
            });
            if let Ok(next) = future {
                *task.borrow_mut() = Some(next);
            }
        });
        self.entries
            .borrow_mut()
            .insert(key, InventoryOwner { scope, state });
        Some(state)
    }
}

pub(crate) fn displayed_contents(
    app: &InksonContext,
    realm: &str,
    mut contents: RealmContents,
) -> RealmContents {
    let Some(account) = app.active_account.get() else {
        return RealmContents::default();
    };
    app.state_store.read(|store| {
        if store.active_authority().as_ref() != Some(&account.authority)
            || store.account_scope_read_denied(realm)
        {
            return RealmContents::default();
        }
        for entry in contents.boards.iter_mut().chain(contents.chats.iter_mut()) {
            if let Some(title) = crate::views::metadata::current_title(
                store,
                realm,
                &entry.id,
                &account.authority,
                &account.device_id,
            ) {
                entry.title = title;
            }
        }
        contents.chats = ordered_chats(store, realm, contents.chats);
        contents
    })
}

fn chat_order_key(realm: &str) -> String {
    format!("realm_chat_order:{realm}")
}

pub(crate) fn ordered_chats(
    store: &crate::state::LocalStateStore,
    realm: &str,
    mut chats: Vec<NavigationEntry>,
) -> Vec<NavigationEntry> {
    let order: Vec<String> = store
        .load_plain_local_data(&chat_order_key(realm))
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default();
    chats.sort_by_key(|chat| {
        order
            .iter()
            .position(|id| id == &chat.id)
            .unwrap_or(usize::MAX)
    });
    chats
}
pub(crate) fn move_chat(
    app: &InksonContext,
    realm: &str,
    entries: Vec<NavigationEntry>,
    moved: &str,
    target: &str,
    after: bool,
) {
    let mut ids: Vec<_> = entries.into_iter().map(|entry| entry.id).collect();
    if moved == target || !ids.iter().any(|id| id == moved) || !ids.iter().any(|id| id == target) {
        return;
    }
    ids.retain(|id| id != moved);
    let Some(index) = ids.iter().position(|id| id == target) else {
        return;
    };
    ids.insert(index + usize::from(after), moved.to_owned());
    if let Ok(value) = serde_json::to_string(&ids) {
        app.state_store
            .write(|store| store.save_plain_local_data(chat_order_key(realm), value));
    }
}
