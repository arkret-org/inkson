//! Account-scoped display inventory and holder-private navigation order.
mod order;
pub(crate) mod shared;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use glory::{Cage, Scope};
pub(crate) use order::{move_navigation, ordered_entries, reset_navigation};

use super::InksonContext;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NavigationEntry {
    pub id: String,
    pub title: String,
}
#[derive(Clone, Default, PartialEq)]
pub(crate) struct RealmContents {
    pub boards: Vec<NavigationEntry>,
    pub chats: Vec<NavigationEntry>,
    pub chat_current: BTreeMap<String, arkret_sdk::CurrentState>,
}

fn contents_from_current(
    store: &crate::state::LocalStateStore,
    realm: &str,
    account: &crate::config::ActiveAccountContext,
    rows: &[arkret_sdk::CurrentState],
) -> anyhow::Result<RealmContents> {
    use crate::views::kanban::{
        board_space_options_from_projection, space_container_views_from_current,
    };
    let mut spaces = space_container_views_from_current(rows, realm);
    spaces.retain(|space| space.state == arkret_sdk::SpaceState::Active);
    let mut contents = RealmContents {
        boards: board_space_options_from_projection(&spaces)
            .into_iter()
            .map(|board| {
                let id = board.id.to_string();
                let title = if board.title == id {
                    String::new()
                } else {
                    board.title
                };
                NavigationEntry { id, title }
            })
            .collect(),
        ..Default::default()
    };
    for row in rows {
        let arkret_sdk::CurrentState::Value {
            selector: arkret_sdk::CurrentSelector::Strand { strand_id },
            value,
            ..
        } = row
        else {
            continue;
        };
        let strand: arkret_sdk::Strand = serde_json::from_value(value.clone())?;
        anyhow::ensure!(
            strand.realm_id.as_str() == realm && strand.id.as_ref() == Some(strand_id),
            "navigation Strand differs from its current selector"
        );
        if strand.is_active_chat() {
            let id = strand_id.to_string();
            let title = crate::views::metadata::strand_title(
                store,
                &strand,
                &account.authority,
                &account.device_id,
            )
            .unwrap_or_default();
            contents.chat_current.insert(id.clone(), row.clone());
            contents.chats.push(NavigationEntry { id, title });
        }
    }
    Ok(contents)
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
    order_writers: RefCell<std::collections::BTreeSet<String>>,
}
impl RealmNavigation {
    pub(crate) fn new(scope: &Scope) -> Self {
        Self {
            scope: scope.downgrade(),
            entries: RefCell::new(BTreeMap::new()),
            order_writers: RefCell::new(Default::default()),
        }
    }
    pub(crate) fn retire_session(&self) {
        for (_, owner) in std::mem::take(&mut *self.entries.borrow_mut()) {
            owner.scope.dispose();
        }
    }
    pub(crate) fn contents(&self, app: Rc<InksonContext>, realm: String) -> Option<ContentsState> {
        order::flush(app.clone());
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
        let current_rows = RefCell::new(None);
        let snapshots = Rc::new(RefCell::new(
            garth::own_station_results::OwnStationReplica::new(
                arkret_sdk::RealmId::new(realm.clone()).ok()?,
            ),
        ));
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
                && app.state_store.read(|store| {
                    store.active_authority().as_ref() == Some(&account.authority)
                        && !store.account_scope_read_denied(&realm)
                });
            // The selected Realm already has the account owner's admitted inventory.
            // The paginated bootstrap below also serves expanded, unselected Realms.
            let selected = app.selected_realm_id.get() == realm;
            let published = allowed && selected && app.state_store.read(|store| {
                if store.display_cut_generation(&realm).is_none() {
                    return false;
                }
                let Some(view) = store.current_product_view() else { return false };
                let Some(entries) = view.entries_for(&realm) else { return false };
                let revisions: Vec<_> = entries.iter().filter_map(|row| {
                    let arkret_sdk::CurrentState::Value { selector, revision, .. } = row;
                    matches!(selector, arkret_sdk::CurrentSelector::Space { .. }
                        | arkret_sdk::CurrentSelector::SpaceParent { .. }
                        | arkret_sdk::CurrentSelector::Strand { .. })
                        .then(|| (selector.clone(), revision.clone()))
                }).collect();
                if current_rows.borrow().as_ref() != Some(&revisions)
                    || state.data.with_untracked(Option::is_none) {
                    *current_rows.borrow_mut() = Some(revisions);
                    let result = contents_from_current(store, &realm, &account, entries)
                        .map_err(|error| error.to_string());
                    if state.data.get_untracked().as_ref() != Some(&result) {
                        state.data.revise(|data| *data = Some(result));
                    }
                }
                true
            });
            // Once the selected Realm has published its inventory, its next
            // generation belongs to the same owner. Hide rows during the gap.
            if allowed && selected && (published || current_rows.borrow().is_some()) {
                if !published && state.data.with_untracked(Option::is_some) {
                    state.data.revise(|data| *data = None);
                }
                if let Some(previous) = task.borrow_mut().take() { previous.cancel(); }
                seen.borrow_mut().take();
                return;
            }
            current_rows.borrow_mut().take();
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
                                            arkret_wire::event_kind_str::SPACE_CREATE
                                                | arkret_wire::event_kind_str::SPACE_UPDATE
                                                | arkret_wire::event_kind_str::SPACE_ARCHIVE
                                                | arkret_wire::event_kind_str::SPACE_RESTORE
                                                | arkret_wire::event_kind_str::SPACE_TOMBSTONE
                                                | arkret_wire::event_kind_str::STRAND_CREATE
                                                | arkret_wire::event_kind_str::STRAND_UPDATE
                                                | arkret_wire::event_kind_str::STRAND_ARCHIVE
                                                | arkret_wire::event_kind_str::STRAND_RESTORE
                                                | arkret_wire::event_kind_str::STRAND_TRACKS_UPDATE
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
            let snapshots = snapshots.clone();
            let fence = app
                .state_store
                .read(|store| store.realm_list_read_fence(&realm));
            let future = scope.spawn(async move {
                let result =
                    crate::transport::auth::with_authed_sdk_client(&base, credential.clone(), |http| {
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
                let result = match result {
                    Ok((spaces, strands)) => {
                        let classified = async {
                            let index = crate::state::CurrentIndex::open_committed(
                                &account.authority,
                                app.state_store.read(|store| store.current_index_location()),
                                || app.state_store.read(|store| {
                                    anyhow::ensure!(
                                        store.active_authority().as_ref() == Some(&account.authority)
                                            && !store.current_reset_required(),
                                        "navigation current account changed"
                                    );
                                    Ok(store.current_generation())
                                }),
                            ).await?;
                            let ids = strands.iter().map(|strand| strand.strand_id.clone()).collect::<Vec<_>>();
                            let mut current = index.read_navigation_strands(
                                &arkret_sdk::RealmId::new(realm.clone())?, &ids,
                            ).await?;
                            // An expanded but never-selected Realm has no durable
                            // detail baseline yet. Obtain missing mode facts through
                            // the SDK's session-bound own-Station snapshot contract,
                            // rather than guessing from placement or hiding its Chats.
                            let missing = ids.iter().filter(|id| !current.iter().any(|row|
                                matches!(row, arkret_sdk::CurrentState::Value { selector: arkret_sdk::CurrentSelector::Strand { strand_id }, .. } if strand_id == *id))).cloned().collect::<Vec<_>>();
                            if !missing.is_empty() {
                                let realm_id = arkret_sdk::RealmId::new(realm.clone())?;
                                let response = crate::transport::auth::with_authed_sdk_client(
                                    &base, credential, |http| async move {
                                        let bound = crate::transport::own_station_results::client_for_http(&http).await?;
                                        Ok(bound.snapshot_head(&arkret_sdk::StreamRef::Realm{realm_id:realm_id.clone()}).await?)
                                    },
                                ).await.map_err(|error| anyhow::anyhow!(error.display()))?;
                                snapshots.borrow_mut().install_bound_snapshot(&response)?;
                                let replica = snapshots.borrow();
                                let snapshot = replica.snapshot().ok_or_else(|| anyhow::anyhow!("navigation snapshot unavailable"))?;
                                for id in missing {
                                    if let Some(strand) = crate::current_projection::current_strand(&snapshot.current_state_entries, &id)
                                        && strand.id.as_ref() == Some(&id)
                                        && strand.realm_id.as_str() == realm
                                        && let Some(row) = snapshot.current_state_entries.iter().find(|row| matches!(row,
                                            arkret_sdk::CurrentState::Value { selector: arkret_sdk::CurrentSelector::Strand { strand_id }, .. } if strand_id == &id))
                                    {
                                        current.push(row.clone());
                                    }
                                }
                            }
                            let mut chat_current = BTreeMap::new();
                            let mut chats = BTreeMap::new();
                            for row in current {
                                let arkret_sdk::CurrentState::Value { selector: arkret_sdk::CurrentSelector::Strand { strand_id }, value, .. } = &row else { continue };
                                let strand: arkret_sdk::Strand = serde_json::from_value(value.clone())?;
                                if strand.is_active_chat() {
                                    chats.insert(strand_id.to_string(), strand);
                                    chat_current.insert(strand_id.to_string(), row);
                                }
                            }
                            Ok::<_, anyhow::Error>((spaces, strands, chats, chat_current))
                        }.await;
                        classified.map_err(|error| error.to_string())
                    }
                    Err(error) => Err(error.display()),
                };
                if !app.session_matches(generation, &Some(account.clone())) {
                    return;
                }
                let result = result.and_then(
                    |(mut spaces, mut strands, chats, chat_current)| {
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
                            // realm-and-space §3.2: rank-less Boards share the
                            // canonical hexadecimal ID fallback with management.
                            spaces.sort_by_cached_key(|space| (
                                space.rank.clone().unwrap_or_else(|| hex::encode_upper(
                                    space.space_id.as_str().trim_start_matches("ak:space:"))),
                                space.space_id.clone(),
                            ));
                            strands.retain(|strand| strand.state == arkret_sdk::ObjectState::Active
                                && chats.contains_key(strand.strand_id.as_str()));
                            strands.sort_by_cached_key(|row| (
                                chats.get(row.strand_id.as_str()).and_then(|chat| chat.chat_order_key().ok()).unwrap_or_default(), row.strand_id.clone()));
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
                                .unwrap_or_default()
                            };
                            Ok(RealmContents {
                                chat_current,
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
                                        title: chats.get(strand.strand_id.as_str()).and_then(|strand|
                                            crate::views::metadata::strand_title(store, strand, &account.authority, &account.device_id))
                                            .unwrap_or_default(),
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

pub(crate) fn displayed_chats(
    store: &crate::state::LocalStateStore,
    realm: &str,
    current: &BTreeMap<String, arkret_sdk::CurrentState>,
    entries: Vec<NavigationEntry>,
) -> Vec<NavigationEntry> {
    let mut chats = shared::ordered_chats(store, realm, current, entries);
    let default_id = store.realm_default_strand_id(realm);
    for chat in &mut chats {
        chat.title = crate::views::metadata::chat_title(&chat.title, &chat.id, default_id.as_ref());
    }
    chats
}

pub(crate) fn displayed_contents(
    app: &InksonContext,
    realm: &str,
    mut contents: RealmContents,
) -> RealmContents {
    app.locale.get();
    let Some(account) = app.active_account.get() else {
        return RealmContents::default();
    };
    app.state_store.read(|store| {
        if store.active_authority().as_ref() != Some(&account.authority)
            || store.account_scope_read_denied(realm)
        {
            return RealmContents::default();
        }
        let rows = store.realm_current_state_entries(realm);
        let current_title = crate::views::metadata::current_title_lookup(
            store,
            realm,
            &account.authority,
            &account.device_id,
            &rows,
        );
        for entry in contents.boards.iter_mut().chain(contents.chats.iter_mut()) {
            if let Some(title) = current_title(&entry.id) {
                entry.title = title;
            }
        }
        for entry in &mut contents.boards {
            if entry.title.trim().is_empty() {
                entry.title = app.tr("realm.content_board_fallback");
            }
        }
        contents.boards = ordered_entries(
            store,
            realm,
            crate::account_data::NavigationKind::Boards,
            contents.boards,
        );
        contents.chats = displayed_chats(store, realm, &contents.chat_current, contents.chats);
        contents.chats = ordered_entries(
            store,
            realm,
            crate::account_data::NavigationKind::Chats,
            contents.chats,
        );
        contents
    })
}
