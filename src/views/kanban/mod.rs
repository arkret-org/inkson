use card_detail_surface::{CardTrackEditContext, SuspendedTrackEdit};
mod drag_drop_controller;
mod drag_surface;
use drag_drop_controller::*;
mod realm_loading;
mod surface;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use glory::{Cage, Scope};
use serde_json::{Map, Value, json};
use surface::board_surface;

use crate::presentation::{InksonContext, SharedStateStore, View};
use crate::rank::rank_for_drop;
use crate::routes::Route;
use crate::state::LocalStateStore;
use crate::transport::auth::{with_authed_api, with_authed_sdk_client};
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;
mod pool;
pub use pool::KanbanStatePool;
mod card_detail_surface;
mod controller;
mod due_calendar;
mod editors;
mod effects;
mod model;
mod projection_reads;
use controller::{
    BoardNotice, BoardStatus, KanbanCommand, KanbanController, new_kanban_controller,
};
use due_calendar::*;
use model::*;
pub(crate) use model::{
    board_space_options_from_projection, space_container_views_from_current, strand_views_from_ops,
};
#[cfg(test)]
pub(crate) fn decrypt_rsvp_original_for_test(
    store: &LocalStateStore,
    realm: &str,
    identity: (&arkret_sdk::AccountId, &arkret_sdk::DeviceId),
    strand: &arkret_sdk::StrandId,
    cell: &crate::state::projection_views::RsvpCellProjectionView,
    winner: &crate::state::projection_views::RsvpWinnerProjectionView,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
) -> Option<arkret_sdk::RsvpResponse> {
    let ctx = model::mls_decrypt_ctx_if_ready(store, realm, identity.0, identity.1.as_str())?;
    model::decrypt_rsvp_winner_with_secure_store(&ctx, strand.as_str(), cell, winner, secure)
}

mod assignment;
mod board_select;
mod card_detail;
mod card_patch;
mod members;
mod mls_encrypt;
mod plaintext_guard;
pub(crate) mod search;
use assignment::*;
use board_select::*;
use card_detail::*;
use card_detail_surface::{CardDetailContext, card_detail};
#[cfg(test)]
use card_detail_surface::{content_edit_scope_for_tab, suspend_track_edit};
use card_patch::*;
use editors::*;
use members::*;
use mls_encrypt::*;
use plaintext_guard::*;
#[cfg(test)]
mod tests;
/// Holder-local queue key for one Strand's placement on one Board.
///
/// A Strand can sit on several Boards with independent placements, so the Board
/// id is part of the key. This addresses the local optimistic queue only; it is
/// never sent and never derived from.
pub(crate) fn strand_position_queue_key(board_space_id: &str, strand_id: &str) -> String {
    format!("{board_space_id}#{strand_id}")
}

/// Placement the author observed before writing, copied into the payload's own
/// `expected_position` compare-and-swap guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StrandPositionExpectation {
    /// The Strand is not yet placed on the target Board.
    Initial,
    /// The Strand currently sits at `(list_space_id, rank)` on that Board.
    At { list_space_id: String, rank: String },
}

/// Placement this write asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StrandPositionEffect {
    Clear,
    SetPosition { list_space_id: String, rank: String },
}

#[cfg(test)]
pub(crate) use crate::state::projection::kanban_ops::kanban_operations_from_events;

async fn markdown_editor_upload_via_api(
    base_url: &str,
    token: String,
    realm_id: &str,
    allow_image_upload: bool,
    request: &Value,
) -> Result<(String, Option<String>), String> {
    use base64::Engine as _;
    if !allow_image_upload {
        return Err("image upload is unavailable for this encrypted scope".to_owned());
    }
    let content_base64 = request
        .get("content_base64")
        .and_then(Value::as_str)
        .ok_or_else(|| "upload request missing content_base64".to_owned())?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(content_base64)
        .map_err(|error| format!("invalid base64 content: {error}"))?;
    if bytes.is_empty() {
        return Err("upload request carries no bytes".to_owned());
    }
    let media_type = request
        .get("media_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|media_type| !media_type.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let filename = request
        .get("filename")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|filename| !filename.is_empty())
        .map(ToOwned::to_owned);
    let realm_id = realm_id.trim();
    let realm_id = (!realm_id.is_empty()).then(|| realm_id.to_owned());
    let outcome = crate::transport::auth::with_endpoint_clients(
        base_url,
        token,
        None,
        move |clients| async move {
            clients
                .blob()
                .upload_bytes_scoped(bytes, &media_type, realm_id.as_deref(), filename.as_deref())
                .await
        },
    )
    .await
    .map_err(|error| error.display())?;
    Ok((outcome.blob_ref.to_string(), outcome.media_type))
}

fn spawn_write(app: Rc<InksonContext>, future: impl std::future::Future<Output = ()> + 'static) {
    let Some(scope) = app.state_scope() else {
        return;
    };
    let key = format!("kanban-{}", crate::operation::uuid_v7());
    let complete = app.clone();
    let task_key = key.clone();
    if let Ok(task) = scope.owner().spawn(async move {
        future.await;
        complete.kanban_state.finish(&task_key);
    }) {
        app.kanban_state.track(key, task);
    }
}
#[derive(Clone, Copy)]
struct BoardReads {
    operations:
        glory::Bond<crate::state::account_items::Shared<Vec<crate::state::RawOperationRecord>>>,
    aliases: glory::Bond<Rc<BTreeMap<String, String>>>,
    entries: glory::Bond<Rc<Vec<arkret_wire::CurrentState>>>,
    pending: glory::Bond<Vec<PendingBoardCreate>>,
}

impl BoardReads {
    fn new(scope: &Scope, app: &Rc<InksonContext>, realm: &str) -> Self {
        // IDs may still be holder-local and receipts may supply aliases.
        // Share the immutable account log; filter only Realm-specific readers.
        let operations = scope.bond({
            let app = app.clone();
            move || {
                let _ = app.state_revision.get();
                let _ = app.active_account.get();
                app.state_store.read(|store| {
                    store.with_unoverlaid_account_fields(|state| state.raw_operations.clone())
                })
            }
        });
        let aliases = scope.bond(move || Rc::new(event_derived_target_aliases(&operations.get())));
        let entries = scope.bond({
            let app = app.clone();
            let realm = realm.to_owned();
            move || {
                let _ = app.state_revision.get();
                let _ = app.realm_live_epoch.get();
                let _ = app.active_account.get();
                app.state_store
                    .read(|store| Rc::new(store.realm_current_state_entries(&realm)))
            }
        });
        let pending = scope.bond({
            let realm = realm.to_owned();
            move || pending_board_creates_from_ops(&operations.get(), &realm)
        });
        Self {
            operations,
            aliases,
            entries,
            pending,
        }
    }
}

#[derive(Clone)]
struct Board {
    reads: BoardReads,
    assignees: glory::Bond<Rc<BTreeMap<arkret_sdk::ActorId, String>>>,
    app: Rc<InksonContext>,
    controller: KanbanController,
    realm: String,
    local_realm: String,
    projection_realm: String,
    principal: arkret_sdk::DidCoreId,
    authority: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    columns: glory::Bond<Vec<KanbanColumn>>,
    cleared_cards: glory::Bond<Vec<(String, String)>>,
    pre_join_titles: glory::Bond<Rc<BTreeSet<String>>>,
    security: glory::Bond<Option<bool>>,
    ready: glory::Bond<bool>,
    create_ready: glory::Bond<bool>,
    synthesis: glory::Bond<Vec<CardSynthesisTrackEntry>>,
    page: Cage<usize>,
    receipts: controller::CardReceiptFeedback,
}
pub(crate) fn pending_board_title(store: &LocalStateStore, realm: &str) -> Option<String> {
    store.with_unoverlaid_account_fields(|state| {
        pending_board_creates_from_ops(&state.raw_operations, realm)
            .last()
            .map(|item| item.title.clone())
    })
}

#[allow(clippy::too_many_arguments)]
fn presented_columns(
    raw_operations: &[crate::state::RawOperationRecord],
    fallback_containers: &[crate::state::projection_views::SpaceContainerProjectionView],
    fallback_strands: &[crate::state::projection_views::StrandProjectionView],
    board_id: &str,
    realm: &str,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    actor: &str,
    entries: &[arkret_wire::CurrentState],
    inventory: Option<&KanbanCurrentInventory>,
) -> (Vec<KanbanColumn>, BTreeSet<String>) {
    let (mut cols, ..) = project_board_with_current_inventory_for_actor(
        raw_operations,
        fallback_containers,
        fallback_strands,
        board_id,
        realm,
        decrypt_ctx,
        actor,
        entries,
        inventory,
    );
    let unreadable = install_current_card_sources(
        &mut cols,
        entries,
        inventory.map_or(fallback_strands, |current| &current.strands),
        raw_operations,
        decrypt_ctx,
        actor,
    );
    let cols = overlay_pending_card_updates(cols, raw_operations, entries, decrypt_ctx);
    let mut cols =
        overlay_local_card_assignment_records_at_current(cols, raw_operations, inventory.is_some());
    let hidden = inventory
        .map(|current| {
            hide_unreadable_pre_join_cards(
                &mut cols,
                &unreadable,
                &current.pre_join_titles,
                current.since_join_floor,
            )
        })
        .unwrap_or_default();
    (cols, hidden)
}

pub fn page(scope: &Scope, app: Rc<InksonContext>, route: Route) -> View {
    let Some(account) = app.active_account.get_untracked() else {
        return empty();
    };
    let realm = match &route {
        Route::RealmAdminSection { realm_id, .. }
        | Route::KanbanRealm { realm_id }
        | Route::KanbanBoard { realm_id, .. }
        | Route::KanbanTask { realm_id, .. }
        | Route::KanbanBoardTask { realm_id, .. } => realm_id.clone(),
        _ => app.selected_realm_id.get_untracked(),
    };
    let projection = crate::models::projection_realm_id_for_known_node(
        &app.realm_tree_nodes.get_untracked(),
        &realm,
    )
    .unwrap_or_else(|| realm.clone());
    let local_realm = local_projection_realm_id(&realm, &projection);
    let typed = match arkret_sdk::RealmId::new(local_realm.clone()) {
        Ok(realm) => realm,
        Err(_) => return realm_loading::surface(scope, app, local_realm.trim().is_empty()),
    };
    let fallback = kanban_seed_fallback_allowed();
    let seed = if fallback { seed_columns() } else { Vec::new() };
    let reads = BoardReads::new(scope, &app, &local_realm);
    let initial = (
        overlay_local_board_space_options(
            initial_board_space_options(fallback),
            &reads.operations.get_untracked(),
            &local_realm,
            &reads.entries.get_untracked(),
        ),
        !reads.pending.get_untracked().is_empty(),
    );
    let board_id = route_board_id(&route).or_else(|| {
        if initial.1 {
            None
        } else {
            initial.0.first().map(|option| option.id.clone())
        }
    });
    let target = pool::KanbanTarget {
        authority: account.authority.clone(),
        device: account.device_id.clone(),
        realm: typed.clone(),
        board: board_id.clone(),
    };
    let Some(controller) = app.kanban_state.board(target, |owner| {
        new_kanban_controller(owner, &route, initial.0, board_id)
    }) else {
        return empty();
    };
    if matches!(route, Route::KanbanRealm { .. }) {
        if initial.1 && controller.selected_board.get_untracked().is_some() {
            controller
                .selected_board
                .revise(|selected| *selected = None);
        }
        app.on_navigation_panel(
            scope,
            route.clone(),
            crate::presentation::NavigationPanel::Create,
            move || {
                controller
                    .board_popover
                    .revise(|value| *value = BoardToolbarPopover::CreateBoard);
            },
        );
    }
    if matches!(route, Route::KanbanBoard { .. }) {
        app.on_navigation_panel(
            scope,
            route.clone(),
            crate::presentation::NavigationPanel::BoardArchive,
            move || {
                controller
                    .board_popover
                    .revise(|value| *value = BoardToolbarPopover::ArchivedItems);
            },
        );
    }
    let inventory = {
        let app = app.clone();
        let realm = local_realm.clone();
        let selected = controller.selected_board;
        scope.bond(move || {
            let _ = app.state_revision.get();
            let _ = app.realm_live_epoch.get();
            let active = app.active_account.get();
            let board = selected.get();
            app.state_store.read(|store| {
                if active.as_ref().is_none_or(|account| {
                    store.active_authority().as_ref() != Some(&account.authority)
                }) {
                    return Err("active Account does not own this Board view".into());
                }
                if store.current_product_view_stamp(&realm).is_none() {
                    return Ok(None);
                }
                let Some(view) = store.current_product_view() else {
                    return Ok(None);
                };
                if view.realm_id != realm {
                    return Ok(None);
                }
                kanban_inventory_from_current(&view, board.as_ref())
                    .map_err(|error| error.to_string())
            })
        })
    };
    let pre_join_titles = scope.bond(move || {
        inventory
            .get()
            .ok()
            .flatten()
            .map(|inventory| inventory.pre_join_titles)
            .unwrap_or_default()
    });
    let presentation = {
        let selected_board = controller.selected_board;
        let lifecycle_container_projection = controller.lifecycle_container_projection;
        let lifecycle_strand_projection = controller.lifecycle_strand_projection;
        let current_inventory = inventory;
        let seed_realm_id = local_realm.clone();
        let decrypt_realm_id = realm.clone();
        let decrypt_authority = account.authority.clone();
        let decrypt_device = account.device_id.to_string();
        let self_actor_id = account.principal_id().to_string();
        let seed_columns = seed;
        let app = app.clone();
        scope.bond(move || {
            let _ = app.state_revision.get();
            let _ = app.realm_live_epoch.get();
            let active = app.active_account.get();
            let inventory = current_inventory.get();
            let raw_operations = reads.operations.get();
            let entries = reads.entries.get();
            app.state_store.read(|decrypt_store| {
                let Some(board_id) = selected_board.get() else {
                    // An unconfirmed draft has no Space id. The Realm inventory
                    // may still contain lists belonging to a different Board.
                    return Default::default();
                };
                let board_id = board_id.to_string();

                if active.as_ref().is_none_or(|active| {
                    decrypt_store.active_authority().as_ref() != Some(&active.authority)
                }) {
                    return Default::default();
                }
                if decrypt_store.account_scope_read_denied(&seed_realm_id) {
                    return Default::default();
                }
                let Ok(inventory) = inventory.as_ref() else {
                    return Default::default();
                };
                let complete_current = inventory.is_some();
                let (fallback_containers, fallback_strands) = if complete_current {
                    (Vec::new(), Vec::new())
                } else {
                    (
                        lifecycle_container_projection.get(),
                        lifecycle_strand_projection.get(),
                    )
                };
                let decrypt_ctx = mls_decrypt_ctx_if_ready(
                    decrypt_store,
                    &decrypt_realm_id,
                    &decrypt_authority,
                    &decrypt_device,
                );
                if !complete_current && raw_operations.is_empty() && !seed_columns.is_empty() {
                    // Demo / seed-fallback columns: layer local optimistic ops on top.
                    let cols = overlay_local_card_create_records(
                        seed_columns.clone(),
                        &raw_operations,
                        &board_id,
                    );
                    let cols = overlay_local_card_update_records(
                        cols,
                        &raw_operations,
                        decrypt_ctx.as_ref(),
                    );
                    return (
                        overlay_local_card_assignment_records(cols, &raw_operations),
                        BTreeSet::new(),
                    );
                }
                presented_columns(
                    &raw_operations,
                    &fallback_containers,
                    &fallback_strands,
                    &board_id,
                    &seed_realm_id,
                    decrypt_ctx.as_ref(),
                    &self_actor_id,
                    &entries,
                    inventory.as_ref(),
                )
            })
        })
    };
    let columns = scope.bond(move || presentation.with(|(columns, _)| columns.clone()));
    let hidden_cards = scope.bond(move || presentation.with(|(_, hidden)| hidden.clone()));
    {
        let app = app.clone();
        let realm = local_realm.clone();
        scope.effect(move || {
            let hidden = hidden_cards.get();
            if hidden.is_empty() {
                return;
            }
            if controller
                .selected_card
                .get()
                .is_some_and(|card| hidden.contains(&card.id))
            {
                controller.selected_card.revise(|selected| *selected = None);
                controller
                    .editing_card_detail
                    .revise(|editing| *editing = false);
                controller
                    .card_detail_actions_open
                    .revise(|open| *open = false);
            }
            let route = app.route.get();
            if route.realm_id() == Some(realm.as_str())
                && route_card_strand_id(&route).is_some_and(|id| hidden.contains(&id))
            {
                app.replace_route(kanban_card_detail_board_route(
                    &realm,
                    controller.selected_board.get_untracked().as_ref(),
                ));
            }
        });
    }
    let security = {
        let app = app.clone();
        let realm = realm.clone();
        let projection = projection.clone();
        scope.bond(move || {
            let _ = app.state_revision.get();
            app.state_store.read(|store| {
                let state = store.load();
                let current = store.current_product_view();
                let scope = if projection.is_empty() {
                    &realm
                } else {
                    &projection
                };
                crate::views::helpers::scope_mls_activation(
                    &state.realm_tree_projections,
                    current.as_ref(),
                    scope,
                )
                .or_else(|| {
                    crate::views::helpers::scope_mls_activation(
                        &state.realm_tree_projections,
                        current.as_ref(),
                        &realm,
                    )
                })
            })
        })
    };
    let creation_scope = arkret_sdk::ScopeRef::Realm { realm_id: typed };
    let send = crate::views::secure_send::scope_send_probe(
        scope,
        app.clone(),
        glory::Vary::from(Some(creation_scope.clone())),
        glory::Vary::from(account.device_id.clone()),
    );
    let ready = {
        let app = app.clone();
        let realm = realm.clone();
        scope.bond(move || {
            let _ = app.state_revision.get();
            send.get().accepts_submission_intent()
                && app.state_store.read(|store| {
                    store.station_realm_digest_suite(&realm).is_some()
                        && !store.realm_detail_invalidated(&realm)
                        && store.realm_allows_spaces(&realm)
                })
        })
    };
    let synthesis = {
        let app = app.clone();
        let realm = realm.clone();
        let projection_realm = projection.clone();
        let authority = account.authority.clone();
        let device = account.device_id.to_string();
        scope.bond(move || {
            let _ = app.state_revision.get();
            let _ = app.realm_live_epoch.get();
            let want = controller.card_detail_tab.get() == CardDetailContentTab::Synthesis
                || controller.editing_card_detail.get()
                    && controller.card_edit_scope.get() == CardEditScope::Synthesis;
            let Some(card) = controller.selected_card.get() else {
                return Vec::new();
            };
            if !want {
                return Vec::new();
            }
            app.state_store.read(|store| {
                let snapshot = store.load();
                let projection = snapshot.realm_tree_projections.get(&realm);
                let realm_context =
                    member_roster_realm_context(&realm, &projection_realm, projection);
                let rows = realm_member_roster(projection);
                let author = CardAuthorDisplayContext {
                    realm_id: &realm_context,
                    member_rows: &rows,
                };
                let decrypt = mls_decrypt_ctx_if_ready(store, &realm, &authority, &device);
                card_synthesis_track_entries_with_author_context_and_decrypt(
                    &card,
                    &snapshot.raw_operations,
                    store,
                    Some(author),
                    decrypt.as_ref(),
                )
            })
        })
    };
    // Board creation immediately submits a Space and changes the route.
    // Keep the draft until the content-root reader sees the same encrypted
    // group as the durable probe, including after a same-generation refresh.
    let create_ready = {
        let app = app.clone();
        scope.bond(move || {
            let _ = app.state_revision.get();
            let _ = app.realm_live_epoch.get();
            ready.get()
                && send.get().gate.as_ref().is_some_and(|gate| {
                    app.state_store
                        .read(|store| gate.content_view_ready(store, &creation_scope))
                })
        })
    };
    let assignees = scope.bond({
        let app = app.clone();
        let realm = local_realm.clone();
        move || {
            let _ = app.state_revision.get();
            let _ = app.realm_live_epoch.get();
            let _ = app.locale.get();
            let actors = columns.with(|columns| {
                columns
                    .iter()
                    .flat_map(|column| &column.cards)
                    .flat_map(card_assigned_actor_ids)
                    .collect::<BTreeSet<_>>()
            });
            app.state_store
                .read(|store| Rc::new(board_assignee_labels(store, &realm, actors)))
        }
    });
    let board = Board {
        reads,
        assignees,
        app: app.clone(),
        controller,
        realm: realm.clone(),
        local_realm: local_realm.clone(),
        projection_realm: projection.clone(),
        principal: account.principal_id().clone(),
        authority: account.authority.clone(),
        device: account.device_id.clone(),
        columns,
        cleared_cards: scope.bond(move || {
            inventory
                .get()
                .ok()
                .flatten()
                .map(|v| v.cleared_cards)
                .unwrap_or_default()
        }),
        pre_join_titles,
        security,
        ready,
        create_ready,
        synthesis,
        page: scope.cage(0),
        receipts: controller::CardReceiptFeedback::new(scope, app.clone()),
    };
    let managing_boards =
        matches!(&route, Route::RealmAdminSection { section, .. } if section == "boards");
    effects::mount_effects(
        scope,
        reads,
        app.clone(),
        controller,
        columns,
        inventory,
        route,
        local_realm,
        app.base_url.get_untracked(),
        app.token,
        realm,
        projection,
        app.sync_cursor,
        app.realm_live_epoch,
    );
    if managing_boards {
        let complete = scope.bond(move || inventory.get().is_ok_and(|value| value.is_some()));
        return surface::board_management(scope, board, complete);
    }
    let demand = {
        let selected = controller.selected_card;
        let page = board.page;
        scope.bond(move || {
            let selected = selected
                .get()
                .filter(|card| !hidden_cards.get().contains(&card.id));
            card_current_page(&columns.get(), page.get(), selected.as_ref())
        })
    };
    {
        let app = app.clone();
        let realm = board.local_realm.clone();
        let authority = board.authority.clone();
        scope.effect(move || {
            let (strands, _) = demand.get();
            let spaces = kanban_space_current_selectors(
                controller.selected_board.get().as_ref(),
                &columns.get(),
            );
            app.state_store.read(|store| {
                store.set_product_current_demand(&authority, &realm, Some(strands), spaces)
            });
        });
    }
    {
        let app = app.clone();
        let realm = board.local_realm.clone();
        let authority = board.authority.clone();
        let _ = scope.on_cleanup(move || {
            app.state_store.read(|store| {
                store.set_product_current_demand(&authority, &realm, None, Vec::new())
            })
        });
    }
    board_surface(scope, board)
}
#[allow(unused_variables)]
impl Board {
    // Space.rank is public structure, not an encrypted message/body. Its
    // intent needs the current account and Realm route, while signed admission
    // independently checks the target Space's write permission and lifecycle.
    fn structural_rank_ready(&self) -> bool {
        self.controller.command_queue.is_alive()
            && self
                .app
                .active_account
                .get_untracked()
                .as_ref()
                .is_some_and(|account| {
                    account.authority == self.authority && account.device_id == self.device
                })
            && self.app.state_store.read(|store| {
                !store.current_reset_required()
                    && !store.account_scope_read_denied(&self.local_realm)
                    && store.station_realm_digest_suite(&self.realm).is_some()
                    && store.realm_allows_spaces(&self.realm)
            })
    }

    fn next_board_rank(&self) -> anyhow::Result<String> {
        let options = self.controller.board_space_options.get_untracked();
        let pending = self.app.state_store.read(|store| {
            pending_board_creates_from_ops(&store.load().raw_operations, &self.local_realm)
        });
        board_append_rank(&options, &pending)
    }

    fn move_board(&self, moved: &arkret_sdk::SpaceId, target: &arkret_sdk::SpaceId, after: bool) {
        if self
            .app
            .active_account
            .get_untracked()
            .as_ref()
            .is_none_or(|account| {
                account.authority != self.authority || account.device_id != self.device
            })
            || !self.controller.command_queue.is_alive()
        {
            return;
        }
        let options = self.controller.board_space_options.get_untracked();
        crate::presentation::realm_navigation::move_navigation(
            self.app.clone(),
            &self.local_realm,
            crate::account_data::NavigationKind::Boards,
            options
                .iter()
                .map(
                    |option| crate::presentation::realm_navigation::NavigationEntry {
                        id: option.id.to_string(),
                        title: option.title.clone(),
                    },
                )
                .collect(),
            moved.as_str(),
            target.as_str(),
            after,
        );
    }

    fn move_board_default(
        &self,
        moved: &arkret_sdk::SpaceId,
        target: &arkret_sdk::SpaceId,
        after: bool,
    ) {
        let options = self.controller.board_space_options.get_untracked();
        self.set_space_rank(
            moved.as_str(),
            board_drop_rank(&options, moved, target, after),
        );
    }

    fn move_column(&self, moved: &str, before: Option<&str>) {
        let columns = self.columns.get_untracked();
        self.set_space_rank(moved, column_drop_rank(&columns, moved, before));
    }

    fn set_space_rank(&self, moved: &str, rank: anyhow::Result<Option<String>>) {
        if !self.structural_rank_ready() {
            return;
        }
        let result = (|| -> anyhow::Result<_> {
            let Some(rank) = rank? else {
                return Ok(None);
            };
            let expected_commit_id = self
                .app
                .state_store
                .read(|store| current_space_commit_id_in_store(store, &self.realm, moved))
                .ok_or_else(|| anyhow::anyhow!("Space current revision is unavailable"))?;
            let patch = serde_json::json!({"rank": {"$op": "set", "value": rank}});
            Ok(Some(
                crate::operation::ak_ops::space_update_patch(
                    &self.realm,
                    self.principal.as_ref(),
                    moved,
                    patch,
                    expected_commit_id,
                )?
                .build_sdk_event("inkson")?,
            ))
        })();
        match result {
            Ok(Some(event)) => {
                submit_kanban_operation_event(
                    self.app.clone(),
                    self.app.base_url.get_untracked(),
                    self.app.token,
                    self.realm.clone(),
                    event,
                    self.security.get_untracked(),
                    self.app.state_store.clone(),
                    self.controller.board_status,
                );
                let revision = self.app.state_store.revision();
                self.app.state_revision.revise(|value| *value = revision);
            }
            Ok(None) => {}
            Err(error) => self
                .controller
                .board_status
                .revise(|value| *value = error.to_string()),
        }
    }

    fn submit_board_create(
        &self,
        operation: crate::operation::LocalOperation,
        security: Option<bool>,
    ) {
        // Publish the draft before replacing the route. A remounted Realm root
        // must already see it when deciding whether to select an existing Board.
        self.controller.awaiting_board_ops.revise(|ids| {
            ids.insert(operation.local_operation_id().to_string());
        });
        submit_kanban_operation_event(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.realm.clone(),
            operation,
            security,
            self.app.state_store.clone(),
            self.controller.board_status,
        );
    }

    fn retry_board(&self, operation_id: crate::operation::LocalOperationId) {
        if !self.controller.command_queue.is_alive() || !self.create_ready.get_untracked() {
            return;
        }
        let Some(account) = self.app.active_account.get_untracked() else {
            return;
        };
        let route = self.app.route.get_untracked();
        if account.authority != self.authority
            || self.app.device_id.get_untracked() != self.device.to_string()
            || route.to_view() != crate::views::AppView::Kanban
            || route
                .realm_id()
                .map(str::to_owned)
                .unwrap_or_else(|| self.app.selected_realm_id.get_untracked())
                != self.realm
        {
            return;
        }
        let pending = self.app.state_store.read(|store| {
            pending_board_creates_from_ops(&store.load().raw_operations, &self.local_realm)
                .into_iter()
                .find(|pending| pending.operation_id == operation_id)
        });
        let Some(pending) = pending.filter(PendingBoardCreate::is_retryable) else {
            return;
        };
        let rank = match pending
            .rank
            .map(Ok)
            .unwrap_or_else(|| self.next_board_rank())
        {
            Ok(rank) => rank,
            Err(error) => {
                self.controller
                    .board_status
                    .revise(|value| *value = error.to_string());
                return;
            }
        };
        let operation = crate::operation::ak_ops::space_create(
            &self.realm,
            self.principal.as_ref(),
            "board",
            &pending.title,
            None,
            Some(&rank),
        )
        .and_then(|builder| builder.build_sdk_event("inkson"))
        .map(|operation| operation.with_local_operation_id(operation_id));
        match operation {
            Ok(operation) => {
                let security = self.security.get_untracked();
                if let Some(reason) = kanban_plaintext_block_reason(security, &operation) {
                    self.controller.board_status.revise(|value| *value = reason);
                    return;
                }
                self.submit_board_create(operation, security);
                self.controller
                    .board_status
                    .revise(|value| *value = "Retrying Board creation".into());
                self.controller
                    .board_popover
                    .revise(|value| *value = BoardToolbarPopover::None);
            }
            Err(error) => self
                .controller
                .board_status
                .revise(|value| *value = format!("cannot retry Board creation: {error:#}")),
        }
    }
    fn create_board(&self) {
        let app = self.app.clone();
        let controller = self.controller;
        let state_store = app.state_store.clone();
        let principal_id = self.principal.to_string();
        let device_id = self.device.to_string();
        let selected_realm_id = self.realm.clone();
        let projection_realm_id = self.projection_realm.clone();
        let local_realm_id = self.local_realm.clone();
        let board_route_realm_id = card_detail_route_realm_id(&self.realm);
        let selected_scope_security_encrypted = self.security.get_untracked();
        let card_write_ready = self.create_ready.get_untracked();
        let columns = self.columns;
        let board_space_options = controller.board_space_options;
        let selected_board = controller.selected_board;
        let lifecycle_container_projection = controller.lifecycle_container_projection;
        let lifecycle_strand_projection = controller.lifecycle_strand_projection;
        let new_board_title = controller.new_board_title;
        let new_column_title = controller.new_column_title;
        let new_card_title = controller.new_card_title;
        let adding_card_to = controller.adding_card_to;
        let selected_card = controller.selected_card;
        let board_popover = controller.board_popover;
        let archive_board_confirm_open = controller.archive_board_confirm_open;
        let list_archive_confirm = controller.list_archive_confirm;
        let editing_card_detail = controller.editing_card_detail;
        let card_edit_scope = controller.card_edit_scope;
        let card_detail_sidebar_visible = controller.card_detail_sidebar_visible;
        let card_detail_actions_open = controller.card_detail_actions_open;
        let card_detail_tab = controller.card_detail_tab;
        let card_detail_discussion_mounted_for = controller.card_detail_discussion_mounted_for;
        let card_detail_sidebar_tab = controller.card_detail_sidebar_tab;
        let card_detail_docked = controller.card_detail_docked;
        let card_detail_dock_width = controller.card_detail_dock_width;
        let card_detail_resizing = controller.card_detail_resizing;
        let card_detail_resize_start_x = controller.card_detail_resize_start_x;
        let card_detail_resize_start_width = controller.card_detail_resize_start_width;
        let member_handle_fetching = controller.member_handle_fetching;
        let card_edit_title = controller.card_edit_title;
        let card_edit_description = controller.card_edit_description;
        let card_edit_body = controller.card_edit_body;
        let card_edit_synthesis = controller.card_edit_synthesis;
        let card_edit_synthesis_target_id = controller.card_edit_synthesis_target_id;
        let card_detail_edit_status = controller.card_detail_edit_status;
        let assignee_picker_open = controller.assignee_picker_open;
        let assignee_filter = controller.assignee_filter;
        let assignee_selected_actor_ids = controller.assignee_selected_actor_ids;
        let assignee_edit_status = controller.assignee_edit_status;
        let due_picker_open = controller.due_picker_open;
        let due_edit_value = controller.due_edit_value;
        let due_calendar_month = controller.due_calendar_month;
        let due_edit_status = controller.due_edit_status;
        let card_edit_calendar = controller.card_edit_calendar;
        let calendar_rsvp_occurrence = controller.calendar_rsvp_occurrence;
        let card_synthesis_history_open_id = controller.card_synthesis_history_open_id;
        let card_synthesis_selected_revision_id = controller.card_synthesis_selected_revision_id;
        let card_edit_labels = controller.card_edit_labels;
        let card_edit_assignee = controller.card_edit_assignee;
        let card_edit_due = controller.card_edit_due;
        let dragging_card = controller.dragging_card;
        let dragging_column = controller.dragging_column;
        let drop_target_column = controller.drop_target_column;
        let editing_column_id = controller.editing_column_id;
        let editing_column_title = controller.editing_column_title;
        let board_status = controller.board_status;
        let command_queue = controller.command_queue;
        if !card_write_ready {
            return;
        }
        let handler = {
            let realm = selected_realm_id.clone();
            let actor = principal_id.clone();
            let create_route_realm_id = board_route_realm_id.clone();
            move |_| {
                let title = new_board_title.get().trim().to_owned();
                if title.is_empty() {
                    board_status.revise(|value| {
                        let next = "board title is required".to_owned();
                        *value = next;
                    });
                    return;
                }
                if actor.trim().is_empty() {
                    board_status.revise(|value| {
                        let next = "sign in before creating a Board".to_owned();
                        *value = next;
                    });
                    return;
                }
                let rank = match self.next_board_rank() {
                    Ok(rank) => rank,
                    Err(error) => {
                        board_status.revise(|value| *value = error.to_string());
                        return;
                    }
                };
                let op = match crate::operation::ak_ops::space_create(
                    &realm,
                    &actor,
                    "board",
                    &title,
                    None,
                    Some(&rank),
                ) {
                    Ok(builder) => builder.build_sdk_event("inkson"),
                    Err(err) => {
                        board_status.revise(|value| {
                            let next = format!("cannot create board: {err:#}");
                            *value = next;
                        });
                        return;
                    }
                };
                let op = match op {
                    Ok(event) => event,
                    Err(err) => {
                        board_status.revise(|value| {
                            let next = format!("cannot create board: {err}");
                            *value = next;
                        });
                        return;
                    }
                };
                if let Some(reason) =
                    kanban_plaintext_block_reason(selected_scope_security_encrypted, &op)
                {
                    board_status.revise(|value| {
                        let next = reason;
                        *value = next;
                    });
                    return;
                }
                // The Board Space is named by `retype(event_id)` of the
                // FINAL create Event, which does not exist yet, so the
                // create only enqueues the durable `LocalOperation`.
                // Clear the confirmed selection and fall back to the
                // realm-level route: the op-log-derived
                // `pending_board_creates` memo then renders the new
                // Board's title + creating state immediately, and the
                // route reconciler cannot pin the previous Board back.
                // The transition effect commits the accepted `SpaceId`
                // selection + canonical route once the receipt lands.
                adding_card_to.revise(|value| {
                    let next = None;
                    *value = next;
                });
                self.submit_board_create(op, selected_scope_security_encrypted);
                selected_board.revise(|value| {
                    let next = None;
                    *value = next;
                });
                app.replace_route(kanban_board_route(&create_route_realm_id, ""));
                board_status.revise(|value| {
                    let next = "Creating Board; lists will be available after server confirmation."
                        .to_owned();
                    *value = next;
                });
                new_board_title.revise(|value| {
                    let next = "Board".to_owned();
                    *value = next;
                });
                board_popover.revise(|value| {
                    let next = BoardToolbarPopover::None;
                    *value = next;
                });
            }
        };
        handler(());
    }
    fn add_column(&self) {
        let app = self.app.clone();
        let controller = self.controller;
        let state_store = app.state_store.clone();
        let base_url = app.base_url.get_untracked();
        let token = app.token;
        let principal_id = self.principal.to_string();
        let device_id = self.device.to_string();
        let selected_realm_id = self.realm.clone();
        let projection_realm_id = self.projection_realm.clone();
        let local_realm_id = self.local_realm.clone();
        let board_route_realm_id = card_detail_route_realm_id(&self.realm);
        let selected_scope_security_encrypted = self.security.get_untracked();
        let card_write_ready = self.ready.get_untracked();
        let columns = self.columns;
        let board_space_options = controller.board_space_options;
        let selected_board = controller.selected_board;
        let lifecycle_container_projection = controller.lifecycle_container_projection;
        let lifecycle_strand_projection = controller.lifecycle_strand_projection;
        let new_board_title = controller.new_board_title;
        let new_column_title = controller.new_column_title;
        let new_card_title = controller.new_card_title;
        let adding_card_to = controller.adding_card_to;
        let selected_card = controller.selected_card;
        let board_popover = controller.board_popover;
        let archive_board_confirm_open = controller.archive_board_confirm_open;
        let list_archive_confirm = controller.list_archive_confirm;
        let editing_card_detail = controller.editing_card_detail;
        let card_edit_scope = controller.card_edit_scope;
        let card_detail_sidebar_visible = controller.card_detail_sidebar_visible;
        let card_detail_actions_open = controller.card_detail_actions_open;
        let card_detail_tab = controller.card_detail_tab;
        let card_detail_discussion_mounted_for = controller.card_detail_discussion_mounted_for;
        let card_detail_sidebar_tab = controller.card_detail_sidebar_tab;
        let card_detail_docked = controller.card_detail_docked;
        let card_detail_dock_width = controller.card_detail_dock_width;
        let card_detail_resizing = controller.card_detail_resizing;
        let card_detail_resize_start_x = controller.card_detail_resize_start_x;
        let card_detail_resize_start_width = controller.card_detail_resize_start_width;
        let member_handle_fetching = controller.member_handle_fetching;
        let card_edit_title = controller.card_edit_title;
        let card_edit_description = controller.card_edit_description;
        let card_edit_body = controller.card_edit_body;
        let card_edit_synthesis = controller.card_edit_synthesis;
        let card_edit_synthesis_target_id = controller.card_edit_synthesis_target_id;
        let card_detail_edit_status = controller.card_detail_edit_status;
        let assignee_picker_open = controller.assignee_picker_open;
        let assignee_filter = controller.assignee_filter;
        let assignee_selected_actor_ids = controller.assignee_selected_actor_ids;
        let assignee_edit_status = controller.assignee_edit_status;
        let due_picker_open = controller.due_picker_open;
        let due_edit_value = controller.due_edit_value;
        let due_calendar_month = controller.due_calendar_month;
        let due_edit_status = controller.due_edit_status;
        let card_edit_calendar = controller.card_edit_calendar;
        let calendar_rsvp_occurrence = controller.calendar_rsvp_occurrence;
        let card_synthesis_history_open_id = controller.card_synthesis_history_open_id;
        let card_synthesis_selected_revision_id = controller.card_synthesis_selected_revision_id;
        let card_edit_labels = controller.card_edit_labels;
        let card_edit_assignee = controller.card_edit_assignee;
        let card_edit_due = controller.card_edit_due;
        let dragging_card = controller.dragging_card;
        let dragging_column = controller.dragging_column;
        let drop_target_column = controller.drop_target_column;
        let editing_column_id = controller.editing_column_id;
        let editing_column_title = controller.editing_column_title;
        let board_status = controller.board_status;
        let command_queue = controller.command_queue;
        if !card_write_ready {
            return;
        }
        let handler = {
            // Lists are Space containers in v1. The local column is
            // visible but remains in sending/failed state
            // until `ak.self.events.command.submit.v1` returns.
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor = principal_id.clone();
            move |_| {
                let title = new_column_title.get().trim().to_owned();
                if title.is_empty() {
                    return;
                }
                if actor.trim().is_empty() {
                    board_status.revise(|value| {
                        let next = "sign in before adding lists".to_owned();
                        *value = next;
                    });
                    return;
                }
                let Some(board_space_id) = selected_board.get() else {
                    board_status.revise(|value| {
                        let next =
                            "Board is still being created; add a list after server confirmation."
                                .to_owned();
                        *value = next;
                    });
                    return;
                };
                let columns = columns.get();
                let tail = columns
                    .iter()
                    .filter(|c| c.state == SpaceContainerLifecycleState::Active)
                    .map(|c| c.rank.as_str())
                    .max();
                let rank = match rank_for_drop(tail, None) {
                    Ok(rank) => rank,
                    Err(error) => {
                        board_status.revise(|value| *value = error.to_string());
                        return;
                    }
                };
                let op = match crate::operation::ak_ops::space_create(
                    &realm,
                    &actor,
                    "list",
                    &title,
                    Some(board_space_id.as_str()),
                    Some(&rank),
                ) {
                    Ok(builder) => builder.build_sdk_event("inkson"),
                    Err(err) => {
                        board_status.revise(|value| {
                            let next = format!("cannot create list: {err:#}");
                            *value = next;
                        });
                        return;
                    }
                };
                let op = match op {
                    Ok(event) => event,
                    Err(err) => {
                        board_status.revise(|value| {
                            let next = format!("cannot create list: {err}");
                            *value = next;
                        });
                        return;
                    }
                };
                if let Some(reason) =
                    kanban_plaintext_block_reason(selected_scope_security_encrypted, &op)
                {
                    board_status.revise(|value| {
                        let next = reason;
                        *value = next;
                    });
                    return;
                }
                controller.enqueue_operation(
                    base.clone(),
                    token,
                    realm.clone(),
                    op,
                    selected_scope_security_encrypted,
                );
                new_column_title.revise(String::clear);
                controller
                    .board_popover
                    .revise(|value| *value = BoardToolbarPopover::None);
            }
        };
        handler(());
    }
    fn create_card(&self, column: KanbanColumn) {
        let receipts = self.receipts.clone();
        let app = self.app.clone();
        let controller = self.controller;
        let state_store = app.state_store.clone();
        let base_url = app.base_url.get_untracked();
        let token = app.token;
        let principal_id = self.principal.to_string();
        let device_id = self.device.to_string();
        let selected_realm_id = self.realm.clone();
        let projection_realm_id = self.projection_realm.clone();
        let local_realm_id = self.local_realm.clone();
        let board_route_realm_id = card_detail_route_realm_id(&self.realm);
        let selected_scope_security_encrypted = self.security.get_untracked();
        let card_write_ready = self.ready.get_untracked();
        let columns = self.columns;
        let board_space_options = controller.board_space_options;
        let selected_board = controller.selected_board;
        let lifecycle_container_projection = controller.lifecycle_container_projection;
        let lifecycle_strand_projection = controller.lifecycle_strand_projection;
        let new_board_title = controller.new_board_title;
        let new_column_title = controller.new_column_title;
        let new_card_title = controller.new_card_title;
        let adding_card_to = controller.adding_card_to;
        let selected_card = controller.selected_card;
        let board_popover = controller.board_popover;
        let archive_board_confirm_open = controller.archive_board_confirm_open;
        let list_archive_confirm = controller.list_archive_confirm;
        let editing_card_detail = controller.editing_card_detail;
        let card_edit_scope = controller.card_edit_scope;
        let card_detail_sidebar_visible = controller.card_detail_sidebar_visible;
        let card_detail_actions_open = controller.card_detail_actions_open;
        let card_detail_tab = controller.card_detail_tab;
        let card_detail_discussion_mounted_for = controller.card_detail_discussion_mounted_for;
        let card_detail_sidebar_tab = controller.card_detail_sidebar_tab;
        let card_detail_docked = controller.card_detail_docked;
        let card_detail_dock_width = controller.card_detail_dock_width;
        let card_detail_resizing = controller.card_detail_resizing;
        let card_detail_resize_start_x = controller.card_detail_resize_start_x;
        let card_detail_resize_start_width = controller.card_detail_resize_start_width;
        let member_handle_fetching = controller.member_handle_fetching;
        let card_edit_title = controller.card_edit_title;
        let card_edit_description = controller.card_edit_description;
        let card_edit_body = controller.card_edit_body;
        let card_edit_synthesis = controller.card_edit_synthesis;
        let card_edit_synthesis_target_id = controller.card_edit_synthesis_target_id;
        let card_detail_edit_status = controller.card_detail_edit_status;
        let assignee_picker_open = controller.assignee_picker_open;
        let assignee_filter = controller.assignee_filter;
        let assignee_selected_actor_ids = controller.assignee_selected_actor_ids;
        let assignee_edit_status = controller.assignee_edit_status;
        let due_picker_open = controller.due_picker_open;
        let due_edit_value = controller.due_edit_value;
        let due_calendar_month = controller.due_calendar_month;
        let due_edit_status = controller.due_edit_status;
        let card_edit_calendar = controller.card_edit_calendar;
        let calendar_rsvp_occurrence = controller.calendar_rsvp_occurrence;
        let card_synthesis_history_open_id = controller.card_synthesis_history_open_id;
        let card_synthesis_selected_revision_id = controller.card_synthesis_selected_revision_id;
        let card_edit_labels = controller.card_edit_labels;
        let card_edit_assignee = controller.card_edit_assignee;
        let card_edit_due = controller.card_edit_due;
        let dragging_card = controller.dragging_card;
        let dragging_column = controller.dragging_column;
        let drop_target_column = controller.drop_target_column;
        let editing_column_id = controller.editing_column_id;
        let editing_column_title = controller.editing_column_title;
        let board_status = controller.board_status;
        let command_queue = controller.command_queue;
        if !card_write_ready {
            return;
        }
        let handler = {
            let base = base_url.clone();
            let col_id = column.id.clone();
            let realm = selected_realm_id.clone();
            let actor = principal_id.clone();
            move |_| {
                let title = new_card_title.get().trim().to_owned();
                if title.is_empty() {
                    return;
                }
                let Some(board_space_id) = selected_board.get() else {
                    board_status.revise(|value| {
                        let next = "select or create a Board Space before adding cards".to_owned();
                        *value = next;
                    });
                    return;
                };
                // Insert the new card at the end of the column.
                let last_rank = columns
                    .get()
                    .iter()
                    .find(|c| c.id == col_id)
                    .and_then(|c| c.cards.last().map(|card| card.rank.clone()));
                let rank = match rank_for_drop(last_rank.as_deref(), None) {
                    Ok(rank) => rank,
                    Err(error) => {
                        board_status.revise(|value| *value = error.to_string());
                        return;
                    }
                };
                let command = KanbanCardCreateCommand {
                    board_space_id: board_space_id.to_string(),
                    list_space_id: col_id.clone(),
                    title,
                    rank,
                };
                let Some(plan) = submit_kanban_card_create(
                    app.clone(),
                    base.clone(),
                    token,
                    realm.clone(),
                    actor.clone(),
                    command,
                    selected_scope_security_encrypted,
                    state_store.clone(),
                    board_status,
                ) else {
                    return;
                };
                receipts.track(plan);
                // Continuous-create (design/kanban-baseline.md M1):
                // keep the composer open and clear the field so the
                // user can add several cards without re-opening it.
                // The textarea stays mounted, so focus is retained;
                // the ✕ cancel button closes it explicitly.
                new_card_title.revise(|value| {
                    let next = String::new();
                    *value = next;
                });
            }
        };
        handler(());
    }
    fn place_cleared_card(&self, board: &arkret_sdk::SpaceId, id: &str, list: &str) {
        if !self.structural_rank_ready()
            || self.controller.selected_board.get_untracked().as_ref() != Some(board)
            || !self.cleared_cards.get().iter().any(|(held, _)| held == id)
        {
            return;
        }
        let columns = self.columns.get();
        let Some(column) = columns
            .iter()
            .find(|c| c.id == list && c.state == SpaceContainerLifecycleState::Active)
        else {
            return;
        };
        let last = column.cards.iter().map(|card| card.rank.clone()).max();
        dispatch_strand_position_move(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.realm.clone(),
            board.to_string(),
            self.principal.to_string(),
            DraggedCard {
                card_id: id.to_owned(),
                from_column_id: String::new(),
                from_rank: String::new(),
            },
            list.to_owned(),
            ColumnNeighbours {
                prev_rank: last,
                next_rank: None,
            },
            self.app.state_store.clone(),
            self.controller.board_status,
        );
    }
    fn archive_board(&self) {
        let app = self.app.clone();
        let controller = self.controller;
        let state_store = app.state_store.clone();
        let base_url = app.base_url.get_untracked();
        let token = app.token;
        let principal_id = self.principal.to_string();
        let device_id = self.device.to_string();
        let selected_realm_id = self.realm.clone();
        let projection_realm_id = self.projection_realm.clone();
        let local_realm_id = self.local_realm.clone();
        let board_route_realm_id = card_detail_route_realm_id(&self.realm);
        let selected_scope_security_encrypted = self.security.get_untracked();
        let card_write_ready = self.ready.get_untracked();
        let columns = self.columns;
        let board_space_options = controller.board_space_options;
        let selected_board = controller.selected_board;
        let lifecycle_container_projection = controller.lifecycle_container_projection;
        let lifecycle_strand_projection = controller.lifecycle_strand_projection;
        let new_board_title = controller.new_board_title;
        let new_column_title = controller.new_column_title;
        let new_card_title = controller.new_card_title;
        let adding_card_to = controller.adding_card_to;
        let selected_card = controller.selected_card;
        let board_popover = controller.board_popover;
        let archive_board_confirm_open = controller.archive_board_confirm_open;
        let list_archive_confirm = controller.list_archive_confirm;
        let editing_card_detail = controller.editing_card_detail;
        let card_edit_scope = controller.card_edit_scope;
        let card_detail_sidebar_visible = controller.card_detail_sidebar_visible;
        let card_detail_actions_open = controller.card_detail_actions_open;
        let card_detail_tab = controller.card_detail_tab;
        let card_detail_discussion_mounted_for = controller.card_detail_discussion_mounted_for;
        let card_detail_sidebar_tab = controller.card_detail_sidebar_tab;
        let card_detail_docked = controller.card_detail_docked;
        let card_detail_dock_width = controller.card_detail_dock_width;
        let card_detail_resizing = controller.card_detail_resizing;
        let card_detail_resize_start_x = controller.card_detail_resize_start_x;
        let card_detail_resize_start_width = controller.card_detail_resize_start_width;
        let member_handle_fetching = controller.member_handle_fetching;
        let card_edit_title = controller.card_edit_title;
        let card_edit_description = controller.card_edit_description;
        let card_edit_body = controller.card_edit_body;
        let card_edit_synthesis = controller.card_edit_synthesis;
        let card_edit_synthesis_target_id = controller.card_edit_synthesis_target_id;
        let card_detail_edit_status = controller.card_detail_edit_status;
        let assignee_picker_open = controller.assignee_picker_open;
        let assignee_filter = controller.assignee_filter;
        let assignee_selected_actor_ids = controller.assignee_selected_actor_ids;
        let assignee_edit_status = controller.assignee_edit_status;
        let due_picker_open = controller.due_picker_open;
        let due_edit_value = controller.due_edit_value;
        let due_calendar_month = controller.due_calendar_month;
        let due_edit_status = controller.due_edit_status;
        let card_edit_calendar = controller.card_edit_calendar;
        let calendar_rsvp_occurrence = controller.calendar_rsvp_occurrence;
        let card_synthesis_history_open_id = controller.card_synthesis_history_open_id;
        let card_synthesis_selected_revision_id = controller.card_synthesis_selected_revision_id;
        let card_edit_labels = controller.card_edit_labels;
        let card_edit_assignee = controller.card_edit_assignee;
        let card_edit_due = controller.card_edit_due;
        let dragging_card = controller.dragging_card;
        let dragging_column = controller.dragging_column;
        let drop_target_column = controller.drop_target_column;
        let editing_column_id = controller.editing_column_id;
        let editing_column_title = controller.editing_column_title;
        let board_status = controller.board_status;
        let command_queue = controller.command_queue;
        if !card_write_ready {
            return;
        }
        let handler = {
            // Confirmed end-of-week bulk archive:
            // cascade-archive every active card +
            // list, then the board Space itself
            // (client-driven cascade; v1 has no
            // server Space->Strand cascade).
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor = principal_id.clone();
            move |_| {
                archive_board_confirm_open.revise(|value| {
                    let next = false;
                    *value = next;
                });
                dispatch_board_archive_cascade(
                    app.clone(),
                    base.clone(),
                    token,
                    realm.clone(),
                    actor.clone(),
                    selected_board
                        .get()
                        .map(|board_id| board_id.to_string())
                        .unwrap_or_default(),
                    state_store.clone(),
                    board_status,
                );
            }
        };
        handler(());
    }
    fn archive_list(&self, confirm_list_id: String) {
        let app = self.app.clone();
        let controller = self.controller;
        let state_store = app.state_store.clone();
        let base_url = app.base_url.get_untracked();
        let token = app.token;
        let principal_id = self.principal.to_string();
        let device_id = self.device.to_string();
        let selected_realm_id = self.realm.clone();
        let projection_realm_id = self.projection_realm.clone();
        let local_realm_id = self.local_realm.clone();
        let board_route_realm_id = card_detail_route_realm_id(&self.realm);
        let selected_scope_security_encrypted = self.security.get_untracked();
        let card_write_ready = self.ready.get_untracked();
        let columns = self.columns;
        let board_space_options = controller.board_space_options;
        let selected_board = controller.selected_board;
        let lifecycle_container_projection = controller.lifecycle_container_projection;
        let lifecycle_strand_projection = controller.lifecycle_strand_projection;
        let new_board_title = controller.new_board_title;
        let new_column_title = controller.new_column_title;
        let new_card_title = controller.new_card_title;
        let adding_card_to = controller.adding_card_to;
        let selected_card = controller.selected_card;
        let board_popover = controller.board_popover;
        let archive_board_confirm_open = controller.archive_board_confirm_open;
        let list_archive_confirm = controller.list_archive_confirm;
        let editing_card_detail = controller.editing_card_detail;
        let card_edit_scope = controller.card_edit_scope;
        let card_detail_sidebar_visible = controller.card_detail_sidebar_visible;
        let card_detail_actions_open = controller.card_detail_actions_open;
        let card_detail_tab = controller.card_detail_tab;
        let card_detail_discussion_mounted_for = controller.card_detail_discussion_mounted_for;
        let card_detail_sidebar_tab = controller.card_detail_sidebar_tab;
        let card_detail_docked = controller.card_detail_docked;
        let card_detail_dock_width = controller.card_detail_dock_width;
        let card_detail_resizing = controller.card_detail_resizing;
        let card_detail_resize_start_x = controller.card_detail_resize_start_x;
        let card_detail_resize_start_width = controller.card_detail_resize_start_width;
        let member_handle_fetching = controller.member_handle_fetching;
        let card_edit_title = controller.card_edit_title;
        let card_edit_description = controller.card_edit_description;
        let card_edit_body = controller.card_edit_body;
        let card_edit_synthesis = controller.card_edit_synthesis;
        let card_edit_synthesis_target_id = controller.card_edit_synthesis_target_id;
        let card_detail_edit_status = controller.card_detail_edit_status;
        let assignee_picker_open = controller.assignee_picker_open;
        let assignee_filter = controller.assignee_filter;
        let assignee_selected_actor_ids = controller.assignee_selected_actor_ids;
        let assignee_edit_status = controller.assignee_edit_status;
        let due_picker_open = controller.due_picker_open;
        let due_edit_value = controller.due_edit_value;
        let due_calendar_month = controller.due_calendar_month;
        let due_edit_status = controller.due_edit_status;
        let card_edit_calendar = controller.card_edit_calendar;
        let calendar_rsvp_occurrence = controller.calendar_rsvp_occurrence;
        let card_synthesis_history_open_id = controller.card_synthesis_history_open_id;
        let card_synthesis_selected_revision_id = controller.card_synthesis_selected_revision_id;
        let card_edit_labels = controller.card_edit_labels;
        let card_edit_assignee = controller.card_edit_assignee;
        let card_edit_due = controller.card_edit_due;
        let dragging_card = controller.dragging_card;
        let dragging_column = controller.dragging_column;
        let drop_target_column = controller.drop_target_column;
        let editing_column_id = controller.editing_column_id;
        let editing_column_title = controller.editing_column_title;
        let board_status = controller.board_status;
        let command_queue = controller.command_queue;
        if !card_write_ready {
            return;
        }
        let handler = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let actor = principal_id.clone();
            let space_container_id = confirm_list_id.clone();
            move |_| {
                list_archive_confirm.revise(|value| {
                    let next = None;
                    *value = next;
                });
                dispatch_space_container_lifecycle(
                    app.clone(),
                    base.clone(),
                    token,
                    realm.clone(),
                    actor.clone(),
                    space_container_id.clone(),
                    SpaceContainerLifecycleState::Archived,
                    state_store.clone(),
                    board_status,
                );
            }
        };
        handler(());
    }
    fn open_card(&self, card: KanbanCard) {
        let app = self.app.clone();
        let controller = self.controller;
        let state_store = app.state_store.clone();
        let base_url = app.base_url.get_untracked();
        let token = app.token;
        let principal_id = self.principal.to_string();
        let device_id = self.device.to_string();
        let selected_realm_id = self.realm.clone();
        let projection_realm_id = self.projection_realm.clone();
        let local_realm_id = self.local_realm.clone();
        let board_route_realm_id = card_detail_route_realm_id(&self.realm);
        let selected_scope_security_encrypted = self.security.get_untracked();
        let card_write_ready = self.ready.get_untracked();
        let columns = self.columns;
        let board_space_options = controller.board_space_options;
        let selected_board = controller.selected_board;
        let lifecycle_container_projection = controller.lifecycle_container_projection;
        let lifecycle_strand_projection = controller.lifecycle_strand_projection;
        let new_board_title = controller.new_board_title;
        let new_column_title = controller.new_column_title;
        let new_card_title = controller.new_card_title;
        let adding_card_to = controller.adding_card_to;
        let selected_card = controller.selected_card;
        let board_popover = controller.board_popover;
        let archive_board_confirm_open = controller.archive_board_confirm_open;
        let list_archive_confirm = controller.list_archive_confirm;
        let editing_card_detail = controller.editing_card_detail;
        let card_edit_scope = controller.card_edit_scope;
        let card_detail_sidebar_visible = controller.card_detail_sidebar_visible;
        let card_detail_actions_open = controller.card_detail_actions_open;
        let card_detail_tab = controller.card_detail_tab;
        let card_detail_discussion_mounted_for = controller.card_detail_discussion_mounted_for;
        let card_detail_sidebar_tab = controller.card_detail_sidebar_tab;
        let card_detail_docked = controller.card_detail_docked;
        let card_detail_dock_width = controller.card_detail_dock_width;
        let card_detail_resizing = controller.card_detail_resizing;
        let card_detail_resize_start_x = controller.card_detail_resize_start_x;
        let card_detail_resize_start_width = controller.card_detail_resize_start_width;
        let member_handle_fetching = controller.member_handle_fetching;
        let card_detail_edit_status = controller.card_detail_edit_status;
        let assignee_picker_open = controller.assignee_picker_open;
        let assignee_filter = controller.assignee_filter;
        let assignee_selected_actor_ids = controller.assignee_selected_actor_ids;
        let assignee_edit_status = controller.assignee_edit_status;
        let due_picker_open = controller.due_picker_open;
        let due_edit_value = controller.due_edit_value;
        let due_calendar_month = controller.due_calendar_month;
        let due_edit_status = controller.due_edit_status;
        let calendar_rsvp_occurrence = controller.calendar_rsvp_occurrence;
        let card_synthesis_history_open_id = controller.card_synthesis_history_open_id;
        let card_synthesis_selected_revision_id = controller.card_synthesis_selected_revision_id;
        let dragging_card = controller.dragging_card;
        let dragging_column = controller.dragging_column;
        let drop_target_column = controller.drop_target_column;
        let editing_column_id = controller.editing_column_id;
        let editing_column_title = controller.editing_column_title;
        let board_status = controller.board_status;
        let command_queue = controller.command_queue;
        let handler = {
            let c = card.clone();
            let route_realm_id = card_detail_route_realm_id(&selected_realm_id);
            move |_| {
                let draft = card_detail_draft_from_card(&c);
                let calendar = draft.calendar.clone();
                controller.apply_card_detail_draft(draft);
                calendar_rsvp_occurrence.revise(|value| {
                    let next = calendar_occurrence_hint(&calendar);
                    *value = next;
                });
                editing_card_detail.revise(|value| {
                    let next = false;
                    *value = next;
                });
                card_detail_edit_status.revise(|value| {
                    let next = String::new();
                    *value = next;
                });
                assignee_picker_open.revise(|value| {
                    let next = false;
                    *value = next;
                });
                assignee_filter.revise(|value| {
                    let next = String::new();
                    *value = next;
                });
                assignee_selected_actor_ids.revise(|value| {
                    let next = card_assigned_actor_ids(&c).into_iter().collect();
                    *value = next;
                });
                assignee_edit_status.revise(|value| {
                    let next = String::new();
                    *value = next;
                });
                due_picker_open.revise(|value| {
                    let next = false;
                    *value = next;
                });
                due_edit_value.revise(|value| {
                    let next = editor_value_for_optional_card_field(&c.due);
                    *value = next;
                });
                due_calendar_month.revise(|value| {
                    let next = due_calendar_month_for_value(&c.due);
                    *value = next;
                });
                due_edit_status.revise(|value| {
                    let next = String::new();
                    *value = next;
                });
                card_detail_actions_open.revise(|value| {
                    let next = false;
                    *value = next;
                });
                card_detail_tab.revise(|value| {
                    let next = CardDetailContentTab::default();
                    *value = next;
                });
                card_synthesis_history_open_id.revise(|value| {
                    let next = None;
                    *value = next;
                });
                card_synthesis_selected_revision_id.revise(|value| {
                    let next = None;
                    *value = next;
                });
                selected_card.revise(|value| {
                    let next = Some(c.clone());
                    *value = next;
                });
                app.navigate(kanban_card_task_route(
                    &route_realm_id,
                    selected_board
                        .get()
                        .as_ref()
                        .map(arkret_sdk::SpaceId::as_str)
                        .unwrap_or(""),
                    &c.id,
                ));
                replace_card_detail_tab_query(app.clone(), CardDetailContentTab::default());
            }
        };
        handler(());
    }
    fn lifecycle_card(&self, card: &KanbanCard, target: StrandLifecycleState) {
        dispatch_strand_lifecycle(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.realm.clone(),
            self.principal.to_string(),
            card,
            target,
            self.app.state_store.clone(),
            self.controller.board_status,
        );
    }
    fn restore_list(&self, column: &KanbanColumn) {
        dispatch_space_container_lifecycle(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.realm.clone(),
            self.principal.to_string(),
            column.id.clone(),
            SpaceContainerLifecycleState::Active,
            self.app.state_store.clone(),
            self.controller.board_status,
        );
    }
    fn rename_column(&self, column: &KanbanColumn) {
        if !self.ready.get_untracked() {
            return;
        }
        let title = self
            .controller
            .editing_column_title
            .get_untracked()
            .trim()
            .to_owned();
        if title.is_empty() {
            return;
        }
        submit_column_rename(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.realm.clone(),
            self.principal.to_string(),
            column.id.clone(),
            title,
            self.security.get_untracked(),
            self.app.state_store.clone(),
            self.controller.board_status,
        );
        self.controller
            .editing_column_id
            .revise(|value| *value = None);
    }
}
