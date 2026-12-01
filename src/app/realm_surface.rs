//! Per-realm surface selection: the `RealmSurface` enum + its
//! label/route/availability helpers, the private-data preference load/persist
//! pair, and the route→surface resolution used by the router reconcile. Moved
//! out of `app.rs` (move only); re-exported from the parent so
//! inline call sites and `app/tests.rs` `use super::*` resolve unchanged.
//!
//! The `Document` surface (Board/Document toggle + `/document` routes + morph
//! editor) was removed; `Board` is now the only per-Realm surface.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RealmSurface {
    Board,
}

impl RealmSurface {
    pub(crate) fn top_nav() -> [Self; 1] {
        [Self::Board]
    }

    pub(crate) fn short_label_key(self) -> &'static str {
        match self {
            Self::Board => "kanban.ui.boards",
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Board => "Board View",
        }
    }

    pub(crate) fn icon_name(self) -> &'static str {
        match self {
            Self::Board => "board",
        }
    }

    pub(crate) fn preference_value(self) -> &'static str {
        match self {
            Self::Board => "board",
        }
    }

    pub(crate) fn from_preference(value: &str) -> Option<Self> {
        match value {
            "board" => Some(Self::Board),
            _ => None,
        }
    }

    pub(crate) fn route(self, realm_id: String) -> Route {
        match self {
            Self::Board => Route::KanbanRealm { realm_id },
        }
    }

    pub(crate) fn is_available(self, board_ready: bool) -> bool {
        match self {
            Self::Board => board_ready,
        }
    }
}

pub(crate) fn realm_surface_preference_key(realm_id: &str) -> String {
    format!("realm_surface:{realm_id}")
}

pub(crate) fn load_realm_surface_preference(
    state_store: &LocalStateStore,
    account_key: &str,
    realm_id: &str,
) -> RealmSurface {
    if account_key.trim().is_empty() {
        return RealmSurface::Board;
    }

    state_store
        .load_plain_local_data(&realm_surface_preference_key(realm_id))
        .as_deref()
        .and_then(RealmSurface::from_preference)
        .unwrap_or(RealmSurface::Board)
}

pub(crate) fn persist_realm_surface_preference(
    state_store: &mut LocalStateStore,
    account_key: &str,
    realm_id: &str,
    surface: RealmSurface,
) {
    if account_key.trim().is_empty() {
        return;
    }

    state_store.save_plain_local_data(
        realm_surface_preference_key(realm_id),
        surface.preference_value(),
    );
}

pub(crate) fn resolve_realm_surface(
    route: &Route,
    state_store: &LocalStateStore,
    account_key: &str,
    _effective_realm_id: Option<&str>,
) -> Option<RealmSurface> {
    match route {
        Route::Realm { realm_id } => Some(load_realm_surface_preference(
            state_store,
            account_key,
            realm_id,
        )),
        Route::ChatThread { .. } | Route::Chat { .. } | Route::DirectConversation { .. } => None,
        Route::Kanban
        | Route::KanbanRealm { .. }
        | Route::KanbanBoard { .. }
        | Route::KanbanBoardTask { .. }
        | Route::KanbanTask { .. } => Some(RealmSurface::Board),
        Route::RealmMembers { .. } | Route::RealmAdmin { .. } | Route::RealmAdminSection { .. } => {
            None
        }
        _ => None,
    }
}

pub(crate) fn route_uses_realm_context(route: &Route) -> bool {
    matches!(route, Route::Call { realm_id, .. } if !realm_id.is_empty())
        || matches!(
            route,
            Route::Realm { .. }
                | Route::ChatThread { .. }
                | Route::Chat { .. }
                | Route::DirectConversation { .. }
                | Route::Kanban
                | Route::KanbanRealm { .. }
                | Route::KanbanBoard { .. }
                | Route::KanbanBoardTask { .. }
                | Route::KanbanTask { .. }
                | Route::RealmMembers { .. }
                | Route::RealmAdmin { .. }
                | Route::RealmAdminSection { .. }
        )
}
