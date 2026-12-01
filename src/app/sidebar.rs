//! Sidebar projections and bounded commands over the real account runtime.
#[cfg(test)]
mod button_admission_tests;
pub(super) mod notifications;
mod realm_contents;
pub(crate) use notifications::InvitationStatus;

use crate::navigation_notifications::NavigationNotifications;
pub(super) mod realm_expansion;

use std::collections::{BTreeMap, BTreeSet};

use arkret_wire::CapabilityActionId;

use crate::models::RealmTreeNode;
use crate::realm_tree::descendant_node_ids;
use crate::state::{ClientLocalState, LocalStateStore};
use crate::views::helpers::short_protocol_id;

pub(super) fn pinned_realm_ids_from_store(store: &LocalStateStore) -> BTreeSet<String> {
    store
        .realm_remarks()
        .into_iter()
        .filter_map(|(realm_id, remark)| remark.pinned.then_some(realm_id))
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct RealmManageRow {
    pub(super) realm_id: String,
    pub(super) display_name: String,
    pub(super) title: String,
    pub(super) encrypted: Option<bool>,
    pub(super) space_count: usize,
}

pub(super) fn principal_control_realm_ids(state: &ClientLocalState) -> BTreeSet<String> {
    let mut ids = state
        .realm_tree_projections
        .iter()
        .filter(|(_, projection)| {
            crate::realm_tree::realm_projection_is_principal_control(projection)
        })
        .map(|(realm_id, _)| realm_id.clone())
        .collect::<BTreeSet<_>>();
    if let Some(evidence) = state.recovery_material_evidence.as_ref() {
        ids.insert(evidence.principal_control_realm_id.to_string());
    }
    ids
}

pub(super) fn navigation_model(
    context: &InksonContext,
    route: &Route,
    query: &str,
) -> super::shell_model::RealmNavigationModel {
    let loaded = context.realm_tree_nodes.get();
    let remembered = context.selected_realm_id.get();
    context.state_store.read(|store| {
        let snapshot = store.load();
        let controls = principal_control_realm_ids(&snapshot);
        let selection =
            super::shell_model::resolve_realm_selection(route.realm_id(), &remembered, &controls);
        let active = selection.effective_realm_id.unwrap_or_default();
        let context_realm = super::route_uses_realm_context(route)
            .then_some(active.as_str())
            .filter(|id| !controls.contains(*id));
        let pinned = pinned_realm_ids_from_store(store);
        let security = store.realm_security_states();
        let remarks = store.realm_remarks();
        super::shell_model::build_realm_navigation(super::shell_model::RealmNavigationInput {
            loaded_nodes: &loaded,
            principal_control_realm_ids: &controls,
            context_realm_id: context_realm,
            active_realm_id: &active,
            pinned_realm_ids: &pinned,
            realm_tree_projections: &snapshot.realm_tree_projections,
            realm_security_states: &security,
            realm_remarks: &remarks,
            collaboration_query: &query.trim().to_ascii_lowercase(),
        })
    })
}

pub(super) fn personal_control_realm_id(state: &ClientLocalState) -> Option<String> {
    state
        .recovery_material_evidence
        .as_ref()
        .map(|evidence| evidence.principal_control_realm_id.to_string())
        .or_else(|| {
            state
                .realm_tree_projections
                .iter()
                .find(|(_, projection)| {
                    crate::realm_tree::realm_projection_control_purpose(projection)
                        == Some("principal_control")
                })
                .map(|(realm_id, _)| realm_id.clone())
        })
}

pub(super) fn sidebar_text_matches_query(normalized_query: &str, values: &[&str]) -> bool {
    normalized_query.is_empty()
        || values
            .iter()
            .any(|value| value.to_ascii_lowercase().contains(normalized_query))
}

/// The Contacts sidebar is a chat surface: only lifecycle-active agents with
/// an effective runtime key belong here. A replacement pairing keeps the
/// existing authorization effective, while bootstrap-pending and expired
/// agents stay in Settings → My Agents. Keeping this filter in one place
/// ensures the initial load and the `owned_agents_rev`-driven reload agree.
pub(crate) fn active_agents_only(
    agents: Vec<arkret_sdk::AgentProjection>,
) -> Vec<arkret_sdk::AgentProjection> {
    agents
        .into_iter()
        .filter(|agent| {
            matches!(agent.lifecycle, arkret_sdk::AgentLifecycleState::Active)
                && matches!(
                    crate::views::agents::model::agent_projection_runtime_state(agent),
                    arkret_sdk::AgentRuntimeState::Ready | arkret_sdk::AgentRuntimeState::Replacing
                )
        })
        .collect()
}

/// Re-pull only the signed-in account's owned agents for the Contacts sidebar,
/// leaving human contacts untouched. Driven by `SessionContext::owned_agents_rev`
/// so a provision/pause/resume/deactivate in Settings → My Agents is reflected
/// in the sidebar without waiting for the user to re-open the tab. A transient
/// error keeps the previously loaded rows rather than clearing the sidebar.
pub(super) fn load_own_agents_for_sidebar(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    base: String,
    api_token: String,
    own_agent_rows: glory::Cage<Vec<arkret_sdk::AgentProjection>>,
    own_agents_loaded: glory::Cage<bool>,
) {
    if api_token.trim().is_empty() {
        own_agent_rows.revise(|current| *current = Vec::new());
        own_agents_loaded.revise(|current| *current = false);
        return;
    }
    own_agents_loaded.revise(|current| *current = true);
    let generation = context.session_generation.get_untracked();
    let account = context.active_account.get_untracked();
    let owner = scope.downgrade();
    if let Err(error) = scope.spawn(async move {
        match crate::transport::auth::with_authed_sdk_client(&base, api_token, |http| async move {
            http.agent_page().await.map_err(anyhow::Error::from)
        })
        .await
        {
            _ if owner.upgrade().is_none() || !context.session_matches(generation, &account) => {}
            Ok(response)
                if owner.upgrade().is_some() && context.session_matches(generation, &account) =>
            {
                own_agent_rows.revise(|current| *current = active_agents_only(response.agents))
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    "failed to reload Agents for Contacts sidebar: {}",
                    err.display_diagnostic()
                );
            }
        }
    }) {
        scope.report_error(error);
    }
}

pub(super) fn load_direct_contacts_and_agents_for_sidebar(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    base: String,
    api_token: String,
    state_store: crate::presentation::SharedStateStore,
    direct_contact_rows: glory::Cage<Vec<crate::models::ContactView>>,
    direct_contacts_loaded: glory::Cage<bool>,
    own_agent_rows: glory::Cage<Vec<arkret_sdk::AgentProjection>>,
    own_agents_loaded: glory::Cage<bool>,
) {
    if api_token.trim().is_empty() {
        state_store.write(|store| store.replace_accepted_human_contacts(&[]));
        direct_contact_rows.revise(|current| *current = Vec::new());
        direct_contacts_loaded.revise(|current| *current = false);
        own_agent_rows.revise(|current| *current = Vec::new());
        own_agents_loaded.revise(|current| *current = false);
        return;
    }

    direct_contacts_loaded.revise(|current| *current = false);
    own_agents_loaded.revise(|current| *current = true);
    let generation = context.session_generation.get_untracked();
    let account = context.active_account.get_untracked();
    let owner = scope.downgrade();
    if let Err(error) = scope.spawn(async move {
        match crate::transport::auth::with_authed_sdk_client(&base, api_token, |http| async move {
            let contacts = crate::transport::account::contacts(&http).await;
            let agents = http.agent_page().await.map_err(anyhow::Error::from);
            Ok((contacts, agents))
        })
        .await
        {
            _ if owner.upgrade().is_none() || !context.session_matches(generation, &account) => {}
            Ok((contacts, agents)) => {
                if owner.upgrade().is_none() || !context.session_matches(generation, &account) {
                    return;
                }
                let contacts_ready = contacts.is_ok();
                match contacts {
                    Ok(response) => {
                        if owner.upgrade().is_none()
                            || !context.session_matches(generation, &account)
                        {
                            return;
                        }
                        state_store.write(|store| {
                            store.replace_accepted_human_contacts(&response.contacts)
                        });
                        direct_contact_rows.revise(|current| *current = response.contacts);
                    }
                    Err(err) => {
                        direct_contacts_loaded.revise(|current| *current = false);
                        crate::components::feedback::toast_error(
                            "feedback.contacts_load_failed",
                            vec![],
                            Some(err.to_string()),
                        );
                    }
                }
                match agents {
                    Ok(response)
                        if owner.upgrade().is_some()
                            && context.session_matches(generation, &account) =>
                    {
                        own_agent_rows
                            .revise(|current| *current = active_agents_only(response.agents))
                    }
                    Ok(_) => (),
                    Err(err) => {
                        own_agents_loaded.revise(|current| *current = false);
                        tracing::warn!(error = %err, "failed to load Agents for Contacts sidebar");
                    }
                }
                direct_contacts_loaded.revise(|current| *current = contacts_ready);
            }
            Err(err) => {
                direct_contacts_loaded.revise(|current| *current = false);
                own_agents_loaded.revise(|current| *current = false);
                crate::components::feedback::toast_error(
                    "feedback.contacts_load_failed",
                    vec![],
                    Some(err.display_diagnostic()),
                );
            }
        }
    }) {
        scope.report_error(error);
    }
}

pub(super) fn load_direct_contacts_for_sidebar(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    base: String,
    api_token: String,
    state_store: crate::presentation::SharedStateStore,
    direct_contact_rows: glory::Cage<Vec<crate::models::ContactView>>,
    direct_contacts_loaded: glory::Cage<bool>,
) {
    if api_token.trim().is_empty() {
        state_store.write(|store| store.replace_accepted_human_contacts(&[]));
        direct_contact_rows.revise(|current| *current = Vec::new());
        direct_contacts_loaded.revise(|current| *current = false);
        return;
    }
    direct_contacts_loaded.revise(|current| *current = true);
    let generation = context.session_generation.get_untracked();
    let account = context.active_account.get_untracked();
    let owner = scope.downgrade();
    if let Err(error) = scope.spawn(async move {
        match crate::transport::auth::with_endpoint_clients(
            &base,
            api_token,
            None,
            |clients| async move { clients.account().contacts().await },
        )
        .await
        {
            _ if owner.upgrade().is_none() || !context.session_matches(generation, &account) => {}
            Ok(response) => {
                if owner.upgrade().is_none() || !context.session_matches(generation, &account) {
                    return;
                }
                state_store
                    .write(|store| store.replace_accepted_human_contacts(&response.contacts));
                direct_contact_rows.revise(|current| *current = response.contacts);
            }
            Err(err) => {
                direct_contacts_loaded.revise(|current| *current = false);
                crate::components::feedback::toast_error(
                    "feedback.contacts_load_failed",
                    vec![],
                    Some(err.display_diagnostic()),
                );
            }
        }
    }) {
        scope.report_error(error);
    }
}

pub(super) fn toggle_sidebar_realm_pin(
    context: std::rc::Rc<crate::presentation::InksonContext>,
    realm_id: String,
    existing: Option<crate::account_data::RealmRemark>,
    next_pinned: bool,
    state_store: crate::presentation::SharedStateStore,
    base_url: String,
    api_token: String,
) {
    let Ok(typed_realm_id) = arkret_sdk::RealmId::new(realm_id.clone()) else {
        return;
    };
    let next = crate::account_data::RealmRemark::with_pinned_preserving_fields(
        typed_realm_id,
        existing.as_ref(),
        next_pinned,
        chrono::Utc::now(),
    );
    state_store.write(|store| store.set_realm_remark(realm_id.clone(), next.clone()));
    crate::components::feedback::toast_success(
        if next_pinned {
            "realm.pinned"
        } else {
            "realm.unpinned"
        },
        vec![],
    );
    crate::views::settings::push_realm_remark_account_data_with_failure_toast(
        context.clone(),
        base_url,
        api_token,
        realm_id,
        next,
    );
}

pub(super) fn toggle_sidebar_contact_pin(
    context: std::rc::Rc<crate::presentation::InksonContext>,
    actor_id: String,
    existing: Option<crate::account_data::ContactRemark>,
    next_pinned: bool,
    state_store: crate::presentation::SharedStateStore,
    base_url: String,
    api_token: String,
) {
    let Ok(actor_id) = crate::mls_api_helpers::principal_core_id(&actor_id) else {
        return;
    };
    let next = crate::account_data::ContactRemark::with_pinned_preserving_fields(
        actor_id.clone(),
        existing.as_ref(),
        next_pinned,
        chrono::Utc::now(),
    );
    state_store.write(|store| store.set_contact_remark(actor_id.to_string(), next.clone()));
    crate::components::feedback::toast_success(
        if next_pinned {
            "contact.pinned"
        } else {
            "contact.unpinned"
        },
        vec![],
    );
    crate::views::settings::push_contact_remark_edit(
        context.clone(),
        base_url,
        api_token,
        actor_id,
        crate::account_data::ContactRemarkEdit::Pinned(next_pinned),
    );
}

pub(super) fn leave_sidebar_realm(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    base_url: String,
    api_token: String,
    realm_id: String,
    principal_id: String,
    state_store: crate::presentation::SharedStateStore,
    realm_tree_nodes: glory::Cage<Vec<RealmTreeNode>>,
    selected_realm_id: glory::Cage<String>,
    sync_cursor: glory::Cage<String>,
) {
    // Realm membership events are authored by the account/principal DID — the
    // server rejects any event whose `actor_id` differs from the authenticated
    // session actor
    // session actor (`actor_session_mismatch`). The local device DID is not the
    // session actor, so it must not be used here.
    let actor_id = principal_id.trim().to_owned();
    if actor_id.is_empty() {
        crate::components::feedback::toast_error("feedback.account_not_connected", vec![], None);
        return;
    }
    let current_nodes = realm_tree_nodes.get();
    let mut ids_to_forget = descendant_node_ids(&current_nodes, &realm_id);
    if ids_to_forget.is_empty() {
        ids_to_forget.push(realm_id.clone());
    }
    let realm_label = short_protocol_id(&realm_id);
    crate::components::feedback::toast_info(
        "feedback.realm_leaving",
        vec![("realm", realm_label.clone())],
    );
    let generation = context.session_generation.get_untracked();
    let account = context.active_account.get_untracked();
    let owner = scope.downgrade();
    if let Err(error) = scope.spawn(async move {
        let realm_for_api = realm_id.clone();
        match crate::transport::auth::with_event_submitter(&base_url, api_token, |sub| async move {
            crate::transport::realm_write::leave_realm(&sub, &realm_for_api, &actor_id).await
        })
        .await
        {
            _ if owner.upgrade().is_none() || !context.session_matches(generation, &account) => {}
            Ok(_) => {
                if owner.upgrade().is_none() || !context.session_matches(generation, &account) {
                    return;
                }
                let forgotten_ids = ids_to_forget.into_iter().collect::<BTreeSet<_>>();
                for id in &forgotten_ids {
                    state_store.write(|store| store.forget_realm_tree_projection(id));
                    // The shared membership was what authorized reading other
                    // members' global Profiles there; once it is gone those rows
                    // must stop rendering.
                    if let Ok(realm_id) = arkret_sdk::RealmId::new(id.clone()) {
                        crate::identity::contact_profile::forget_realm(&realm_id);
                    }
                }
                realm_tree_nodes
                    .revise(|current| current.retain(|node| !forgotten_ids.contains(&node.id)));
                if forgotten_ids.contains(&selected_realm_id.get()) {
                    selected_realm_id.revise(|current| *current = String::new());
                }
                sync_cursor.revise(|current| *current = String::new());
                crate::components::feedback::toast_success(
                    "feedback.realm_left",
                    vec![("realm", realm_label)],
                );
            }
            Err(err) => crate::components::feedback::toast_error(
                "feedback.realm_leave_failed",
                vec![("realm", realm_label)],
                Some(err.display_diagnostic()),
            ),
        }
    }) {
        scope.report_error(error);
    }
}

/// Advisory permissions for this Realm's menu. Submission is authorized by the Station.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SidebarRowRealmPerms {
    pub(super) can_add_member: bool,
}

fn refresh_sidebar_row_perms(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    realm_id: String,
    perms_cache: glory::Cage<BTreeMap<String, SidebarRowRealmPerms>>,
    request: glory::Cage<u64>,
) {
    request.revise(|serial| *serial = serial.wrapping_add(1));
    let serial = request.get_untracked();
    perms_cache.revise(|cache| cache.remove(&realm_id));
    let actor = super::principal_id_owned(context.principal_id.get());
    let token = context.token.get();
    if token.trim().is_empty() || actor.trim().is_empty() || realm_id.trim().is_empty() {
        return;
    }
    let Ok(api) =
        crate::transport::auth::authed_api_with_sync(&context.base_url.get(), token, None)
    else {
        return;
    };
    let Ok(http) = api.sdk_http_client() else {
        return;
    };
    let generation = context.session_generation.get_untracked();
    let account = context.active_account.get_untracked();
    let owner = scope.downgrade();
    if let Err(error) = scope.spawn(async move {
        let allowed = |action: &'static str| {
            let check = crate::transport::realm_read::authz_check(&http, &actor, action, &realm_id);
            async move {
                check
                    .await
                    .as_ref()
                    .is_ok_and(crate::transport::realm_read::authz_allowed)
            }
        };
        let can_add_member = allowed(CapabilityActionId::INVITE_CREATE).await;
        if owner.upgrade().is_some()
            && request.get_untracked() == serial
            && context.session_matches(generation, &account)
        {
            perms_cache
                .revise(|cache| cache.insert(realm_id, SidebarRowRealmPerms { can_add_member }));
        }
    }) {
        scope.report_error(error);
    }
}

pub(super) fn delete_sidebar_contact(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    base_url: String,
    api_token: String,
    peer: String,
    state_store: crate::presentation::SharedStateStore,
    direct_contact_rows: glory::Cage<Vec<crate::models::ContactView>>,
    direct_contacts_loaded: glory::Cage<bool>,
) {
    let peer_label = serde_json::from_str::<arkret_sdk::ActorId>(&peer)
        .map(|actor| match actor {
            arkret_sdk::ActorId::Account { account_id } => state_store
                .read(|store| crate::views::helpers::account_display_label(store, &account_id)),
            arkret_sdk::ActorId::Service { service_id } => state_store.read(|store| {
                crate::views::helpers::actor_display_label(store, service_id.as_str())
            }),
            arkret_sdk::ActorId::Realm { realm_actor_id } => state_store.read(|store| {
                crate::views::helpers::actor_display_label(store, &realm_actor_id.to_string())
            }),
        })
        .unwrap_or_else(|_| crate::views::helpers::short_protocol_id(&peer));
    crate::components::feedback::toast_info(
        "feedback.contact_deleting",
        vec![("name", peer_label.clone())],
    );
    let generation = context.session_generation.get_untracked();
    let account = context.active_account.get_untracked();
    let owner = scope.downgrade();
    if let Err(error) = scope.spawn(async move {
        let peer_for_api = peer.clone();
        match crate::transport::auth::with_authed_sdk_client(
            &base_url,
            api_token,
            |http| async move {
                crate::transport::account::tombstone_contact(&http, &peer_for_api, false).await
            },
        )
        .await
        {
            _ if owner.upgrade().is_none() || !context.session_matches(generation, &account) => {}
            Ok(_) => {
                if owner.upgrade().is_none() || !context.session_matches(generation, &account) {
                    return;
                }
                let next_rows: Vec<_> = direct_contact_rows
                    .get()
                    .into_iter()
                    .filter(|row| row.peer.contact_actor_id().to_string() != peer)
                    .collect();
                state_store.write(|store| store.replace_accepted_human_contacts(&next_rows));
                direct_contact_rows.revise(|current| *current = next_rows);
                direct_contacts_loaded.revise(|current| *current = true);
                crate::components::feedback::toast_success(
                    "feedback.contact_deleted",
                    vec![("name", peer_label)],
                );
            }
            Err(err) => crate::components::feedback::toast_error(
                "feedback.contact_delete_failed",
                vec![("name", peer_label)],
                Some(err.display_diagnostic()),
            ),
        }
    }) {
        scope.report_error(error);
    }
}

/// One-shot push-token provider bootstrap.
///
/// Runs once on first App render. On wasm32 we install
/// `WebPushTokenProvider::new()` (drives the service-worker +
/// `pushManager.subscribe` path described in `push.rs::WebPushTokenProvider`).
/// On native builds we install `FcmPushTokenProvider` / `ApnsPushTokenProvider`.
/// The host adapter supplies the actual OS token through
/// `set_fcm_push_token` / `set_apns_push_token` after Firebase/APNs returns
/// it; local dev can inject the same token via env vars. Subsequent renders
/// short-circuit via `OnceLock` semantics inside `set_push_token_provider`.
pub(super) fn ensure_default_push_token_provider() {
    if crate::push::push_token_provider().is_some() {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    {
        crate::push::set_push_token_provider(std::sync::Arc::new(
            crate::push::WebPushTokenProvider::new(),
        ));
    }
    #[cfg(all(not(target_arch = "wasm32"), target_os = "android"))]
    {
        crate::push::set_push_token_provider(std::sync::Arc::new(
            crate::push::FcmPushTokenProvider,
        ));
    }
    #[cfg(all(not(target_arch = "wasm32"), target_os = "ios"))]
    {
        crate::push::set_push_token_provider(std::sync::Arc::new(
            crate::push::ApnsPushTokenProvider,
        ));
    }
    #[cfg(all(
        not(target_arch = "wasm32"),
        not(target_os = "android"),
        not(target_os = "ios")
    ))]
    {
        // Desktop / server builds: install the FCM provider as the
        // safe default. It reads `INKSON_FCM_PUSH_TOKEN`,
        // `FCM_PUSH_TOKEN`, or `CHASK_PUSH_KEY` for local bridge
        // testing, and otherwise reports "no token" without emitting a
        // placeholder to the gateway.
        crate::push::set_push_token_provider(std::sync::Arc::new(
            crate::push::FcmPushTokenProvider,
        ));
    }
}

use std::rc::Rc;

use glory::prelude::*;
use glory::render::{EventKind, Role, SemanticId, Semantics};

use super::session_shell::{action, block, icon_action};
use super::shell_state::ShellState;
use crate::presentation::widgets::*;
use crate::presentation::{InksonContext, View};
use crate::routes::Route;

fn icon_link(
    context: Rc<InksonContext>,
    route: Route,
    class: impl Into<Vary<String>>,
    label: impl Into<Vary<String>>,
    icon: &str,
) -> View {
    Box::new(
        internal_link()
            .target(route.to_string())
            .class(class)
            .name(label)
            .fill(crate::components::ui_icon(icon))
            .on(EventKind::Activate, move |_| {
                context.navigate(route.clone())
            }),
    )
}

fn load_sidebar_contacts(scope: &Scope, context: &Rc<InksonContext>, ui: &Rc<ShellState>) {
    if context.token.get_untracked().trim().is_empty() {
        return;
    }
    load_direct_contacts_and_agents_for_sidebar(
        scope,
        context.clone(),
        context.base_url.get_untracked(),
        context.token.get_untracked(),
        context.state_store.clone(),
        context.contact_rows,
        ui.contacts_loaded,
        ui.agents,
        ui.agents_loaded,
    );
}

pub(super) fn is_agents_route(route: &Route) -> bool {
    matches!(route, Route::SettingsSection { section, .. } if section == "agents")
}

mod private_chats;

pub(super) fn workspace_list_kind(route: &Route) -> Option<bool> {
    match route {
        Route::PrivateChats | Route::NewPrivateChat | Route::DirectConversation { .. } => {
            Some(true)
        }
        Route::RealmsManage
        | Route::Realm { .. }
        | Route::ChatThread { .. }
        | Route::Chat { .. }
        | Route::Kanban
        | Route::KanbanRealm { .. }
        | Route::KanbanBoard { .. }
        | Route::KanbanBoardTask { .. }
        | Route::KanbanTask { .. }
        | Route::RealmMembers { .. }
        | Route::RealmAdmin { .. }
        | Route::RealmAdminSection { .. }
        | Route::Setup
        | Route::SetupSection { .. } => Some(false),
        _ => None,
    }
}

pub(super) fn has_page_columns(route: &Route) -> bool {
    matches!(
        route,
        Route::Contacts
            | Route::Settings
            | Route::SettingsDevices
            | Route::SettingsDevicesPair
            | Route::SettingsRecovery
            | Route::SettingsSection { .. }
            | Route::NotificationsSettings
            | Route::Recovery
            | Route::Audit
            | Route::Developer
    )
}

pub(super) fn sidebar(scope: &Scope, context: Rc<InksonContext>, ui: Rc<ShellState>) -> View {
    let home_context = context.clone();
    let label = context.translated(scope, "app.brand.home");
    let brand = Box::new(
        internal_link()
            .class("rail-link rail-brand")
            .target(Route::Dashboard.to_string())
            .name(label)
            .fill((
                arkret_logo("rail-logo"),
                text().class("rail-label rail-brand-tooltip").content(label),
            ))
            .on(EventKind::Activate, move |_| {
                home_context.navigate(Route::Dashboard)
            }),
    ) as View;
    let mut links = vec![brand];
    let inbox = scope.bond({
        let context = context.clone();
        move || NavigationNotifications::current(&context)
    });
    for (target, label, icon, section) in [
        (Route::RealmsManage, "nav.realms", "grid-2x2", "realms"),
        (
            Route::PrivateChats,
            "nav.private_chats",
            "message",
            "private-chats",
        ),
        (Route::Contacts, "nav.contacts", "users", "contacts"),
        (
            Route::SettingsSection {
                section: "agents".into(),
                filter: String::new(),
            },
            "settings.section.agents",
            "bot",
            "agents",
        ),
        (Route::Settings, "nav.settings", "settings", "settings"),
    ] {
        if section == "settings" {
            let primary = std::mem::take(&mut links);
            links.push(block("rail-primary", primary));
            let shortcuts = ui.shortcut_open;
            let label = context.translated(scope, "shortcuts.title");
            links.push(block(
                "rail-tools",
                vec![
                    super::command_palette::search_trigger(scope, &context, ui.clone()),
                    Box::new(
                        sapid::button()
                            .unstyled()
                            .class("rail-link rail-shortcuts")
                            .name(label)
                            .fill((
                                crate::components::icons::rail_icon("keyboard"),
                                text().class("rail-label").content(label),
                            ))
                            .on_press(move || shortcuts.revise(|value| *value = !*value)),
                    ),
                ],
            ));
        }
        let route = context.route;
        let class = scope.bond(move || {
            let route = route.get();
            let active = match section {
                "agents" => is_agents_route(&route),
                "private-chats" => workspace_list_kind(&route) == Some(true),
                "contacts" => matches!(route, Route::Contacts | Route::ContactsManage),
                "realms" => workspace_list_kind(&route) == Some(false),
                _ => {
                    !is_agents_route(&route)
                        && (route.settings_section().is_some() || matches!(route, Route::Settings))
                }
            };
            format!(
                "rail-link rail-{section}{}",
                if active { " is-active" } else { "" }
            )
        });
        let destination = scope.bond({
            let context = context.clone();
            move || {
                if section != "realms" {
                    return target.clone();
                }
                context.state_revision.get();
                if !inbox.get().badge("realms", 0).is_empty() {
                    return Route::RealmsManage;
                }
                navigation_model(&context, &Route::RealmsManage, "")
                    .filtered_realm_tree
                    .into_iter()
                    .find(|item| item.node.kind == crate::models::RealmTreeNodeKind::Realm)
                    .map_or(Route::RealmsManage, |item| Route::Realm {
                        realm_id: item.node.projection_realm_id().to_owned(),
                    })
            }
        });
        let rail_context = context.clone();
        let realm_query = ui.realm_query;
        let name = context.translated(scope, label);
        let settings_context = context.clone();
        let badge = scope.bond(move || {
            inbox.get().badge(
                section,
                if section == "settings" {
                    crate::navigation_notifications::settings_actions(&settings_context).len()
                } else {
                    0
                },
            )
        });
        let accessible_context = context.clone();
        let accessible = scope.bond(move || {
            let model = inbox.get();
            let label = name.get();
            if badge.get().is_empty() {
                return label;
            }
            let details = match section {
                "realms" => format!(
                    "{} {} · {} {}",
                    model.invites.len(),
                    accessible_context.tr("attention.invites"),
                    model.realms.len(),
                    accessible_context.tr("attention.unread_realms")
                ),
                "private-chats" => format!(
                    "{} {}",
                    model.chats.len(),
                    accessible_context.tr("attention.unread_chats")
                ),
                "contacts" => format!(
                    "{} {}",
                    model.contacts,
                    accessible_context.tr("attention.requests")
                ),
                "agents" => format!(
                    "{} {}",
                    model.approvals,
                    accessible_context.tr("attention.approvals")
                ),
                _ if badge.get() == "•" => accessible_context.tr("attention.unread"),
                _ => format!(
                    "{} {}",
                    badge.get(),
                    accessible_context.tr("attention.actions")
                ),
            };
            format!("{label} · {details}")
        });
        links.push(Box::new(
            internal_link()
                .target(scope.bond(move || destination.get().to_string()))
                .class(class)
                .name(accessible)
                .semantics(scope.bond(move || {
                    Some(Box::new(Semantics {
                        current: class
                            .get()
                            .contains("is-active")
                            .then_some(glory::render::Current::Page),
                        ..Default::default()
                    }))
                }))
                .fill(glory::ui::group().fill((
                    crate::components::icons::rail_icon(icon),
                    reactive_distinct(badge, |_, value| {
                        if value.is_empty() {
                            empty()
                        } else {
                            paragraph("rail-notification-badge", value)
                        }
                    }),
                    text().class("rail-label").content(accessible),
                )))
                .on(EventKind::Activate, move |_| {
                    let target = destination.get_untracked();
                    if section == "realms" {
                        realm_query.revise(String::clear);
                    }
                    if let Route::Realm { realm_id } = target {
                        open_sidebar_realm(&rail_context, realm_id);
                    } else {
                        rail_context.navigate(target);
                        if !badge.get_untracked().is_empty() {
                            rail_context
                                .workspace_navigation
                                .list_expanded
                                .revise(|value| *value = true);
                            rail_context.workspace_navigation.show_list();
                        }
                    }
                }),
        ) as View);
    }
    links.push(super::session_shell::account_rail_link(
        scope,
        context.clone(),
    ));
    Box::new(
        view()
            .class("sidebar navigation-rail")
            .role(Role::Navigation)
            .name(context.translated(scope, "app.nav.main_navigation"))
            .fill(links),
    )
}

pub(super) fn workspace_list(
    scope: &Scope,
    context: Rc<InksonContext>,
    ui: Rc<ShellState>,
) -> View {
    let kind = scope.bond({
        let context = context.clone();
        move || {
            let route = context.route.get();
            (workspace_list_kind(&route), route == Route::NewPrivateChat)
        }
    });
    reactive_distinct(kind, move |scope, (kind, picking)| {
        let Some(direct) = kind else {
            return empty();
        };
        if direct {
            load_sidebar_contacts(scope, &context, &ui);
        }
        let (value, label, title) = if picking {
            (
                ui.contact_query,
                "sidebar.search_contacts",
                "direct.new_chat",
            )
        } else if direct {
            (
                scope.cage(String::new()),
                "direct.search_chats",
                "nav.private_chats",
            )
        } else {
            (ui.realm_query, "sidebar.search_realms", "nav.realms")
        };
        let toolbar_action = if direct {
            icon_link(
                context.clone(),
                if picking {
                    Route::Contacts
                } else {
                    Route::NewPrivateChat
                },
                "sidebar-toolbar-action",
                context.translated(
                    scope,
                    if picking {
                        "contacts.empty_add"
                    } else {
                        "direct.new_chat"
                    },
                ),
                "plus",
            )
        } else {
            let create = context.clone();
            let join = context.clone();
            block(
                "realm-list-actions",
                vec![Box::new(
                    sapid::dropdown_menu("realms-actions")
                        .unstyled()
                        .class("realm-row-actions-panel realm-list-actions-menu")
                        .width(208.0)
                        .label(context.translated(scope, "app.sidebar.realm_actions"))
                        .trigger_content(crate::components::ui_icon("more-horizontal"))
                        .position(
                            glory::render::AnchorPlacement::new(
                                glory::render::AnchorSide::Bottom,
                                glory::render::AnchorAlign::End,
                            )
                            .gap(4.),
                        )
                        .item(
                            sapid::menu_item("create")
                                .class("sidebar-row-menu-item")
                                .label(context.translated(scope, "setup.new_realm"))
                                .on_activate(move || {
                                    create.navigate(Route::SetupSection {
                                        section: "realms".into(),
                                    })
                                }),
                        )
                        .item(
                            sapid::menu_item("join")
                                .class("sidebar-row-menu-item")
                                .label(context.translated(scope, "app.sidebar.join_realm"))
                                .on_activate(move || {
                                    join.navigate(Route::RealmsManage);
                                    join.workspace_navigation.open_detail();
                                }),
                        ),
                )],
            )
        };
        let rows = if picking {
            contacts(scope, context.clone(), ui.clone())
        } else if direct {
            private_chats::list(scope, context.clone(), ui.clone(), value)
        } else {
            realm_rows(scope, context.clone(), ui.clone())
        };
        let paging = if direct {
            empty()
        } else {
            reactive_distinct(
                scope.bond({
                    let context = context.clone();
                    move || {
                        let _ = context.state_revision.get();
                        context
                            .state_store
                            .read(|store| store.sync_realm_list_after().is_some())
                    }
                }),
                {
                    let context = context.clone();
                    move |scope, available| {
                        if !available {
                            return empty();
                        }
                        let next = context.clone();
                        action(
                            "sidebar-toolbar-action",
                            context.translated(scope, "directory.load_more_realms"),
                            move || {
                                next.state_store
                                    .write(|store| store.request_next_sync_realm_list_page())
                            },
                        )
                    }
                },
            )
        };
        workspace_list_pane(
            scope,
            &context,
            if direct { "direct" } else { "realms" },
            block(
                "workspace-list",
                vec![
                    navigation_heading(
                        scope,
                        context.clone(),
                        if direct {
                            "direct-navigation-search"
                        } else {
                            "realms-navigation-search"
                        },
                        heading(2, "workspace-list-title", context.translated(scope, title)),
                        label,
                        value,
                        vec![toolbar_action],
                    ),
                    block(
                        "workspace-list-rows",
                        vec![
                            if direct {
                                empty()
                            } else {
                                notifications::realm_notices(scope, context.clone())
                            },
                            rows,
                            paging,
                        ],
                    ),
                ],
            ),
        )
    })
}

fn realm_link_with_description(
    scope: &Scope,
    key: &str,
    description: String,
    link: glory::ui::Link,
) -> View {
    let id = match glory::render::SemanticId::new(format!("{key}-description")) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    Box::new(
        glory::ui::group().fill((
            link.semantics(Some(Box::new(glory::render::Semantics {
                described_by: Some(id.clone()),
                ..Default::default()
            }))),
            glory::ui::text()
                .class("sr-only realm-security-description")
                .content(description)
                .semantics(Some(Box::new(glory::render::Semantics {
                    id: Some(id),
                    ..Default::default()
                }))),
        )),
    )
}

fn open_sidebar_realm(context: &InksonContext, realm_id: String) {
    context
        .selected_realm_id
        .revise(|value| *value = realm_id.clone());
    context.navigate(Route::Realm { realm_id });
}

fn realm_rows(scope: &Scope, context: Rc<InksonContext>, ui: Rc<ShellState>) -> View {
    let permission_request = scope.cage(0_u64);
    let source = scope.bond({
        let context = context.clone();
        let ui = ui.clone();
        move || {
            // Sync revisions can arrive between pointer-down and activation.
            // Compare the rendered tree so unrelated updates retain its controls.
            context.state_revision.get();
            let route = context.route.get();
            let model = navigation_model(&context, &route, &ui.realm_query.get());
            let activity = NavigationNotifications::current(&context).realms;
            let unlisted = activity
                .iter()
                .filter(|(id, _)| {
                    !context
                        .realm_tree_nodes
                        .get_untracked()
                        .iter()
                        .any(|node| &node.id == *id)
                })
                .map(|(id, items)| (id.clone(), items.clone()))
                .collect::<Vec<_>>();
            let items = context.state_store.read(|store| {
                let remarks = store.realm_remarks();
                let security = store.realm_security_states();
                model
                    .filtered_realm_tree
                    .into_iter()
                    .map(|item| {
                        let remark = remarks.get(&item.node.id).cloned();
                        let encrypted = security
                            .get(item.node.projection_realm_id())
                            .copied()
                            .flatten();
                        let notices = if item.node.kind == crate::models::RealmTreeNodeKind::Realm {
                            activity.get(&item.node.id).cloned().unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        (item, remark, encrypted, notices)
                    })
                    .collect::<Vec<_>>()
            });
            (
                model.active_projection_realm_id,
                model.collaboration_nodes.is_empty(),
                items,
                context.locale.get(),
                super::route_uses_realm_context(&route),
                unlisted,
            )
        }
    });
    let viewed_realm = scope.bond(move || {
        let projection = source.get();
        if projection.4 {
            projection.0
        } else {
            String::new()
        }
    });
    let expanded_realms = ui.expanded_realms;
    scope.effect({
        let context = context.clone();
        let previous_navigation = std::cell::RefCell::new(None);
        move || {
            let realm = viewed_realm.get();
            let navigation = (context.route.get(), realm.clone());
            if previous_navigation.borrow().as_ref() == Some(&navigation) {
                return;
            }
            *previous_navigation.borrow_mut() = Some(navigation);
            // Open the destination on navigation, while allowing manual folds
            // to survive ordinary sync/permission updates on the same page.
            if realm.is_empty() || expanded_realms.get_untracked().contains(&realm) {
                return;
            }
            expanded_realms.revise(|expanded| {
                expanded.insert(realm);
            });
            realm_expansion::save(&context, &expanded_realms.get_untracked());
        }
    });
    reactive_distinct(source, move |scope, projection| {
        let (active_realm_id, tree_empty, items, _, _, unlisted) = projection;
        let mut rows = Vec::new();
        for (item, remark, encrypted, notices) in items {
            let node = item.node;
            let id = node.id.clone();
            let target = node.projection_realm_id().to_owned();
            let label = remark
                .as_ref()
                .map(|remark| remark.display_name(&node.title).to_owned())
                .unwrap_or_else(|| node.title.clone());
            let class =
                if node.kind == crate::models::RealmTreeNodeKind::Realm && active_realm_id == id {
                    "sidebar-nav-item realm-tree-item is-active sidebar-row-main"
                } else {
                    "sidebar-nav-item realm-tree-item sidebar-row-main"
                };
            let mut badges = Vec::new();
            if remark
                .as_ref()
                .is_some_and(|remark| !remark.local_name.is_empty())
            {
                badges.push(paragraph(
                    "pill muted xs",
                    context.translated(scope, "app.sidebar.remark"),
                ));
            }
            if remark.as_ref().is_some_and(|remark| remark.pinned) {
                badges.push(block(
                    "pill muted xs realm-pin-badge",
                    vec![crate::components::ui_icon("pin")],
                ));
            }
            if item.descendant_count > 0 && node.kind == crate::models::RealmTreeNodeKind::Realm {
                badges.push(paragraph(
                    "pill muted xs",
                    item.descendant_count.to_string(),
                ));
            } else if node.kind != crate::models::RealmTreeNodeKind::Realm {
                badges.push(paragraph(
                    "pill muted xs",
                    context.translated(scope, "friendly.space"),
                ));
            }
            let mut content = if node.kind == crate::models::RealmTreeNodeKind::Realm {
                vec![block(
                    "realm-sidebar-title",
                    vec![
                        paragraph("truncate realm-sidebar-name", label.clone()),
                        crate::components::realm_security_indicator(
                            scope,
                            context.clone(),
                            encrypted,
                            true,
                            &id,
                        ),
                    ],
                )]
            } else {
                vec![
                    block(
                        "sidebar-nav-icon",
                        vec![crate::components::ui_icon("folder")],
                    ),
                    paragraph("grow truncate", label.clone()),
                ]
            };
            content.extend(badges);
            let description = if node.kind == crate::models::RealmTreeNodeKind::Realm {
                context.tr(crate::components::EncryptionState::from_verified(encrypted).title_key())
            } else {
                context.tr("friendly.space")
            };
            use sha2::Digest;
            let hint_key = format!(
                "realm-security-{}",
                &hex::encode(sha2::Sha256::digest(id.as_bytes()))[..24]
            );
            let main = realm_link_with_description(
                scope,
                &hint_key,
                description,
                internal_link()
                    .class(format!("{class} sidebar-row-depth-{}", item.depth.min(6)))
                    .target(
                        Route::Realm {
                            realm_id: target.clone(),
                        }
                        .to_string(),
                    )
                    .name(label.clone())
                    .fill(content)
                    .on(EventKind::Activate, {
                        let context = context.clone();
                        let realm = target.clone();
                        move |_| {
                            if !expanded_realms.get_untracked().contains(&realm) {
                                expanded_realms.revise(|expanded| {
                                    expanded.insert(realm.clone());
                                });
                                realm_expansion::save(&context, &expanded_realms.get_untracked());
                            }
                            open_sidebar_realm(&context, realm.clone());
                        }
                    }),
            );
            let menu_key = format!("realm:{id}");
            let weak = scope.downgrade();
            let show_context = context.clone();
            let show_ui = ui.clone();
            let key = menu_key;
            let realm = target.clone();
            let selected = ui.row_menu;
            let open_key = key.clone();
            let open = scope.bond(move || selected.get().as_ref() == Some(&open_key));
            let change_open = move |open: bool| {
                if !open {
                    selected.revise(|value| {
                        if value.as_ref() == Some(&key) {
                            *value = None;
                        }
                    });
                    return;
                }
                selected.revise(|value| *value = Some(key.clone()));
                if let Some(scope) = weak.upgrade() {
                    refresh_sidebar_row_perms(
                        &scope,
                        show_context.clone(),
                        realm.clone(),
                        show_ui.row_perms,
                        permission_request,
                    );
                }
            };
            let menu_context = context.clone();
            let pending_leave = ui.pending_leave;
            let invite_realm = ui.invite_realm;
            let perms = ui.row_perms;
            let realm_node = node.clone();
            let folder_label = label.clone();
            let build_menu = move |scope: &Scope| {
                let mut actions = Vec::new();
                let link_context = menu_context.clone();
                let menu_link = move |scope: &Scope, route: Route, label: &str, icon: &str| {
                    let context = link_context.clone();
                    let label = context.translated(scope, label);
                    Box::new(
                        internal_link()
                            .target(route.to_string())
                            .class("sidebar-row-menu-item")
                            .name(label)
                            .fill((crate::components::ui_icon(icon), plain(label)))
                            .on(EventKind::Activate, move |_| {
                                selected.revise(|value| *value = None);
                                context.navigate(route.clone());
                            }),
                    ) as View
                };
                if realm_node.kind == crate::models::RealmTreeNodeKind::Realm {
                    let context = menu_context.clone();
                    let id = id.clone();
                    let existing = remark.clone();
                    let next = !existing.as_ref().is_some_and(|remark| remark.pinned);
                    actions.push(realm_menu_button(
                        "sidebar-row-menu-item",
                        context.translated(scope, if next { "realm.pin" } else { "realm.unpin" }),
                        "pin",
                        move || {
                            selected.revise(|value| *value = None);
                            toggle_sidebar_realm_pin(
                                context.clone(),
                                id.clone(),
                                existing.clone(),
                                next,
                                context.state_store.clone(),
                                context.base_url.get(),
                                context.token.get(),
                            )
                        },
                    ));
                }
                if realm_node.kind == crate::models::RealmTreeNodeKind::Realm {
                    for (label, icon, route) in [
                        (
                            "kanban.ui.new_board",
                            "board",
                            Route::KanbanRealm {
                                realm_id: target.clone(),
                            },
                        ),
                        (
                            "chat.new_chat",
                            "message",
                            Route::Chat {
                                realm_id: target.clone(),
                                message: String::new(),
                            },
                        ),
                    ] {
                        let context = menu_context.clone();
                        actions.push(realm_menu_button(
                            "sidebar-row-menu-item",
                            context.translated(scope, label),
                            icon,
                            move || {
                                selected.revise(|value| *value = None);
                                context.navigate_to_create(route.clone());
                            },
                        ));
                    }
                } else {
                    let context = menu_context.clone();
                    let parent = realm_node.id.clone();
                    let home = target.clone();
                    actions.push(realm_menu_button(
                        "sidebar-row-menu-item",
                        menu_context.translated(scope, "setup.space.new_space"),
                        "folder",
                        move || {
                            context
                                .selected_realm_id
                                .revise(|value| *value = home.clone());
                            context
                                .new_space_context_node
                                .revise(|value| *value = parent.clone());
                            selected.revise(|value| *value = None);
                            context.navigate(Route::SetupSection {
                                section: "new-space".into(),
                            });
                        },
                    ));
                }
                let permission = scope.bond({
                    let target = target.clone();
                    move || perms.with(|cache| cache.get(&target).copied().unwrap_or_default())
                });
                let realm = target.clone();
                actions.push(menu_link(
                    scope,
                    Route::RealmMembers { realm_id: realm },
                    "realm_admin.members",
                    "users",
                ));
                let realm = target.clone();
                let invite_context = menu_context.clone();
                actions.push(reactive_distinct(permission, move |scope, permission| {
                    if !permission.can_add_member {
                        return empty();
                    }
                    let realm = realm.clone();
                    realm_menu_button(
                        "sidebar-row-menu-item",
                        invite_context.translated(scope, "realm_admin.roster.invite_member"),
                        "user-plus",
                        move || {
                            selected.revise(|value| *value = None);
                            invite_realm.revise(|value| *value = Some(realm.clone()));
                        },
                    )
                }));
                let realm = target.clone();
                // Navigation is available to Realm members independently of
                // the capability to author a Realm profile update.
                actions.push(menu_link(
                    scope,
                    Route::RealmAdmin { realm_id: realm },
                    "realm.settings",
                    "settings",
                ));
                if realm_node.kind == crate::models::RealmTreeNodeKind::Realm {
                    let pending = pending_leave;
                    let id = target.clone();
                    let name = label.clone();
                    actions.push(realm_menu_button(
                        "sidebar-row-menu-item danger",
                        menu_context.translated(scope, "realm_admin.leave_realm"),
                        "log-out",
                        move || {
                            selected.revise(|value| *value = None);
                            pending.revise(|value| *value = Some((id.clone(), name.clone())));
                        },
                    ));
                }
                block("realm-row-actions-list", actions)
            };
            let popover = sapid::popover(format!("{hint_key}-actions"))
                .unstyled()
                .class("realm-row-actions-panel")
                .label(context.translated(scope, "app.sidebar.realm_actions"))
                .open(open)
                .on_open_change(change_open)
                .show_close(false)
                .width(sapid::PopoverWidth::Px(188.0))
                .placement(
                    glory::render::AnchorPlacement::new(
                        glory::render::AnchorSide::Bottom,
                        glory::render::AnchorAlign::End,
                    )
                    .gap(4.0),
                )
                .trigger_content(|| crate::components::ui_icon("more-horizontal"))
                .content(move || {
                    let build_menu = build_menu.clone();
                    glory::ui::widget(move |scope| build_menu(scope).show_in(scope))
                });
            let realm_id = node.id.clone();
            let expanded = scope.bond(move || expanded_realms.get().contains(&realm_id));
            let mut row_controls = Vec::new();
            if node.kind == crate::models::RealmTreeNodeKind::Realm {
                let realm = node.id.clone();
                let folder_name = scope.bond({
                    let context = context.clone();
                    let label = folder_label.clone();
                    move || {
                        context.locale.get();
                        format!(
                            "{}: {label}",
                            context.tr(if expanded.get() {
                                "app.sidebar.collapse_realm"
                            } else {
                                "app.sidebar.expand_realm"
                            })
                        )
                    }
                });
                let generation = context.session_generation.get_untracked();
                let account = context.active_account.get_untracked();
                let toggle = context.clone();
                row_controls.push(Box::new(
                    glory::ui::button()
                        .class("realm-folder-toggle")
                        .name(folder_name)
                        .semantics(scope.bond(move || {
                            Some(Box::new(glory::render::Semantics {
                                expanded: Some(expanded.get()),
                                ..Default::default()
                            }))
                        }))
                        .fill(vec![
                            crate::components::icons::ui_icon_with_class(
                                "chevron-right",
                                "ui-icon realm-folder-chevron",
                            ),
                            reactive_distinct(expanded, move |_, open| {
                                crate::components::icons::ui_icon_with_class(
                                    if open { "folder-open" } else { "folder" },
                                    "ui-icon realm-folder-icon",
                                )
                            }),
                        ])
                        .on(EventKind::Activate, move |_| {
                            if !toggle.session_matches(generation, &account) {
                                return;
                            }
                            expanded_realms.revise(|expanded| {
                                if !expanded.remove(&realm) {
                                    expanded.insert(realm.clone());
                                }
                            });
                            realm_expansion::save(&toggle, &expanded_realms.get_untracked());
                        }),
                ) as View);
            }
            row_controls.push(main);
            row_controls.push(block("realm-row-actions", vec![Box::new(popover)]));
            let mut realm_rows = vec![Box::new(
                glory::ui::view()
                    .class(format!(
                        "sidebar-row realm-action-row realm-folder-depth-{}{}",
                        item.depth.min(6),
                        if node.kind == crate::models::RealmTreeNodeKind::Realm {
                            " realm-has-folder"
                        } else {
                            ""
                        }
                    ))
                    .fill(row_controls),
            ) as View];
            if !notices.is_empty() {
                realm_rows.push(notifications::activities(
                    scope,
                    context.clone(),
                    notices,
                    false,
                ));
            }
            if node.kind == crate::models::RealmTreeNodeKind::Realm {
                let context = context.clone();
                realm_rows.push(reactive_distinct(expanded, move |scope, open| {
                    if open {
                        realm_contents::contents(scope, context.clone(), node.id.clone())
                    } else {
                        empty()
                    }
                }));
            }
            rows.push(block("sidebar-realm-group", realm_rows));
        }
        for (realm, notices) in unlisted {
            rows.push(stack(
                "sidebar-realm-group",
                vec![
                    paragraph("notice-title", short_protocol_id(&realm)),
                    notifications::activities(scope, context.clone(), notices, false),
                ],
            ));
        }
        if rows.is_empty() {
            rows.push(block(
                "sidebar-nav-item is-dim",
                vec![
                    crate::components::ui_icon("folder"),
                    plain(context.translated(
                        scope,
                        if tree_empty {
                            "sidebar.realms_empty"
                        } else {
                            "sidebar.realms_no_results"
                        },
                    )),
                ],
            ));
        }
        block("realm-tree-list", rows)
    })
}
fn realm_menu_button(
    class: &'static str,
    label: glory::Bond<String>,
    icon: &str,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(class)
            .name(label)
            .fill((crate::components::ui_icon(icon), plain(label)))
            .on_press(handler),
    )
}

fn direct_button(
    scope: &Scope,
    context: Rc<InksonContext>,
    ui: Rc<ShellState>,
    label: String,
    seed: String,
    blob: Option<String>,
    key: String,
    target: super::direct_open::DirectConversationTarget,
    destination: Option<Route>,
    enabled: bool,
    class: &str,
) -> View {
    let opening = ui.opening;
    let available = scope.bond(move || opening.get().is_none());
    let own_key = key.clone();
    let busy = scope.bond(move || opening.get().as_deref() == Some(own_key.as_str()));
    let is_agent = !matches!(
        &target,
        super::direct_open::DirectConversationTarget::Peer { .. }
    );
    let identity = match &target {
        super::direct_open::DirectConversationTarget::Peer { peer_id } => {
            match serde_json::from_str::<arkret_sdk::ActorId>(peer_id) {
                Ok(actor) => match actor.as_account_id() {
                    Some(account) => format!(
                        "Principal: {} · Station: {}",
                        account.principal_id, account.station_id
                    ),
                    None => peer_id.clone(),
                },
                Err(_) => peer_id.clone(),
            }
        }
        super::direct_open::DirectConversationTarget::OwnedAgent {
            agent_id,
            controller_principal_id,
        } => format!("Agent: {agent_id} · Controller: {controller_principal_id}"),
        super::direct_open::DirectConversationTarget::ContactAgent {
            agent_id,
            controller,
        } => format!("Agent: {agent_id} · Controller: {controller}"),
    };
    use sha2::Digest;
    let identity_id = match SemanticId::new(format!(
        "direct-recipient-{}",
        hex::encode(sha2::Sha256::digest(key.as_bytes()))
    )) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    let described_by = identity_id.clone();
    let semantics = scope.bond(move || {
        Some(Box::new(Semantics {
            busy: Some(busy.get()),
            described_by: Some(described_by.clone()),
            ..Default::default()
        }))
    });
    let name = scope.bond({
        let label = label.clone();
        let context = context.clone();
        move || {
            if busy.get() {
                format!("Opening chat with {label}")
            } else if enabled {
                format!("Chat with {label}")
            } else {
                context.tr("direct.unavailable")
            }
        }
    });
    let weak = scope.downgrade();
    let avatar = crate::components::generated_avatar::identity_avatar_inline(
        scope,
        context.clone(),
        crate::components::IdentityAvatarProps {
            seed,
            alt_text: label.clone(),
            blob_ref: blob,
            class: if is_agent {
                "sidebar-nav-icon contact-sidebar-agent-avatar avatar-img"
            } else {
                "sidebar-nav-icon contact-sidebar-user-avatar avatar-img"
            }
            .into(),
            test_id: None,
        },
    );
    let mut children: Vec<View> = vec![
        avatar,
        Box::new(text().class("grow truncate").content(label)),
    ];
    if is_agent {
        let context = context.clone();
        children.push(Box::new(
            text()
                .class("pill muted xs contact-sidebar-agent-badge")
                .content(scope.bond(move || {
                    context.tr(if busy.get() {
                        "app.sidebar.opening"
                    } else {
                        "app.sidebar.agent_badge"
                    })
                })),
        ));
    } else if let super::direct_open::DirectConversationTarget::Peer { peer_id } = &target
        && let Some(contact) = context
            .contact_rows
            .get_untracked()
            .iter()
            .find(|contact| contact.peer.contact_actor_id().to_string() == *peer_id)
    {
        let state = crate::models::contact_state_wire(contact.state).to_owned();
        let state_context = context.clone();
        children.push(Box::new(
            text()
                .class("pill muted xs contact-sidebar-state")
                .content(scope.bond(move || {
                    if busy.get() {
                        state_context.tr("app.sidebar.opening")
                    } else {
                        state.clone()
                    }
                })),
        ));
        if contact
            .bidirectional_scopes
            .contains(&arkret_sdk::contact_operations::ContactScope::DirectMessage)
        {
            children.push(Box::new(
                text()
                    .class("pill muted xs contact-sidebar-direct-badge")
                    .content(context.translated(scope, "app.sidebar.direct_badge")),
            ));
        }
        let principal = crate::models::contact_peer_id(contact).to_string();
        if let Some(remark) = context
            .state_store
            .read(|store| store.contact_remark(&principal))
        {
            if !remark.petname.trim().is_empty() {
                children.push(Box::new(
                    text()
                        .class("pill muted xs contact-sidebar-remark-badge")
                        .content(context.translated(scope, "app.sidebar.remark")),
                ));
            }
            if remark.pinned {
                children.push(Box::new(
                    text()
                        .class("pill muted xs realm-pin-badge contact-sidebar-pinned-badge")
                        .content(context.translated(scope, "contact.pinned")),
                ));
            }
        }
    }
    // The visible label remains short; assistive technology retains the complete recipient
    // identity.
    children.push(Box::new(
        text()
            .class("sr-only direct-recipient-identity")
            .content(identity)
            .semantics(Some(Box::new(Semantics {
                id: Some(identity_id),
                ..Default::default()
            }))),
    ));
    Box::new(
        glory::ui::button()
            .class(class.to_owned())
            .name(name)
            .semantics(semantics)
            .enabled(available)
            .fill(children)
            .on(EventKind::Activate, move |_| {
                if opening.get_untracked().is_some() {
                    return;
                }
                if !enabled {
                    crate::components::feedback::toast_info("direct.unavailable", vec![]);
                    return;
                }
                if let Some(route) = &destination {
                    context.navigate(route.clone());
                    return;
                }
                if weak.upgrade().is_some() {
                    opening.revise(|value| *value = Some(key.clone()));
                    super::direct_open::open_direct_conversation(
                        context.clone(),
                        context.base_url.get(),
                        context.token.get(),
                        context.state_store.clone(),
                        opening,
                        target.clone(),
                    );
                }
            }),
    )
}
fn contacts(scope: &Scope, context: Rc<InksonContext>, ui: Rc<ShellState>) -> View {
    let source = scope.bond({
        let context = context.clone();
        let ui = ui.clone();
        move || {
            (
                context.contact_rows.get(),
                ui.agents.get(),
                ui.contact_query.get(),
                ui.expanded_contacts.get(),
                context.principal_id.get(),
                context.account_primary_handle.get(),
                context.token.get(),
                context.account_avatar_display(),
                context.state_revision.get(),
                context.locale.get(),
            )
        }
    });
    reactive(
        source,
        move |scope, (contacts, agents, query, expanded, ..)| {
            let own_expanded = ui.own_agents_expanded;
            let query = query.trim().to_ascii_lowercase();
            let mut groups = Vec::new();
            let actor = super::principal_id_owned(context.principal_id.get());
            let own_label = if context.account_primary_handle.get().trim().is_empty() {
                context
                    .state_store
                    .read(|store| crate::views::helpers::actor_display_label(store, &actor))
            } else {
                context.account_primary_handle.get()
            };
            let show_own = !context.token.get().is_empty()
                && (sidebar_text_matches_query(&query, &[&actor, &own_label])
                    || agents.iter().any(|agent| {
                        sidebar_text_matches_query(
                            &query,
                            &[
                                agent.agent_id.as_str(),
                                agent.display_name.as_deref().unwrap_or_default(),
                                &agent.slug,
                            ],
                        )
                    }));
            let own_avatar = crate::components::generated_avatar::identity_avatar_inline(
                scope,
                context.clone(),
                crate::components::IdentityAvatarProps {
                    seed: actor.clone(),
                    alt_text: own_label.clone(),
                    blob_ref: Some(context.account_avatar_display())
                        .filter(|value| !value.is_empty()),
                    class: "sidebar-nav-icon contact-sidebar-user-avatar avatar-img".into(),
                    test_id: None,
                },
            );
            let mut own = vec![Box::new(
                sapid::button()
                    .unstyled()
                    .class("sidebar-nav-item contact-sidebar-row contact-sidebar-user-row contact-sidebar-self-row")
                    .name(scope.bond({
                        let context = context.clone();
                        move || {
                            context.tr(if own_expanded.get() {
                                "app.sidebar.hide_own_agents"
                            } else {
                                "app.sidebar.show_own_agents"
                            })
                        }
                    }))
                    .fill(vec![
                        own_avatar,
                        Box::new(text().class("sr-only contact-sidebar-self-identity").content(
                            context.active_account.get().map(|account| format!(
                                "Principal: {} · Station: {}",
                                account.authority.principal_id, account.authority.station_id
                            )).unwrap_or_default()
                        )),
                        Box::new(text().class("grow truncate").content(own_label)),
                        crate::components::self_attribution::self_attribution_badge_inline(
                            scope,
                            context.clone(),
                            crate::components::SelfAttributionBadgeProps {
                                test_id: Some("contact-sidebar-self-badge".into()),
                                ..Default::default()
                            },
                        ),
                        Box::new(
                            glory::ui::when(own_expanded, || {
                                crate::components::icons::ui_icon_with_class(
                                    "chevron-down",
                                    "ui-icon contact-agent-chevron contact-sidebar-self-agent-toggle",
                                )
                            })
                            .otherwise(|| {
                                crate::components::icons::ui_icon_with_class(
                                    "chevron-right",
                                    "ui-icon contact-agent-chevron",
                                )
                            }),
                        ),
                    ])
                    .on_press({
                        let expanded = ui.own_agents_expanded;
                        move || expanded.revise(|value| *value = !*value)
                    }),
            ) as View];
            own.push(reactive_distinct(own_expanded, {
                let context = context.clone();
                let ui = ui.clone();
                let agents = agents.clone();
                let query = query.clone();
                let actor = actor.clone();
                move |scope, expanded| {
                    if !expanded {
                        return empty();
                    }
                    let mut own_agents = Vec::new();
                    for agent in agents.iter().filter(|agent| {
                        sidebar_text_matches_query(
                            &query,
                            &[
                                agent.agent_id.as_str(),
                                agent.display_name.as_deref().unwrap_or_default(),
                                &agent.slug,
                            ],
                        )
                    }) {
                        let id = agent.agent_id.to_string();
                        let label = agent
                            .display_name
                            .clone()
                            .unwrap_or_else(|| agent.slug.clone());
                        own_agents.push(direct_button(
                            scope,
                            context.clone(),
                            ui.clone(),
                            label,
                            id.clone(),
                            agent.avatar_blob_ref.as_ref().map(ToString::to_string),
                            format!("owned-agent:{id}"),
                            super::direct_open::DirectConversationTarget::OwnedAgent {
                                agent_id: id,
                                controller_principal_id: actor.clone(),
                            },
                            None,
                            true,
                            "sidebar-nav-item contact-sidebar-agent-row",
                        ));
                    }
                    block("contact-agent-list contact-sidebar-self-agents", own_agents)
                }
            }));
            if show_own {
                groups.push(block(
                    "contact-sidebar-group is-self contact-sidebar-self-group",
                    own,
                ));
            }
            let contacts = context.state_store.read(|store| {
                super::shell_model::filter_and_sort_direct_contacts(
                    &contacts,
                    &query,
                    store,
                    &store.contact_remarks(),
                )
            });
            for contact in contacts {
                let peer = contact.peer.contact_actor_id().to_string();
                let principal = crate::models::contact_peer_id(&contact).to_string();
                let label = context
                    .state_store
                    .read(|store| crate::views::helpers::contact_peer_label(store, &contact));
                let can_resolve = contact.state == arkret_sdk::ContactState::Accepted
                    && (contact
                        .bidirectional_scopes
                        .iter()
                        .chain(contact.effective_scopes.iter().flatten())
                        .any(|scope| {
                            *scope == arkret_sdk::contact_operations::ContactScope::DirectMessage
                        })
                        || contact.direct_conversation.as_ref().is_some_and(|direct| {
                            direct.state == arkret_sdk::DirectConversationSummaryState::Found
                        }));
                let mut children = vec![direct_button(
                    scope,
                    context.clone(),
                    ui.clone(),
                    label.clone(),
                    peer.clone(),
                    None,
                    format!("contact:{peer}"),
                    super::direct_open::DirectConversationTarget::Peer {
                        peer_id: peer.clone(),
                    },
                    private_chats::summary_route(contact.direct_conversation.as_ref()),
                    can_resolve,
                    if can_resolve {
                        "sidebar-nav-item contact-sidebar-row sidebar-row-main direct-conversation-row"
                    } else {
                        "sidebar-nav-item contact-sidebar-row sidebar-row-main is-dim direct-conversation-row"
                    },
                )];
                let key = peer.clone();
                let selected = ui.expanded_contacts;
                if !contact.contact_agent_projections.is_empty() {
                    let count = contact.contact_agent_projections.len();
                    children.push(Box::new(
                        sapid::button()
                            .unstyled()
                            .class("pill muted xs contact-agent-count contact-sidebar-agent-toggle")
                            .label(crate::i18n::tr_args(
                                "app.sidebar.agent_count",
                                &[("count", count.to_string())],
                            ))
                            .on_press(move || {
                                selected.revise(|value| {
                                    if !value.remove(&key) {
                                        value.insert(key.clone());
                                    }
                                });
                            }),
                    ));
                }
                let source = ui.row_menu;
                let menu_key = format!("contact:{peer}");
                let menu_id = menu_key.clone();
                let contact_menu_button = icon_action(
                    "sidebar-row-menu-button",
                    "Contact actions",
                    "more-horizontal",
                    move || {
                        source.revise(|value| {
                            *value = if value.as_ref() == Some(&menu_id) {
                                None
                            } else {
                                Some(menu_id.clone())
                            }
                        })
                    },
                );
                let menu_context = context.clone();
                let menu_ui = ui.clone();
                let contact_label = label.clone();
                let contact_peer = peer.clone();
                let menu_contact = contact.clone();
                let contact_menu = reactive(ui.row_menu, move |scope, open| {
                    if open.as_deref() != Some(&menu_key) {
                        return empty();
                    }
                    let mut actions = Vec::new();
                    if menu_contact.state == arkret_sdk::ContactState::Accepted
                        && matches!(
                            &menu_contact.peer,
                            arkret_sdk::contact_operations::ContactPeer::Human { .. }
                        )
                    {
                        let context = menu_context.clone();
                        let id = principal.clone();
                        let existing = context.state_store.read(|store| store.contact_remark(&id));
                        let next = !existing.as_ref().is_some_and(|remark| remark.pinned);
                        actions.push(action(
                            "sidebar-row-menu-item",
                            context.translated(
                                scope,
                                if next { "contact.pin" } else { "contact.unpin" },
                            ),
                            move || {
                                toggle_sidebar_contact_pin(
                                    context.clone(),
                                    id.clone(),
                                    existing.clone(),
                                    next,
                                    context.state_store.clone(),
                                    context.base_url.get(),
                                    context.token.get(),
                                )
                            },
                        ));
                    }
                    let pending = menu_ui.pending_delete;
                    let peer = contact_peer.clone();
                    let label = contact_label.clone();
                    actions.push(action(
                        "sidebar-row-menu-item danger",
                        menu_context.translated(scope, "common.delete"),
                        move || {
                            pending.revise(|value| *value = Some((peer.clone(), label.clone())))
                        },
                    ));
                    block("sidebar-row-menu-panel", actions)
                });
                let row_menu = ui.row_menu;
                let host_key = format!("contact:{peer}");
                let host_class = scope.bond(move || {
                    if row_menu.get().as_deref() == Some(host_key.as_str()) {
                        "sidebar-row-menu-host is-open".to_owned()
                    } else {
                        "sidebar-row-menu-host".to_owned()
                    }
                });
                children.push(Box::new(
                    view()
                        .class(host_class)
                        .fill(vec![contact_menu_button, contact_menu]),
                ));
                let mut group = vec![block(
                    if contact.contact_agent_projections.is_empty() {
                        "sidebar-row contact-sidebar-action-row"
                    } else {
                        "sidebar-row contact-sidebar-action-row has-contact-agents"
                    },
                    children,
                )];
                if expanded.contains(&peer) || !query.is_empty() {
                    let controller = match &contact.peer {
                        arkret_sdk::contact_operations::ContactPeer::Human { account_id } => {
                            serde_json::to_string(account_id)
                        }
                        arkret_sdk::contact_operations::ContactPeer::Agent {
                            controller_account_id,
                            ..
                        } => serde_json::to_string(controller_account_id),
                    }
                    .unwrap_or_default();
                    let agents = contact
                        .contact_agent_projections
                        .iter()
                        .map(|agent| {
                            let id = agent.actor_id.to_string();
                            let label = agent
                                .display_name
                                .clone()
                                .or_else(|| agent.agent_slug.clone())
                                .unwrap_or_else(|| short_protocol_id(&id));
                            direct_button(
                                scope,
                                context.clone(),
                                ui.clone(),
                                label,
                                id.clone(),
                                agent.avatar_blob_ref.as_ref().map(ToString::to_string),
                                format!("contact-agent:{id}"),
                                super::direct_open::DirectConversationTarget::ContactAgent {
                                    agent_id: id,
                                    controller: controller.clone(),
                                },
                                private_chats::summary_route(agent.direct_conversation.as_ref()),
                                true,
                                "sidebar-nav-item contact-sidebar-agent-row",
                            )
                        })
                        .collect();
                    group.push(block(
                        "contact-agent-list contact-sidebar-contact-agents",
                        agents,
                    ));
                }
                groups.push(block("contact-sidebar-group", group));
            }
            block("contact-sidebar-list", groups)
        },
    )
}
