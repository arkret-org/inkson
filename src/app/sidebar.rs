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
        .filter_map(|(realm_id, remark)| remark.pinned.unwrap_or_default().then_some(realm_id))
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

pub(crate) use garth::agent_runtime::active_agents_only;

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
            garth::agent_runtime::owned_agents(&http)
                .await
                .map_err(anyhow::Error::from)
        })
        .await
        {
            _ if owner.upgrade().is_none() || !context.session_matches(generation, &account) => {}
            Ok(response)
                if owner.upgrade().is_some() && context.session_matches(generation, &account) =>
            {
                own_agent_rows.revise(|current| *current = active_agents_only(response))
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
        arkret_canonical::Timestamp::now(),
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
        arkret_canonical::Timestamp::now(),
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

/// Advisory permissions for this Realm's menu. Submission is authorized by the Station.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SidebarRowRealmPerms {
    pub(super) can_add_member: bool,
    pub(super) can_manage_applets: bool,
}

use std::rc::Rc;

use glory::prelude::*;
use glory::render::{EventKind, Role, SemanticId, Semantics};

use super::session_shell::{action, block, icon_action};
use super::shell_state::ShellState;
use crate::presentation::widgets::*;
use crate::presentation::{InksonContext, View};
use crate::routes::Route;

mod private_chats;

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
    ] {
        let route = context.route;
        let class = scope.bond(move || {
            let route = route.get();
            let active = match section {
                "agents" => is_agents_route(&route),
                "private-chats" => workspace_list_kind(&route) == Some(true),
                "contacts" => matches!(route, Route::Contacts | Route::ContactsManage),
                "realms" => workspace_list_kind(&route) == Some(false),
                _ => false,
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
        let badge = scope.bond(move || inbox.get().badge(section, 0));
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
    let mut links = vec![block("rail-primary", links)];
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
    links.push(super::session_shell::account_rail_link(
        context.clone(),
        ui,
        inbox,
    ));
    Box::new(
        view()
            .class("sidebar navigation-rail")
            .role(Role::Navigation)
            .name(context.translated(scope, "app.nav.main_navigation"))
            .fill(links),
    )
}

mod contacts;
use contacts::{contacts, direct_button};

mod realms;
use realms::realm_rows;

mod workspaces;
pub(super) use workspaces::workspace_list;
use workspaces::{open_sidebar_realm, realm_link_with_description};

mod actions;
pub(super) use actions::{
    delete_sidebar_contact, ensure_default_push_token_provider, has_page_columns, is_agents_route,
    leave_sidebar_realm, workspace_list_kind,
};
use actions::{icon_link, refresh_sidebar_row_perms};
