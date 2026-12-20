use super::*;

pub(in super::super) fn leave_sidebar_realm(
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

pub(super) fn refresh_sidebar_row_perms(
    context: &crate::presentation::InksonContext,
    realm_id: &str,
    perms_cache: glory::Cage<BTreeMap<String, SidebarRowRealmPerms>>,
) {
    perms_cache.revise(|cache| cache.remove(realm_id));
    let Some(account) = context.active_account.get() else {
        return;
    };
    let Ok(realm) = arkret_wire::RealmId::new(realm_id) else {
        return;
    };
    let actor = arkret_wire::ActorId::account(account.authority);
    let target = arkret_wire::WireResourceSelector::realm(realm);
    let perms = context.state_store.read(|store| {
        let known_allowed = |action| {
            store
                .local_authorization_preview(&actor, action, &target)
                .is_some()
        };
        SidebarRowRealmPerms {
            can_add_member: known_allowed(CapabilityActionId::INVITE_CREATE),
            can_manage_applets: known_allowed(CapabilityActionId::REALM_ADMIN),
        }
    });
    perms_cache.revise(|cache| cache.insert(realm_id.to_owned(), perms));
}

pub(in super::super) fn delete_sidebar_contact(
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
            actor @ arkret_sdk::ActorId::Ghost { .. } => state_store.read(|store| {
                crate::views::helpers::actor_display_label(store, &actor.to_string())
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
                context
                    .contact_refresh
                    .revise(|revision| *revision = revision.wrapping_add(1));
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
pub(in super::super) fn ensure_default_push_token_provider() {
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

pub(super) fn icon_link(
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

pub(in super::super) fn is_agents_route(route: &Route) -> bool {
    matches!(route, Route::SettingsSection { section, .. } if section == "agents")
}

pub(in super::super) fn workspace_list_kind(route: &Route) -> Option<bool> {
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

pub(in super::super) fn has_page_columns(route: &Route) -> bool {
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
