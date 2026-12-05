use super::*;

fn fixture(app: &glory::App, path: &std::path::Path) -> Rc<InksonContext> {
    InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(path.join("config.json")),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(LocalStateStore::with_path(
                path.join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        Route::Dashboard,
        |_| Box::pin(std::future::pending()),
    )
}
fn nodes(app: &glory::App, class: &str) -> Vec<glory::render::NodeId> {
    fn visit(
        tree: &glory::render::memory::Memory,
        id: glory::render::NodeId,
        class: &str,
        result: &mut Vec<glory::render::NodeId>,
    ) {
        let node = tree.node(id).unwrap();
        if node
            .descriptor
            .view()
            .classes
            .iter()
            .any(|value| value == class)
        {
            result.push(id);
        }
        for child in &node.children {
            visit(tree, *child, class, result);
        }
    }
    let tree = app.tree();
    let mut result = Vec::new();
    for id in tree.roots() {
        visit(&tree, *id, class, &mut result);
    }
    result
}

#[test]
fn realm_actions_survive_unrelated_sync_and_permission_updates() {
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    let id = "ak:realm:AVFSR4O2uTcP6zGsyewp0OdaGeDZBXQAUZ9VIEKLSXYo";
    let node = serde_json::from_value(serde_json::json!({
        "realm_id": id, "title": "Hello", "public": true
    }))
    .unwrap();
    context.realm_tree_nodes.revise(|nodes| nodes.push(node));
    let ui = ShellState::new(app.scope(), &context);
    app.mount(realm_rows(app.scope(), context.clone(), ui.clone()))
        .unwrap();
    app.flush().unwrap();
    let trigger = nodes(&app, "realm-row-actions-trigger")[0];
    context.state_revision.revise(|revision| *revision += 1);
    app.flush().unwrap();
    assert_eq!(nodes(&app, "realm-row-actions-trigger"), vec![trigger]);
    app.dispatch(trigger, glory::render::Event::Activate)
        .unwrap();
    app.flush().unwrap();
    let before = nodes(&app, "sidebar-row-menu-item");
    assert!(!before.is_empty());
    ui.row_perms.revise(|perms| {
        perms.insert(
            id.to_owned(),
            SidebarRowRealmPerms {
                can_add_member: true,
                can_manage_applets: false,
            },
        );
    });
    context.state_revision.revise(|revision| *revision += 1);
    app.flush().unwrap();
    let after = nodes(&app, "sidebar-row-menu-item");
    assert_eq!(after.len(), before.len() + 1);
    let added = after.iter().find(|id| !before.contains(id)).unwrap();
    assert_eq!(
        app.tree()
            .node(*added)
            .unwrap()
            .descriptor
            .view()
            .name
            .as_deref(),
        Some(context.tr("realm_admin.roster.invite_member").as_str())
    );
    assert!(before.iter().all(|action| after.contains(action)));
    assert_eq!(nodes(&app, "realm-row-actions-trigger"), vec![trigger]);
}

#[test]
fn a_thousand_realm_menus_retain_controls_and_share_the_live_layer_budget() {
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    let realms = (0_u64..1000)
        .map(|index| {
            let mut digest = [0_u8; 32];
            digest[..8].copy_from_slice(&index.to_be_bytes());
            let event = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, digest);
            serde_json::from_value(serde_json::json!({
                "realm_id": event.to_string().replacen("ak:event:", "ak:realm:", 1),
                "title": format!("Scale Realm {index:04}"), "public": true
            }))
            .unwrap()
        })
        .collect();
    context.realm_tree_nodes.revise(|rows| *rows = realms);
    let ui = ShellState::new(app.scope(), &context);
    app.mount(realm_rows(app.scope(), context, ui.clone()))
        .unwrap();
    app.flush().unwrap();
    let triggers = nodes(&app, "realm-row-actions-trigger");
    assert_eq!(triggers.len(), 1000);
    for index in [0, 999, 500, 0] {
        app.dispatch(triggers[index], glory::render::Event::Activate)
            .unwrap();
        app.flush().unwrap();
        assert!(!nodes(&app, "sidebar-row-menu-item").is_empty());
        assert_eq!(nodes(&app, "realm-row-actions-trigger"), triggers);
        ui.row_menu.revise(|menu| *menu = None);
        app.flush().unwrap();
        assert!(nodes(&app, "sidebar-row-menu-item").is_empty());
        assert_eq!(nodes(&app, "realm-row-actions-trigger"), triggers);
    }
}

#[test]
fn production_rail_routes_and_account_link_remain_mounted() {
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    let ui = ShellState::new(app.scope(), &context);
    app.mount(sidebar(app.scope(), context.clone(), ui))
        .unwrap();
    assert!(nodes(&app, "server-switch-button").is_empty());
    assert_eq!(nodes(&app, "rail-logo").len(), 1);
    let avatar = nodes(&app, "rail-account")[0];
    for (class, target) in [
        ("rail-realms", Route::RealmsManage),
        ("rail-private-chats", Route::PrivateChats),
        ("rail-contacts", Route::Contacts),
        (
            "rail-agents",
            Route::SettingsSection {
                section: "agents".into(),
                filter: String::new(),
            },
        ),
        ("rail-brand", Route::Dashboard),
    ] {
        app.dispatch(nodes(&app, class)[0], glory::render::Event::Activate)
            .unwrap();
        app.flush().unwrap();
        assert_eq!(context.route.get_untracked(), target);
        assert_eq!(nodes(&app, "rail-account"), vec![avatar]);
    }
    assert!(nodes(&app, "rail-settings").is_empty());
    app.dispatch(avatar, glory::render::Event::Activate)
        .unwrap();
    app.flush().unwrap();
    assert_eq!(context.route.get_untracked(), Route::Dashboard);
    let invite = nodes(&app, "account-page-invite")[0];
    app.dispatch(invite, glory::render::Event::Activate)
        .unwrap();
    app.flush().unwrap();
    assert_eq!(context.route.get_untracked(), Route::Dashboard);
    assert_eq!(nodes(&app, "account-invite-dialog").len(), 1);
    app.dispatch(
        nodes(&app, "account-invite-close")[0],
        glory::render::Event::Activate,
    )
    .unwrap();
    app.flush().unwrap();
    assert!(nodes(&app, "account-invite-dialog").is_empty());
    context
        .workspace_navigation
        .layout
        .observe_width(390.0)
        .unwrap();
    app.flush().unwrap();
    app.dispatch(avatar, glory::render::Event::Activate)
        .unwrap();
    app.flush().unwrap();
    assert_eq!(context.route.get_untracked(), Route::Account);
}

#[test]
fn production_self_row_keeps_its_button_when_owned_agents_are_collapsed() {
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    context
        .token
        .revise(|value| *value = "presentation-only-fixture".into());
    let ui = ShellState::new(app.scope(), &context);
    app.mount(contacts(app.scope(), context, ui.clone()))
        .unwrap();
    let buttons = nodes(&app, "contact-sidebar-user-row");
    assert_eq!(buttons.len(), 1);
    let button = buttons[0];
    for expanded in [false, true, false, true] {
        assert!(
            app.dispatch(button, glory::render::Event::Activate)
                .unwrap()
        );
        app.flush().unwrap();
        assert_eq!(ui.own_agents_expanded.get_untracked(), expanded);
        assert_eq!(nodes(&app, "contact-sidebar-user-row"), vec![button]);
    }
}

#[test]
fn production_direct_button_accepts_an_inline_generated_avatar() {
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    let ui = ShellState::new(app.scope(), &context);
    app.mount(direct_button(
        app.scope(),
        context,
        ui.clone(),
        "Alice".into(),
        "alice".into(),
        None,
        "peer:alice".into(),
        super::super::direct_open::DirectConversationTarget::Peer {
            peer_id: "ak:did_core:web:alice.example".into(),
        },
        None,
        false,
        "sidebar-nav-item contact-sidebar-user-row",
    ))
    .unwrap();
    app.flush().unwrap();
    let buttons = nodes(&app, "contact-sidebar-user-row");
    assert_eq!(buttons.len(), 1);
    assert_eq!(nodes(&app, "generated-avatar").len(), 1);
    ui.opening
        .revise(|value| *value = Some("peer:other".into()));
    app.flush().unwrap();
    assert_eq!(nodes(&app, "contact-sidebar-user-row"), buttons);
}

#[test]
fn direct_contact_retains_state_and_complete_recipient_identity_without_enabling_a_request() {
    use glory::render::Props;
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    let account = crate::test_support::authority("did:web:bob.example");
    let contact = crate::models::ContactView {
        peer: arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: account.clone(),
        },
        state: arkret_sdk::ContactState::PendingIncoming,
        request_event_ref: None,
        request_message: None,
        response_event_ref: None,
        tombstone_event_ref: None,
        next_prepare_input: None,
        granted_to_peer_scopes: vec![],
        granted_by_peer_scopes: vec![],
        bidirectional_scopes: vec![arkret_sdk::contact_operations::ContactScope::DirectMessage],
        effective_scopes: None,
        direct_conversation: None,
        contact_agent_projections: vec![],
        peer_endpoint: None,
    };
    let peer = contact.peer.contact_actor_id().to_string();
    context.contact_rows.revise(|rows| *rows = vec![contact]);
    let ui = ShellState::new(app.scope(), &context);
    app.mount(direct_button(
        app.scope(),
        context.clone(),
        ui.clone(),
        "Bob".into(),
        peer.clone(),
        None,
        "contact:bob".into(),
        super::super::direct_open::DirectConversationTarget::Peer { peer_id: peer },
        None,
        false,
        "direct-conversation-row",
    ))
    .unwrap();
    let row = nodes(&app, "direct-conversation-row")[0];
    let identity = nodes(&app, "direct-recipient-identity")[0];
    let state = nodes(&app, "contact-sidebar-state")[0];
    let badge = nodes(&app, "contact-sidebar-direct-badge")[0];
    {
        let tree = app.tree();
        let row = tree.node(row).unwrap().descriptor.view();
        assert!(matches!(row.props, Props::Button(value) if value.enabled));
        let identity = tree.node(identity).unwrap().descriptor.view();
        assert_eq!(
            row.semantics.as_ref().unwrap().described_by,
            identity.semantics.as_ref().unwrap().id
        );
        assert!(
            matches!(identity.props, Props::Text(value) if value.content.contains(account.principal_id.as_str()) && value.content.contains(account.station_id.as_str()))
        );
        assert!(
            matches!(tree.node(state).unwrap().descriptor.view().props, Props::Text(value) if value.content.contains("pending"))
        );
        assert!(
            matches!(tree.node(badge).unwrap().descriptor.view().props, Props::Text(value) if value.content == context.tr("app.sidebar.direct_badge"))
        );
    }
    app.dispatch(row, glory::render::Event::Activate).unwrap();
    app.flush().unwrap();
    assert_eq!(ui.opening.get_untracked(), None);
    assert_eq!(context.route.get_untracked(), Route::Dashboard);
    ui.opening
        .revise(|value| *value = Some("other-recipient".into()));
    app.flush().unwrap();
    assert_eq!(nodes(&app, "direct-conversation-row"), vec![row]);
    assert!(
        matches!(app.tree().node(row).unwrap().descriptor.view().props, Props::Button(value) if !value.enabled)
    );
}

#[test]
fn navigation_notifications_update_on_processing_without_remounting_the_rail() {
    use arkret_sdk::{ContactState, NotificationKind};

    use crate::state::projection::notifications::test_event_notification;
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    let account = crate::test_support::AccountFixture::new("did:web:alice.example").build();
    context.active_account.revise(|v| *v = Some(account));
    let ui = ShellState::new(app.scope(), &context);
    app.mount(sidebar(app.scope(), context.clone(), ui))
        .unwrap();
    app.flush().unwrap();
    let rail = nodes(&app, "rail-realms")[0];
    let realm = "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1";
    let message = test_event_notification(
        1,
        NotificationKind::Message,
        realm,
        None,
        serde_json::json!({}),
    );
    let mention = test_event_notification(
        1,
        NotificationKind::Mention,
        realm,
        message.source_event_id(),
        serde_json::json!({}),
    );
    let contact = crate::models::ContactView {
        peer: arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: crate::test_support::authority("did:web:bob.example"),
        },
        state: ContactState::PendingIncoming,
        request_event_ref: None,
        request_message: None,
        response_event_ref: None,
        tombstone_event_ref: None,
        next_prepare_input: None,
        granted_to_peer_scopes: vec![],
        granted_by_peer_scopes: vec![],
        bidirectional_scopes: vec![],
        effective_scopes: None,
        direct_conversation: None,
        contact_agent_projections: vec![],
        peer_endpoint: None,
    };
    context.contact_rows.revise(|rows| *rows = vec![contact]);
    let invite_id = "ak:invite:AZYDg8DDhw3K_txXc2FaKw9baWMbenl1vvUcRFfpjp3K";
    context.state_store.write(|store| {
        store.save_notification_projection(vec![message.clone(),mention]);
        store.save_invite_delivery_cell(&serde_json::json!({
            "schema":"ak.schema.invite_delivery.v1","updated_at":"2026-08-18T00:00:00.000Z",
            "delivery_entries":[{"invite_id":invite_id,"realm_id":realm,"inviter_account_id":{"principal_id":"ak:did_core:web:bob.example","station_id":"ak:did_core:web:station.example"},"authority_locator_hints":[{"service_kind":"station","service_id":"ak:did_core:web:station.example","source":"invite"}],"received_at":"2026-08-18T00:00:00.000Z","expires_at":"2099-08-18T00:00:00.000Z"}]
        }));
    });
    let refresh = || {
        context.state_revision.revise(|v| *v += 1);
        app.flush().unwrap();
        NavigationNotifications::current(&context)
    };
    let inbox = refresh();
    assert_eq!(inbox.badge("realms", 0), "1");
    assert_eq!(inbox.realms[realm].len(), 1);
    assert_eq!(
        inbox.realms[realm][0].notification_kind(),
        NotificationKind::Mention
    );
    assert_eq!(nodes(&app, "rail-notification-badge").len(), 2);
    app.dispatch(rail, glory::render::Event::Activate).unwrap();
    app.flush().unwrap();
    assert_eq!(context.route.get_untracked(), Route::RealmsManage);
    assert_eq!(refresh().badge("realms", 0), "1");
    context
        .state_store
        .write(|store| store.complete_invite(invite_id));
    assert_eq!(refresh().badge("realms", 0), "•");
    context
        .contact_rows
        .revise(|rows| rows[0].state = ContactState::Accepted);
    assert_eq!(refresh().badge("contacts", 0), "");
    context.state_store.write(|store| {
        let peer = context.contact_rows.get_untracked()[0].peer.clone();
        store
            .save_direct_conversation_peer(realm.to_owned(), peer)
            .unwrap();
    });
    let inbox = refresh();
    assert_eq!(inbox.badge("private-chats", 0), "1");
    assert_eq!(inbox.badge("realms", 0), "");
    context.state_store.write(|store| {
        let marker=store.build_read_cursor_candidate("did:web:alice.example","ak:device:01964137-0000-7000-8000-000000000001",realm,None,message.source_event_id().unwrap()).unwrap();
        assert!(store.ingest_read_cursor_update_message(&serde_json::json!({
            "kind":arkret_wire::ActorPrivateUpdateKind::READ_CURSOR_UPDATE,
            "content":{"actor_id":arkret_sdk::ActorId::account(crate::test_support::authority("did:web:alice.example")),"device_id":marker.device_id,"realm_id":realm,"read_scope":marker.body.read_scope,"position":marker.body.position},
        })));
    });
    assert!(refresh().chats.is_empty());
    assert!(nodes(&app, "rail-notification-badge").is_empty());
    assert_eq!(nodes(&app, "rail-realms"), vec![rail]);
}

#[test]
fn navigation_notifications_agent_withdrawal_and_resolved_device_actions_update_independently() {
    use crate::state::projection::notifications::JoinedRealmIds;
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = fixture(&app, dir.path());
    let active = crate::test_support::AccountFixture::new("did:web:alice.example").build();
    let actor = arkret_sdk::ActorId::account(active.authority.clone());
    context
        .active_account
        .revise(|account| *account = Some(active));
    let ui = ShellState::new(app.scope(), &context);
    app.mount(sidebar(app.scope(), context.clone(), ui))
        .unwrap();
    let delta = arkret_sdk::sync::NotificationDelta::try_new(
        arkret_sdk::NotificationIdentity::AgentApproval(
            arkret_sdk::NotificationId::new("ak:notification:01964137-0000-7000-8000-000000000004")
                .unwrap(),
        ),
        arkret_sdk::sync::NotificationDeltaAction::Upsert,
        Some(arkret_sdk::sync::NotificationData::AgentRuntimeApproval(
            arkret_sdk::sync::AgentRuntimeApprovalNotificationData {
                approval_request_id: arkret_sdk::sync::AgentRuntimeApprovalRequestId::new(
                    "agent_runtime_approval:01964137-0000-7000-8000-000000000005",
                )
                .unwrap(),
                agent_id: crate::mls_api_helpers::principal_core_id("did:web:agent.example")
                    .unwrap(),
                requested_at: chrono::DateTime::parse_from_rfc3339("2099-05-29T00:00:00.000Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
                expires_at: chrono::DateTime::parse_from_rfc3339("2099-05-29T00:10:00.000Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            },
        )),
    )
    .unwrap();

    let id = delta.id.clone();
    let apply = |delta| {
        context.state_store.write(|store| {
            let frame = serde_json::from_value(serde_json::json!({
                "kind": "delta", "cursor": "ak:cursor:YQ", "notifications": {"deltas": [delta]}
            }))
            .unwrap();
            store
                .apply_notification_frame(&frame, &actor, &JoinedRealmIds::default())
                .unwrap();
            store.flush().unwrap();
        });
        context.state_revision.revise(|revision| *revision += 1);
        app.flush().unwrap();
    };
    context
        .needs_device_authorization
        .revise(|required| *required = true);
    apply(delta);
    assert_eq!(nodes(&app, "rail-notification-badge").len(), 2);
    assert_eq!(NavigationNotifications::current(&context).approvals, 1);
    apply(
        arkret_sdk::sync::NotificationDelta::try_new(
            id,
            arkret_sdk::sync::NotificationDeltaAction::Remove,
            None,
        )
        .unwrap(),
    );
    assert_eq!(NavigationNotifications::current(&context).approvals, 0);
    assert_eq!(nodes(&app, "rail-notification-badge").len(), 1);
    context
        .needs_device_authorization
        .revise(|required| *required = false);
    app.flush().unwrap();
    assert!(nodes(&app, "rail-notification-badge").is_empty());
}
