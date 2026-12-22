use super::*;

#[test]
fn route_switches_retain_one_global_palette_and_restore_the_outer_header() {
    let directory = tempfile::tempdir().unwrap();
    let app = glory::App::with_host(
        Rc::new(glory::core::executor::Executor::new(64)),
        glory::render::memory::Memory::new,
    );
    let account =
        crate::test_support::AccountFixture::new("ak:did_core:web:example.net:alice").build();
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                directory.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::authenticated(account, String::new()),
            state_store: crate::presentation::SharedStateStore::new(LocalStateStore::with_path(
                directory.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: Vec::new(),
        },
        Route::SettingsSection {
            section: "theme".into(),
            filter: String::new(),
        },
        |_| Box::pin(std::future::pending()),
    );
    context.server_description.revise(|description| {
        *description = Some(ServiceDescribe::development(
            arkret_sdk::Did::new("did:webvh:z6mkfixture:station.example").unwrap(),
            arkret_sdk::TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
            arkret_sdk::ServiceKind::Station,
            vec!["ak.operation_bundle.station.core_base.v1".to_owned()],
            vec![arkret_sdk::TransportBinding::HttpJson {
                base_url: "https://station.example/".to_owned(),
                extension_profile_required: (),
            }],
        ));
    });
    let realm = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
    context.realm_tree_nodes.revise(|nodes| {
        nodes.push(crate::models::RealmTreeNode {
            id: realm.to_owned(),
            realm_id: realm.to_owned(),
            title: "Project".to_owned(),
            description: None,
            tags: Default::default(),
            public: false,
            category: None,
            direct_conversation: false,
            parent_space_id: None,
            child_space_ids: Vec::new(),
            kind: crate::models::RealmTreeNodeKind::Realm,
        });
    });
    app.mount(shell(app.scope(), context.clone())).unwrap();
    app.flush().unwrap();
    let class_nodes = |class: &str| {
        let tree = app.tree();
        let mut pending = tree.roots().to_vec();
        let mut found = Vec::new();
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|value| value == class)
            {
                found.push(id);
            }
            pending.extend(node.children.iter().copied());
        }
        found
    };
    let palette = class_nodes("command-palette");
    assert_eq!(palette.len(), 1);
    for width in [1440.0, 390.0] {
        context
            .workspace_navigation
            .layout
            .observe_width(width)
            .unwrap();
        for route in [
            Route::RealmsManage,
            Route::Contacts,
            Route::Settings,
            Route::Realm {
                realm_id: realm.to_owned(),
            },
            Route::Account,
            Route::SettingsSection {
                section: "agents".into(),
                filter: String::new(),
            },
            Route::Dashboard,
            Route::SettingsSection {
                section: "theme".into(),
                filter: String::new(),
            },
            Route::RealmsManage,
        ] {
            context.route.revise(|current| *current = route.clone());
            app.flush().unwrap();
            assert_eq!(class_nodes("command-palette"), palette, "{route:?}");
            assert_eq!(class_nodes("realm-header").len(), 1, "{route:?}");
            assert_eq!(class_nodes("rail-shortcuts").len(), 1, "{route:?}");
            assert!(class_nodes("theme-toggle-button").is_empty(), "{route:?}");
        }
    }
}

#[test]
fn card_tab_query_preserves_the_page_owned_mention_until_a_real_target_changes() {
    use super::*;

    let app = glory::App::memory();
    let directory = tempfile::tempdir().unwrap();
    let task = |id: &str, tab: &str| Route::KanbanTask {
        realm_id: "realm-a".into(),
        task_id: id.into(),
        tab: tab.into(),
    };
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                directory.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(LocalStateStore::with_path(
                directory.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        task("task-a", "description"),
        |_| Box::pin(std::future::pending()),
    );
    let input = app.scope().cage(None);
    let mention = app.scope().cage(None::<Cage<Option<String>>>);
    app.mount(route_boundary(
        app.scope(),
        context.clone(),
        move |scope, _| {
            mention.revise(|value| *value = Some(scope.cage(None)));
            Box::new(sapid::text_field().node_ref(input))
        },
    ))
    .unwrap();
    app.flush().unwrap();
    let original = input.get_untracked();
    let original_mention = mention.get_untracked().unwrap();
    original_mention.revise(|value| *value = Some("typed recipient at original Station".into()));
    for tab in ["discussion", "synthesis", "description"] {
        context.route.revise(|route| *route = task("task-a", tab));
        app.flush().unwrap();
        assert_eq!(input.get_untracked(), original);
        assert_eq!(
            original_mention.get_untracked().as_deref(),
            Some("typed recipient at original Station")
        );
    }
    context
        .route
        .revise(|route| *route = task("task-b", "discussion"));
    app.flush().unwrap();
    assert_ne!(input.get_untracked(), original);
    assert!(!original_mention.is_alive());
    let board_task = |board: &str, id: &str, tab: &str| Route::KanbanBoardTask {
        realm_id: "realm-a".into(),
        board_id: board.into(),
        task_id: id.into(),
        tab: tab.into(),
    };
    context
        .route
        .revise(|route| *route = board_task("board-a", "task-b", "description"));
    app.flush().unwrap();
    let board_input = input.get_untracked();
    let board_mention = mention.get_untracked().unwrap();
    board_mention.revise(|value| *value = Some("board-scoped recipient".into()));
    context
        .route
        .revise(|route| *route = board_task("board-a", "task-b", "discussion"));
    app.flush().unwrap();
    assert_eq!(input.get_untracked(), board_input);
    assert_eq!(
        board_mention.get_untracked().as_deref(),
        Some("board-scoped recipient")
    );
    context
        .route
        .revise(|route| *route = board_task("board-b", "task-b", "discussion"));
    app.flush().unwrap();
    assert_ne!(input.get_untracked(), board_input);
    assert!(!board_mention.is_alive());
}

#[test]
fn agents_filter_navigation_retains_the_page_but_leaving_or_changing_session_retires_it() {
    use std::cell::Cell;

    use super::*;

    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let agents = |filter: &str| Route::SettingsSection {
        section: "agents".into(),
        filter: filter.into(),
    };
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                dir.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(LocalStateStore::with_path(
                dir.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        agents("all"),
        |_| Box::pin(std::future::pending()),
    );
    let mounted = Rc::new(Cell::new(0));
    let retired = Rc::new(Cell::new(0));
    let input = app.scope().cage(None);
    app.mount(route_boundary(app.scope(), context.clone(), {
        let mounted = mounted.clone();
        let retired = retired.clone();
        move |scope, _| {
            mounted.set(mounted.get() + 1);
            let retired = retired.clone();
            scope
                .on_cleanup(move || retired.set(retired.get() + 1))
                .unwrap();
            Box::new(sapid::text_field().node_ref(input))
        }
    }))
    .unwrap();
    app.flush().unwrap();
    let original = input.get_untracked();
    let owners = app.stats().owners;
    for query in ["paused", "all", "active", "", "all"] {
        context.route.revise(|route| *route = agents(query));
        app.flush().unwrap();
        assert_eq!(mounted.get(), 1);
        assert_eq!(retired.get(), 0);
        assert_eq!(input.get_untracked(), original);
        assert_eq!(app.stats().owners, owners);
    }
    context
        .session_generation
        .revise(|generation| *generation += 1);
    app.flush().unwrap();
    assert_eq!(mounted.get(), 2);
    assert_eq!(retired.get(), 1);
    assert_ne!(input.get_untracked(), original);
    context.route.revise(|route| {
        *route = Route::SettingsSection {
            section: "account".into(),
            filter: String::new(),
        }
    });
    app.flush().unwrap();
    assert_eq!(mounted.get(), 3);
    assert_eq!(retired.get(), 2);
    context.route.revise(|route| *route = agents("paused"));
    app.flush().unwrap();
    assert_eq!(mounted.get(), 4);
    assert_eq!(retired.get(), 3);
    for realm in ["one", "two"] {
        context.route.revise(|route| {
            *route = Route::RealmAdminSection {
                realm_id: realm.into(),
                section: "access".into(),
            }
        });
        app.flush().unwrap();
    }
    assert_eq!(mounted.get(), 6);
    assert_eq!(retired.get(), 5);
}

#[test]
fn implicit_board_realm_arrival_replaces_the_target_and_explicit_routes_ignore_other_selection() {
    use std::cell::Cell;

    use super::*;

    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                dir.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(LocalStateStore::with_path(
                dir.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        Route::Kanban,
        |_| Box::pin(std::future::pending()),
    );
    let mounted = Rc::new(Cell::new(0));
    let retired = Rc::new(Cell::new(0));
    let reference = app.scope().cage(None);
    app.mount(route_boundary(app.scope(), context.clone(), {
        let mounted = mounted.clone();
        let retired = retired.clone();
        move |scope, _| {
            mounted.set(mounted.get() + 1);
            let retired = retired.clone();
            scope
                .on_cleanup(move || retired.set(retired.get() + 1))
                .unwrap();
            Box::new(sapid::text_field().node_ref(reference))
        }
    }))
    .unwrap();
    app.flush().unwrap();
    let initial = reference.get_untracked();
    context
        .selected_realm_id
        .revise(|realm| *realm = "realm-a".into());
    app.flush().unwrap();
    assert_eq!(mounted.get(), 2);
    assert_eq!(retired.get(), 1);
    assert_ne!(reference.get_untracked(), initial);
    let first_realm = reference.get_untracked();
    context
        .selected_realm_id
        .revise(|realm| *realm = "realm-b".into());
    app.flush().unwrap();
    assert_eq!(mounted.get(), 3);
    assert_eq!(retired.get(), 2);
    assert_ne!(reference.get_untracked(), first_realm);
    context.route.revise(|route| {
        *route = Route::KanbanRealm {
            realm_id: "realm-a".into(),
        }
    });
    app.flush().unwrap();
    assert_eq!(mounted.get(), 4);
    let explicit = reference.get_untracked();
    context
        .selected_realm_id
        .revise(|realm| *realm = "unrelated-realm".into());
    app.flush().unwrap();
    assert_eq!(mounted.get(), 4);
    assert_eq!(retired.get(), 3);
    assert_eq!(reference.get_untracked(), explicit);
    context.route.revise(|route| {
        *route = Route::KanbanRealm {
            realm_id: "realm-b".into(),
        }
    });
    app.flush().unwrap();
    assert_eq!(mounted.get(), 5);
    assert_eq!(retired.get(), 4);
    assert_ne!(reference.get_untracked(), explicit);
}

#[test]
fn route_capability_arrival_mounts_the_child_without_remounting_on_an_unrelated_refresh() {
    use std::cell::Cell;

    use super::*;
    fn description(bundles: &[&str], host: &str) -> ServiceDescribe {
        ServiceDescribe::development(
            arkret_sdk::Did::new("did:webvh:z6mkfixture:station.example").unwrap(),
            arkret_sdk::TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
            arkret_sdk::ServiceKind::Station,
            bundles.iter().map(|bundle| (*bundle).to_owned()).collect(),
            vec![arkret_sdk::TransportBinding::HttpJson {
                base_url: format!("https://{host}/"),
                extension_profile_required: (),
            }],
        )
    }
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                dir.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(LocalStateStore::with_path(
                dir.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        Route::Chat {
            realm_id: "realm".into(),
            message: String::new(),
        },
        |_| Box::pin(std::future::pending()),
    );
    let mounts = Rc::new(Cell::new(0));
    let input = app.scope().cage(None);
    let draft = app.scope().cage(String::new());
    app.mount(route_boundary(app.scope(), context.clone(), {
        let context = context.clone();
        let mounts = mounts.clone();
        move |scope, route| {
            let description = context.server_description.get_untracked();
            if matches!(
                super::super::route_surface::capability_phase(&route, description.as_ref()),
                super::super::route_surface::CapabilityPhase::Ready
            ) {
                mounts.set(mounts.get() + 1);
                Box::new(
                    sapid::text_field()
                        .value(draft)
                        .node_ref(input)
                        .on_value_change(move |value| draft.revise(|draft| *draft = value)),
                )
            } else {
                super::super::feature_gate::feature_gate_notice(
                    scope,
                    context.clone(),
                    StationFeature::Discussion,
                    StationFeature::Discussion.missing_requirements(description.as_ref()),
                    description.is_none(),
                )
            }
        }
    }))
    .unwrap();
    assert_eq!(mounts.get(), 0);
    assert!(input.get_untracked().is_none());
    context.server_description.revise(|value| {
        *value = Some(description(
            &["ak.operation_bundle.station.core_base.v1"],
            "one.example",
        ))
    });
    app.flush().unwrap();
    assert_eq!(mounts.get(), 1);
    let original = input
        .get_untracked()
        .expect("the capability-gated child mounted");
    let revision = {
        let tree = app.tree();
        let glory::render::Props::Input(props) =
            tree.node(original).unwrap().descriptor.view().props
        else {
            panic!("expected child editor")
        };
        props.revision
    };
    assert!(
        app.dispatch(
            original,
            glory::render::Event::ValueChanged {
                value: "unsaved discussion draft".into(),
                composing: false,
                revision
            }
        )
        .unwrap()
    );
    context.server_description.revise(|value| {
        *value = Some(description(
            &["ak.operation_bundle.station.core_base.v1"],
            "two.example",
        ))
    });
    app.flush().unwrap();
    assert_eq!(mounts.get(), 1);
    assert_eq!(input.get_untracked(), Some(original));
    assert_eq!(draft.get_untracked(), "unsaved discussion draft");
    context
        .server_description
        .revise(|value| *value = Some(description(&[], "two.example")));
    app.flush().unwrap();
    assert!(input.get_untracked().is_none());
    assert_eq!(draft.get_untracked(), "unsaved discussion draft");
    context.server_description.revise(|value| {
        *value = Some(description(
            &["ak.operation_bundle.station.core_base.v1"],
            "two.example",
        ))
    });
    app.flush().unwrap();
    assert_eq!(mounts.get(), 2);
    assert_ne!(input.get_untracked(), Some(original));
    assert_eq!(draft.get_untracked(), "unsaved discussion draft");
}

#[test]
fn account_page_marks_current_account_and_links_to_settings() {
    use super::*;
    fn class_nodes(app: &glory::App, class: &str) -> Vec<glory::render::NodeId> {
        let tree = app.tree();
        let mut pending: Vec<_> = tree.roots().to_vec();
        let mut found = Vec::new();
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|value| value == class)
            {
                found.push(id);
            }
            pending.extend(node.children.iter().copied());
        }
        found
    }
    let app = glory::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                dir.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(LocalStateStore::with_path(
                dir.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        Route::Dashboard,
        |_| Box::pin(std::future::pending()),
    );
    let ui = ShellState::new(app.scope(), &context);
    app.mount(account_page(app.scope(), context.clone(), ui))
        .unwrap();
    assert_eq!(class_nodes(&app, "account-page__avatar").len(), 1);
    assert!(class_nodes(&app, "account-current-mark").is_empty());
    assert!(class_nodes(&app, "account-page-sign-out-current").is_empty());
    assert_eq!(class_nodes(&app, "account-page-invite").len(), 1);
    let settings = class_nodes(&app, "account-page-settings")[0];
    app.dispatch(settings, glory::render::Event::Activate)
        .unwrap();
    app.flush().unwrap();
    assert_eq!(context.route.get_untracked(), Route::Settings);
}

#[test]
fn realm_menu_survives_background_updates_and_retargets_on_navigation() {
    fn nodes(app: &glory::App, class: &str) -> Vec<glory::render::NodeId> {
        let tree = app.tree();
        let mut pending = tree.roots().to_vec();
        let mut found = Vec::new();
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|value| value == class)
            {
                found.push(id);
            }
            pending.extend(node.children.iter().copied());
        }
        found
    }
    let realm = |byte| {
        arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [byte; 32],
        ))
        .to_string()
    };
    let first = realm(0x71);
    let second = realm(0x72);
    let app = glory::App::memory();
    let directory = tempfile::tempdir().unwrap();
    let account =
        crate::test_support::AccountFixture::new("ak:did_core:web:header.example").build();
    let mut store = crate::state::LocalStateStore::with_path(directory.path().join("state.json"));
    store.switch_active_account(&account).unwrap();
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                directory.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::authenticated(account, "fixture-session".into()),
            state_store: crate::presentation::SharedStateStore::new(store),
            initial_credential: "fixture-session".into(),
            realm_tree_nodes: vec![
                item(&first, "First Realm").node,
                item(&second, "Second Realm").node,
            ],
        },
        Route::KanbanRealm {
            realm_id: first.clone(),
        },
        |_| Box::pin(std::future::pending()),
    );
    let board = |seed| {
        arkret_sdk::SpaceId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [seed; 32],
        ))
        .to_string()
    };
    for (realm, seed, title) in [
        (&first, 0x73, "First board"),
        (&second, 0x74, "Second board"),
    ] {
        let inventory = context
            .realm_navigation
            .contents(context.clone(), realm.clone())
            .unwrap();
        inventory.data.revise(|data| {
            *data = Some(Ok(crate::presentation::realm_navigation::RealmContents {
                chat_current: Default::default(),
                boards: vec![crate::presentation::realm_navigation::NavigationEntry {
                    id: board(seed),
                    title: title.to_owned(),
                }],
                chats: vec![],
            }))
        });
    }
    context
        .selected_realm_id
        .revise(|value| *value = first.clone());
    app.mount(topbar(
        app.scope(),
        context.clone(),
        false,
        app.scope().cage(false),
    ))
    .unwrap();
    app.flush().unwrap();
    let menu_node = |class| {
        let found = nodes(&app, class);
        assert_eq!(found.len(), 1, "expected one Realm {class}");
        found[0]
    };
    let open = || {
        !app.tree()
            .node(menu_node("realm-content-menu"))
            .unwrap()
            .descriptor
            .view()
            .hidden()
    };
    let trigger = menu_node("sapid-menu-trigger");
    app.dispatch(trigger, glory::render::Event::Activate)
        .unwrap();
    app.flush().unwrap();
    assert!(open());
    let panel = menu_node("realm-content-menu");
    for _ in 0..3 {
        context.state_revision.revise(|revision| *revision += 1);
        app.flush().unwrap();
        assert_eq!(menu_node("sapid-menu-trigger"), trigger);
        assert_eq!(menu_node("realm-content-menu"), panel);
        assert!(open());
    }
    context.route.revise(|route| {
        *route = Route::KanbanBoard {
            realm_id: first.clone(),
            board_id: board(0x73),
        }
    });
    app.flush().unwrap();
    assert!(
        open(),
        "canonicalizing a route in the same Realm preserves the open menu"
    );
    context.route.revise(|route| {
        *route = Route::KanbanRealm {
            realm_id: second.clone(),
        }
    });
    context
        .selected_realm_id
        .revise(|value| *value = second.clone());
    app.flush().unwrap();
    assert!(!open(), "the new Realm starts with a closed menu");
    let next = menu_node("sapid-menu-trigger");
    assert_ne!(trigger, next);
    app.dispatch(next, glory::render::Event::Activate).unwrap();
    app.flush().unwrap();
    app.dispatch(
        menu_node("realm-content-option"),
        glory::render::Event::Activate,
    )
    .unwrap();
    app.flush().unwrap();
    assert_eq!(
        context.route.get_untracked(),
        Route::KanbanBoard {
            realm_id: second,
            board_id: board(0x74)
        }
    );
}

fn item(id: &str, title: &str) -> crate::realm_tree::RealmTreeItem {
    crate::realm_tree::RealmTreeItem {
        node: crate::models::RealmTreeNode {
            id: id.to_owned(),
            title: title.to_owned(),
            description: None,
            tags: Default::default(),
            public: false,
            category: None,
            direct_conversation: false,
            parent_space_id: None,
            child_space_ids: Vec::new(),
            kind: crate::models::RealmTreeNodeKind::Realm,
            realm_id: id.to_owned(),
        },
        depth: 0,
        descendant_count: 0,
    }
}

#[test]
fn session_sovereign_posture_downgrades_unattested_sovereign_station() {
    let mut description = ServiceDescribe::development(
        arkret_sdk::Did::new("did:webvh:z6mkfixture:station.example").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        arkret_sdk::ServiceKind::Station,
        vec!["ak.operation_bundle.station.core_base.v1".to_owned()],
        vec![arkret_sdk::TransportBinding::HttpJson {
            base_url: "https://station.example/".to_owned(),
            extension_profile_required: (),
        }],
    );
    description
        .supported_profiles
        .push(arkret_wire::ProfileId::SOVEREIGN_DEPLOYMENT_V1.to_owned());

    let posture = session_sovereign_posture(Some(&description), None);
    assert!(posture.is_downgraded());
    assert!(!posture.claims_verified_isolation());
}
