use super::*;

#[test]
fn controller_with_agents_has_one_admitted_retained_disclosure_button() {
    let app = glory::App::memory();
    let directory = tempfile::tempdir().unwrap();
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
        Route::Dashboard,
        |_| Box::pin(std::future::pending()),
    );
    let principal: arkret_sdk::DidCoreId = "ak:did_core:web:alice.example".parse().unwrap();
    let controller = SpaceParticipant {
        actor_id: Some(arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            principal.clone(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ))),
        principal_id: principal,
        display_name: Some("Alice".into()),
        handle_label: None,
        display_name_rank: 0,
        role: SpaceParticipantRole::Member,
        is_self: true,
        is_agent: false,
        agent_metadata: None,
    };
    let content = controller_summary(
        app.scope(),
        context,
        &controller,
        std::slice::from_ref(&controller),
        "Alice".into(),
        "2 agents".into(),
    );
    let mut content = Some(content);
    let open = app.scope().cage(false);
    app.mount(
        sapid::collapsible("participant-contract")
            .label("Show 2 agents for Alice")
            .open(open)
            .on_open_change(move |next| {
                open.revise(|value| *value = next);
            })
            .trigger_content(move || content.take().unwrap_or_else(empty))
            .content(|| text().content("Agent details")),
    )
    .unwrap();
    fn trigger(
        tree: &glory::render::memory::Memory,
        id: glory::render::NodeId,
    ) -> Option<glory::render::NodeId> {
        let node = tree.node(id).unwrap();
        if matches!(
            node.descriptor.view().props,
            glory::render::Props::Button(_)
        ) {
            return Some(id);
        }
        node.children.iter().find_map(|id| trigger(tree, *id))
    }
    let button = {
        let tree = app.tree();
        tree.roots()
            .iter()
            .find_map(|id| trigger(&tree, *id))
            .unwrap()
    };
    for expected in [true, false, true] {
        assert!(
            app.dispatch(button, glory::render::Event::Activate)
                .unwrap()
        );
        app.flush().unwrap();
        assert_eq!(open.get_untracked(), expected);
        let tree = app.tree();
        let descriptor = tree.node(button).unwrap().descriptor.view();
        assert_eq!(
            descriptor.semantics.as_ref().unwrap().expanded,
            Some(expected)
        );
    }
}
