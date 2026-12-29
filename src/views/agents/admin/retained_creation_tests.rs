use std::cell::RefCell;

use super::*;

#[test]
fn replacing_the_session_retires_the_agent_page_even_for_the_same_route() {
    let dir = tempfile::tempdir().unwrap();
    let app = glory::App::memory();
    let route = Route::SettingsSection {
        section: "agents".into(),
        filter: "all".into(),
    };
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                dir.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: SharedStateStore::new(crate::state::LocalStateStore::with_path(
                dir.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: Vec::new(),
        },
        route.clone(),
        |_| Box::pin(std::future::pending()),
    );
    let owners = Rc::new(RefCell::new(Vec::new()));
    let rendered = owners.clone();
    let header = Rc::new(move |owner: &Scope| {
        rendered.borrow_mut().push(owner.downgrade());
        empty()
    });
    app.mount(page_with_header(
        app.scope(),
        context.clone(),
        route,
        header,
    ))
    .unwrap();
    let first = owners.borrow()[0].clone();
    context.owned_agents_rev.revise(|rev| *rev += 1);
    app.flush().unwrap();
    assert!(first.upgrade().is_some());
    context
        .session_generation
        .revise(|generation| *generation += 1);
    app.flush().unwrap();
    assert!(first.upgrade().is_none());
    assert!(owners.borrow().last().unwrap().upgrade().is_some());
}

#[test]
fn retained_agent_connection_observes_late_controller_verification_and_loss() {
    let app = glory::App::memory();
    let scope = app.scope();
    let account = crate::test_support::AccountFixture::new("did:web:alice.example").build();
    let active = scope.cage(Some(account.clone()));
    let checked = scope.cage(false);
    let needs_authorization = scope.cage(false);
    let controller = runtime_controller(
        scope,
        active,
        checked,
        needs_authorization,
        account.authority.clone(),
    );
    let visible = Rc::new(RefCell::new(None));
    let rendered = visible.clone();
    app.mount(reactive(controller, move |_, value| {
        *rendered.borrow_mut() = value;
        empty()
    }))
    .unwrap();
    assert!(visible.borrow().is_none());

    // No new directory read, form edit or selection change wakes this view.
    checked.revise(|value| *value = true);
    app.flush().unwrap();
    assert_eq!(visible.borrow().as_ref(), Some(&account.authority));
    needs_authorization.revise(|value| *value = true);
    app.flush().unwrap();
    assert!(visible.borrow().is_none());
    needs_authorization.revise(|value| *value = false);
    app.flush().unwrap();
    assert_eq!(visible.borrow().as_ref(), Some(&account.authority));
    let other = crate::test_support::AccountFixture::new("did:web:bob.example").build();
    active.revise(|value| *value = Some(other));
    app.flush().unwrap();
    assert!(visible.borrow().is_none());
}

#[test]
fn unrelated_agent_refresh_retains_the_live_creation_owner() {
    let app = glory::App::memory();
    let scope = app.scope();
    let agents = scope.cage(Vec::<AgentView>::new());
    let selected = scope.cage(String::new());
    let create = scope.cage(true);
    let filter = scope.cage("all".to_owned());
    let owners = Rc::new(RefCell::new(Vec::new()));
    let rendered = owners.clone();
    app.mount(reactive(
        agent_detail_source(scope, agents, selected, create, filter),
        move |scope, _| {
            rendered.borrow_mut().push(scope.downgrade());
            paragraph("", "retained Agent creation")
        },
    ))
    .unwrap();
    let owner = owners.borrow()[0].clone();
    agents.revise(Vec::clear);
    selected.revise(|value| *value = "another Agent".into());
    filter.revise(|value| *value = "paused".into());
    app.flush().unwrap();
    assert_eq!(owners.borrow().len(), 1);
    assert!(owner.upgrade().is_some());

    create.revise(|value| *value = false);
    app.flush().unwrap();
    assert_eq!(owners.borrow().len(), 2);
    assert!(owner.upgrade().is_none());
}
