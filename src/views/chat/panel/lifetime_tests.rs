use std::cell::RefCell;

use super::*;

fn host() -> (glory::App, Rc<glory::core::executor::Executor>) {
    let executor = Rc::new(glory::core::executor::Executor::new(256));
    (
        glory::App::with_host(executor.clone(), glory::render::memory::Memory::new),
        executor,
    )
}
fn isolated_secure_store() -> crate::secure_key_store::DefaultSecureKeyStoreTestGuard {
    crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(std::sync::Arc::new(
        crate::secure_key_store::MemorySecureKeyStore::new(),
    ))
}
fn pump(app: &glory::App, executor: &glory::core::executor::Executor) {
    for _ in 0..32 {
        executor.poll_one();
        app.flush().unwrap();
    }
}
fn nodes(app: &glory::App, class: &str) -> Vec<glory::render::NodeId> {
    fn visit(
        app: &glory::App,
        id: glory::render::NodeId,
        class: &str,
        result: &mut Vec<glory::render::NodeId>,
    ) {
        let tree = app.tree();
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
            visit(app, *child, class, result);
        }
    }
    let mut result = Vec::new();
    for id in app.tree().roots() {
        visit(app, *id, class, &mut result);
    }
    result
}
fn value(app: &glory::App, id: glory::render::NodeId) -> String {
    let tree = app.tree();
    let node = tree.node(id).unwrap();
    let glory::render::Props::Input(props) = node.descriptor.view().props else {
        panic!("expected actual composer input")
    };
    props.value.clone()
}
fn edit(app: &glory::App, id: glory::render::NodeId, value: &str) -> glory::ui::Result<bool> {
    let revision = {
        let tree = app.tree();
        let node = tree.node(id).unwrap();
        let glory::render::Props::Input(props) = node.descriptor.view().props else {
            panic!("expected input")
        };
        props.revision
    };
    app.dispatch(
        id,
        glory::render::Event::ValueChanged {
            value: value.into(),
            composing: false,
            revision,
        },
    )
}
fn fixture(scope: &Scope, path: &std::path::Path) -> Rc<crate::presentation::InksonContext> {
    let account = crate::test_support::AccountFixture::new("ak:did_core:web:alice.example").build();
    let mut store = LocalStateStore::with_path(path.join("state.json"));
    store.switch_active_account(&account).unwrap();
    let context = crate::presentation::InksonContext::new(
        scope,
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(path.join("config.json")),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(store),
            initial_credential: String::new(),
            realm_tree_nodes: Vec::new(),
        },
        Route::Dashboard,
        |_| {
            Box::pin(async {
                crate::runtime::session::CurrentSessionRefresh::retry_later(
                    "retained panel fixture",
                )
            })
        },
    );
    context
        .active_account
        .revise(|value| *value = Some(account));
    context
        .base_url
        .revise(|value| *value = "://retained-panel-fixture".into());
    context
}
fn props(suspended: Cage<bool>) -> ChatPanelProps {
    let event = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [21; 32]);
    ChatPanelProps {
        route_pinned: true,
        selected_realm_id: arkret_sdk::RealmId::from_event_id(&event).to_string(),
        initial_strand_id: arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [22; 32],
        ))
        .to_string(),
        embedded: true,
        source_suspended: suspended.into(),
        direct_mode: false,
        direct_peer_id: String::new(),
        sidecar_session: None,
        focus_message_id: String::new(),
        mention_insert_request: None,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unresolved_discussion_target_cannot_accept_a_draft_before_binding() {
    let _secure = isolated_secure_store();
    let directory = tempfile::tempdir().unwrap();
    let (app, executor) = host();
    let context = fixture(app.scope(), directory.path());
    let account = context.active_account.get_untracked().unwrap();
    let mut target = props(app.scope().cage(false));
    let strand = std::mem::take(&mut target.initial_strand_id);
    let controller = super::super::controller::chat_controller_for_initial_target(
        app.scope(),
        context.clone(),
        &target.selected_realm_id,
        "",
        &account.authority,
        &account.device_id,
        true,
    )
    .unwrap();
    let mounted_context = context.clone();
    app.mount(widget(move |scope| {
        super::super::page::chat_panel(scope, mounted_context.clone(), target.clone()).build(scope)
    }))
    .unwrap();
    pump(&app, &executor);
    let unresolved = nodes(&app, "chat-input");
    assert_eq!(unresolved.len(), 1);
    {
        let tree = app.tree();
        let node = tree.node(unresolved[0]).unwrap();
        let glory::render::Props::Input(props) = node.descriptor.view().props else {
            panic!("expected actual composer input")
        };
        assert!(
            !props.enabled,
            "an unresolved target cannot accept a user's draft"
        );
    }
    let _ = edit(&app, unresolved[0], "must not belong to an empty Strand");
    assert_eq!(value(&app, unresolved[0]), "");
    controller.select_channel(strand);
    pump(&app, &executor);
    let bound = nodes(&app, "chat-input");
    assert_eq!(bound.len(), 1);
    assert_ne!(bound, unresolved);
    assert!(app.tree().node(unresolved[0]).is_err());
    assert!(edit(&app, bound[0], "draft belongs to the bound Strand").unwrap());
    pump(&app, &executor);
    assert_eq!(value(&app, bound[0]), "draft belongs to the bound Strand");
    context.state_revision.revise(|value| *value += 1);
    pump(&app, &executor);
    assert_eq!(nodes(&app, "chat-input"), bound);
    assert_eq!(value(&app, bound[0]), "draft belongs to the bound Strand");
}

#[tokio::test(flavor = "current_thread")]
async fn production_native_list_settles_under_repeated_flushes() {
    let _secure = isolated_secure_store();
    let directory = tempfile::tempdir().unwrap();
    let (app, executor) = host();
    let scope = app.scope();
    let context = fixture(scope, directory.path());
    let suspended = scope.cage(false);
    app.mount(widget(move |scope| {
        super::super::page::chat_panel(scope, context.clone(), props(suspended)).build(scope)
    }))
    .unwrap();
    pump(&app, &executor);
    let before = app.graph_stats().nodes;
    let ui_before = app.stats();
    for _ in 0..64 {
        app.flush().unwrap();
        assert_eq!(app.graph_stats().nodes, before);
        assert_eq!(app.stats().nodes, ui_before.nodes);
        assert_eq!(app.stats().owners, ui_before.owners);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn production_chat_panel_keeps_input_owner_draft_and_bounds_across_source_gaps() {
    let _secure = isolated_secure_store();
    let directory = tempfile::tempdir().unwrap();
    let (app, executor) = host();
    let scope = app.scope();
    let context = fixture(scope, directory.path());
    let suspended = scope.cage(false);
    let mounted_context = context.clone();
    app.mount(widget(move |scope| {
        super::super::page::chat_panel(scope, mounted_context.clone(), props(suspended))
            .build(scope)
    }))
    .unwrap();
    pump(&app, &executor);
    let input = nodes(&app, "chat-input");
    assert_eq!(input.len(), 1);
    let input = input[0];
    assert!(edit(&app, input, "unsent retained draft").unwrap());
    pump(&app, &executor);
    let before = app.graph_stats();
    let ui_before = app.stats();
    for _ in 0..8 {
        suspended.revise(|value| *value = true);
        pump(&app, &executor);
        assert_eq!(nodes(&app, "chat-input"), vec![input]);
        let surface = nodes(&app, "chat-retained-target");
        assert_eq!(surface.len(), 1);
        {
            let tree = app.tree();
            let semantics = tree
                .node(surface[0])
                .unwrap()
                .descriptor
                .view()
                .semantics
                .as_ref()
                .unwrap();
            assert!(semantics.hidden && semantics.inert);
        }
        let _ = edit(&app, input, "must not reach hidden composer");
        assert_eq!(value(&app, input), "unsent retained draft");
        suspended.revise(|value| *value = false);
        pump(&app, &executor);
        assert_eq!(nodes(&app, "chat-input"), vec![input]);
        assert_eq!(value(&app, input), "unsent retained draft");
        let after = app.graph_stats();
        assert_eq!(
            after.nodes, before.nodes,
            "temporary gaps must not accumulate reactive sources"
        );
        assert_eq!(
            app.stats().owners,
            ui_before.owners,
            "temporary gaps must not accumulate presentation owners"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn production_route_return_restores_typed_draft_and_retires_previous_input_nodes() {
    let _secure = isolated_secure_store();
    let directory = tempfile::tempdir().unwrap();
    let (app, executor) = host();
    let context = fixture(app.scope(), directory.path());
    let suspended = app.scope().cage(false);
    let mut retained_nodes = Vec::new();
    let mut ui_owners = Vec::new();
    let mut graph_nodes = Vec::new();
    for visit in 0..4 {
        let context = context.clone();
        let owner = app
            .scope()
            .mount_with(|| {
                widget(move |scope| {
                    super::super::page::chat_panel(scope, context.clone(), props(suspended))
                        .build(scope)
                })
            })
            .unwrap();
        pump(&app, &executor);
        let input = nodes(&app, "chat-input");
        assert_eq!(input.len(), 1);
        let input = input[0];
        if visit == 0 {
            assert!(edit(&app, input, "route return keeps this draft").unwrap());
        } else {
            assert_eq!(value(&app, input), "route return keeps this draft");
        }
        retained_nodes.push(input);
        ui_owners.push(app.stats().owners);
        graph_nodes.push(app.graph_stats().nodes);
        drop(owner);
        pump(&app, &executor);
        assert!(
            app.tree().node(input).is_err(),
            "retired routes must remove their real input node"
        );
    }
    assert!(
        ui_owners.windows(2).all(|pair| pair[0] == pair[1]),
        "route returns must not accumulate mounted owners"
    );
    assert!(retained_nodes.windows(2).all(|pair| pair[0] != pair[1]));
    assert!(
        graph_nodes[1..].windows(2).all(|pair| pair[0] == pair[1]),
        "after warmup, returning to the same real target must reuse common reactive state: {graph_nodes:?}"
    );
    eprintln!("chat route return graph nodes={graph_nodes:?}, presentation owners={ui_owners:?}");
}

#[test]
fn production_retained_surface_keeps_official_file_controller_and_blocks_activation() {
    let app = glory::App::memory();
    let ready = app.scope().cage(true);
    let control = app.scope().cage(None::<sapid::FileController>);
    let activations = Rc::new(RefCell::new(0usize));
    let observed = activations.clone();
    app.mount(widget(move |scope| {
        retained_surface(
            scope,
            ready,
            Box::new(
                view().fill((
                    sapid::file_button()
                        .label("Retained attachment")
                        .controller_ref(control),
                    sapid::button()
                        .label("Guarded action")
                        .class("retained-guarded-action")
                        .on_press({
                            let observed = observed.clone();
                            move || *observed.borrow_mut() += 1
                        }),
                )),
            ),
        )
        .build(scope)
    }))
    .unwrap();
    let file = control
        .get_untracked()
        .expect("official file controller mounted");
    let action = nodes(&app, "retained-guarded-action")[0];
    assert!(
        app.dispatch(action, glory::render::Event::Activate)
            .unwrap()
    );
    assert_eq!(*activations.borrow(), 1);
    ready.revise(|value| *value = false);
    app.flush().unwrap();
    assert!(file.files().try_get().is_ok());
    let _ = app.dispatch(action, glory::render::Event::Activate);
    assert_eq!(
        *activations.borrow(),
        1,
        "hidden/inert must reject programmatic activation"
    );
    ready.revise(|value| *value = true);
    app.flush().unwrap();
    assert!(file.files().try_get().is_ok());
    assert_eq!(nodes(&app, "retained-guarded-action"), vec![action]);
    assert!(
        app.dispatch(action, glory::render::Event::Activate)
            .unwrap()
    );
    assert_eq!(*activations.borrow(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn scheduled_send_readiness_gaps_keep_the_real_picker_owner_until_user_closes() {
    let directory = tempfile::tempdir().unwrap();
    let (app, executor) = host();
    let context = fixture(app.scope(), directory.path());
    let account = context.active_account.get_untracked().unwrap();
    let target = props(app.scope().cage(false));
    let open = app.scope().cage(true);
    let writable = app.scope().cage(true);
    let draft = app.scope().cage("preserved schedule body".to_owned());
    let status = app.scope().cage(String::new());
    app.mount(super::super::composer::scheduled_send_surface(
        open,
        move |scope| {
            super::super::scheduled_send_panel::scheduled_send_panel(
                scope,
                context.clone(),
                super::super::scheduled_send_panel::ScheduledSendPanelContext {
                    realm_id: target.selected_realm_id.clone(),
                    strand_id: target.initial_strand_id.clone(),
                    authority: account.authority.clone(),
                    device_id: account.device_id.clone(),
                    token: context.token,
                    draft,
                    status_msg: status,
                    writable: writable.into(),
                },
            )
        },
    ))
    .unwrap();
    pump(&app, &executor);
    let picker = nodes(&app, "scheduled-send-at-input");
    assert_eq!(picker.len(), 1);
    let owners = app.stats().owners;
    for ready in [false, true, false, true] {
        writable.revise(|value| *value = ready);
        pump(&app, &executor);
        assert_eq!(nodes(&app, "scheduled-send-at-input"), picker);
        assert_eq!(app.stats().owners, owners);
        assert_eq!(draft.get_untracked(), "preserved schedule body");
    }
    open.revise(|value| *value = false);
    pump(&app, &executor);
    assert!(nodes(&app, "scheduled-send-at-input").is_empty());
    open.revise(|value| *value = true);
    pump(&app, &executor);
    assert_ne!(nodes(&app, "scheduled-send-at-input"), picker);
}

#[cfg(feature = "desktop")]
#[tokio::test(flavor = "current_thread")]
async fn native_composer_formats_the_live_selection_without_opening_the_menu() {
    use std::task::{Context, Waker};

    use glory::apace::shell::WindowApp;
    use glory::render::{Action, Event, TextSelection};

    let _secure = isolated_secure_store();
    let directory = tempfile::tempdir().unwrap();
    let window = WindowApp::new();
    window.renderer().set_viewport(880, 440, 1.0).unwrap();
    window.renderer().set_css(&format!(
        "{}\n{}",
        sapid::STRUCTURAL_CSS,
        include_str!(concat!(env!("OUT_DIR"), "/inkson.css"))
    ));
    let app = window.app();
    let context = fixture(app.scope(), directory.path());
    context
        .native_renderer
        .replace(Some(window.renderer().clone()));
    let suspended = app.scope().cage(false);
    window
        .mount(widget(move |scope| {
            super::super::page::chat_panel(scope, context.clone(), props(suspended)).build(scope)
        }))
        .unwrap();
    let observe = || {
        for _ in 0..4 {
            window.observe(&Context::from_waker(Waker::noop())).unwrap();
        }
    };
    observe();
    let input = nodes(app, "chat-input")[0];
    let source = "给发布小组：附件里是这次的界面改动，请确认发布说明。";
    assert!(edit(app, input, source).unwrap());
    observe();
    app.scope().action(Action::Focus(input)).unwrap();
    let select = |start, end| {
        app.scope()
            .set_input_selection(
                input,
                TextSelection {
                    start,
                    end,
                    ..Default::default()
                },
            )
            .unwrap();
    };
    select(0, 0);
    observe();
    assert!(nodes(app, "has-selection").is_empty());
    let prefix = source
        .split_once("发布说明")
        .unwrap()
        .0
        .encode_utf16()
        .count();
    select(prefix, prefix + 4);
    for _ in 0..15 {
        observe();
        if !nodes(app, "has-selection").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        nodes(app, "has-selection"),
        nodes(app, "composer-format-tools")
    );
    assert_eq!(
        nodes(app, "attachment-menu"),
        nodes(app, "attachment-menu-hidden")
    );
    let bounds = |name| {
        let id = nodes(app, name)[0];
        let measured = Rc::new(std::cell::Cell::new(None));
        let result = measured.clone();
        app.scope()
            .request(glory::render::Query::Bounds(id), move |reply| {
                if let Ok(glory::render::QueryValue::Bounds(rect)) = reply {
                    result.set(Some(rect));
                }
            })
            .unwrap();
        observe();
        measured.get().unwrap()
    };
    let tools = bounds("composer-format-tools");
    let notice = bounds("compose-upload-progress");
    let field = bounds("chat-input");
    assert!(
        tools.y >= notice.y + notice.height,
        "{tools:?} overlaps {notice:?}"
    );
    assert!(
        tools.x > field.x + 100.0,
        "toolbar should follow the trailing selection"
    );
    select(0, 1);
    for _ in 0..20 {
        observe();
        if bounds("composer-format-tools").x < tools.x - 100.0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    let at_start = bounds("composer-format-tools");
    assert!((at_start.x - field.x).abs() < 2.0);
    let bold = nodes(app, "format-bold")[0];
    // Move the range again and activate before the next visibility sample.
    select(1, 5);
    app.scope().action(Action::Focus(bold)).unwrap();
    observe();
    app.dispatch(bold, Event::Activate).unwrap();
    observe();
    assert_eq!(
        value(app, input),
        "给**发布小组**：附件里是这次的界面改动，请确认发布说明。"
    );
    select(0, 0);
    for _ in 0..15 {
        observe();
        if nodes(app, "has-selection").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(nodes(app, "has-selection").is_empty());

    window.renderer().set_viewport(390, 560, 1.0).unwrap();
    let wrapped = "本周发布说明已经整理好，请大家复核最后一项。";
    assert!(edit(app, input, wrapped).unwrap());
    observe();
    let end = wrapped.encode_utf16().count();
    select(end - 5, end - 1);
    for _ in 0..20 {
        observe();
        if !nodes(app, "has-selection").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(!nodes(app, "has-selection").is_empty());
    let narrow = bounds("chat-input");
    let floating = bounds("composer-format-tools");
    assert!(
        floating.x >= narrow.x - 1.0
            && floating.x + floating.width <= narrow.x + narrow.width + 1.0,
        "narrow field {narrow:?}, toolbar {floating:?}"
    );
    assert!(
        floating.y
            >= bounds("compose-upload-progress").y + bounds("compose-upload-progress").height
    );
}

#[tokio::test(flavor = "current_thread")]
async fn attachment_reader_mounts_on_image_visibility_or_explicit_long_text_demand() {
    let _secure = isolated_secure_store();
    let directory = tempfile::tempdir().unwrap();
    let (app, executor) = host();
    let context = fixture(app.scope(), directory.path());
    let visible = app.scope().cage(false);
    app.mount(widget(move |scope| {
        let mut views = Vec::new();
        for kind in [
            arkret_sdk::ContentBlockKind::Image,
            arkret_sdk::ContentBlockKind::LongText,
        ] {
            let block = arkret_sdk::ContentBlock {
                kind,
                body: "signed prefix".into(),
                parts: Vec::new(),
                extra: Default::default(),
            };
            views.push(super::super::attachment_renderer::attachment_on_demand(
                scope,
                context.clone(),
                &block,
                scope.bond(move || visible.get()),
                None,
                move |_, requested| {
                    super::super::native::button("Close", "mounted-reader", true, move || {
                        requested.revise(|value| *value = false)
                    })
                },
            ));
        }
        super::super::native::block("attachments", views).build(scope)
    }))
    .unwrap();
    pump(&app, &executor);
    assert!(nodes(&app, "mounted-reader").is_empty());
    assert_eq!(nodes(&app, "attachment-text-prefix").len(), 1);
    visible.revise(|value| *value = true);
    pump(&app, &executor);
    assert_eq!(nodes(&app, "mounted-reader").len(), 1);
    let open = nodes(&app, "attachment-open")[0];
    app.dispatch(open, glory::render::Event::Activate).unwrap();
    pump(&app, &executor);
    assert_eq!(nodes(&app, "mounted-reader").len(), 2);
    visible.revise(|value| *value = false);
    pump(&app, &executor);
    let readers = nodes(&app, "mounted-reader");
    assert_eq!(readers.len(), 1);
    app.dispatch(readers[0], glory::render::Event::Activate)
        .unwrap();
    pump(&app, &executor);
    assert!(nodes(&app, "mounted-reader").is_empty());
    assert_eq!(nodes(&app, "attachment-text-prefix").len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_strand_header_uses_shared_call_route_and_private_surface_has_no_call() {
    use super::super::{call_entry, snapshot};
    let _secure = isolated_secure_store();
    let directory = tempfile::tempdir().unwrap();
    let (app, executor) = host();
    let context = fixture(app.scope(), directory.path());
    let mut shared = props(app.scope().cage(false));
    shared.embedded = false;
    let event_id =
        |byte| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [byte; 32]);
    let ambient = arkret_sdk::RealmId::from_event_id(&event_id(39));
    context
        .selected_realm_id
        .revise(|realm| *realm = ambient.to_string());
    let owner = context.active_account.get_untracked().unwrap().authority;
    let sidecar = crate::sidecar::HostedSidecarState {
        trace_id: "mixed-shared-header".into(),
        controller_account_id: owner.clone(),
        addressed_agent_ids: vec![],
        addressed_agent_label: String::new(),

        source_realm_id: shared.selected_realm_id.clone(),
        source_strand_id: shared.initial_strand_id.clone(),
        sidecar_id: arkret_sdk::RealmId::from_event_id(&event_id(38)),
        access_readiness: arkret_sdk::SidecarAccessReadiness::KeyMaterialPending,

        mls_context: Some(arkret_sdk::SidecarMlsContext {
            participant_authority_digest: arkret_sdk::Hash::new(format!(
                "sha256:{}",
                "1".repeat(64)
            ))
            .unwrap(),
            mls_group_id: arkret_sdk::ScopeRef::Realm {
                realm_id: arkret_sdk::RealmId::from_event_id(&event_id(38)),
            }
            .canonical_mls_group_id()
            .unwrap(),
            epoch: 0,
            genesis_event_ref: arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [55; 32],
            ),
            current_controller_device_ready: false,
        }),
        native_mls_ready: false,
        plaintext_ready: false,
        audience_revision_floor: 0,
        reviewed_audience_revision: None,
        reviewed_audience: None,
        effective_endpoints: vec![],
        migrated_draft: String::new(),
        opened_at: arkret_canonical::Timestamp::now(),
    };
    context
        .hosted_sidecar
        .revise(|hosted| *hosted = Some(sidecar.clone()));
    assert!(
        snapshot::active_sidecar(&context, &shared, &owner, &shared.initial_strand_id).is_some()
    );
    assert_ne!(shared.selected_realm_id, ambient.as_str());
    assert_eq!(
        call_entry::shared_header_call_realm(&shared)
            .unwrap()
            .as_str(),
        shared.selected_realm_id,
    );
    let mut private = shared.clone();
    private.sidecar_session = Some(sidecar);
    assert!(call_entry::shared_header_call_realm(&private).is_none());

    let peer = arkret_sdk::ActorId::account(
        crate::test_support::AccountFixture::new("ak:did_core:web:bob.example")
            .build()
            .authority,
    );
    let route_realm = shared.selected_realm_id.clone();
    context.state_store.write(|store| {
        store.save_realm_tree_projection(
            route_realm.clone(),
            serde_json::json!({
                "member_roster_entries": [{"actor_id": peer, "membership": "join"}],
                "member_roster_entries_limited": false,
            }),
        );
    });
    let controls_context = context.clone();
    app.mount(widget(move |scope| {
        let context = &controls_context;
        let mut shared_actions = Vec::new();
        let picker = call_entry::controls(scope, context.clone(), &shared, &mut shared_actions);
        let mut private_actions = Vec::new();
        let private_picker =
            call_entry::controls(scope, context.clone(), &private, &mut private_actions);
        assert!(private_actions.is_empty());
        shared_actions.extend([picker, private_picker]);
        crate::presentation::widgets::line("mixed-call-header-fixture", shared_actions).build(scope)
    }))
    .unwrap();
    pump(&app, &executor);
    let voice = nodes(&app, "chat-call-voice-button");
    assert_eq!(voice.len(), 1);
    assert_eq!(nodes(&app, "chat-call-video-button").len(), 1);
    app.dispatch(voice[0], Event::Activate).unwrap();
    pump(&app, &executor);
    let targets = nodes(&app, "call-target-choice");
    assert_eq!(targets.len(), 1);
    app.dispatch(targets[0], Event::CheckedChanged(true))
        .unwrap();
    pump(&app, &executor);
    let start = nodes(&app, "chat-call-start");
    assert_eq!(start.len(), 1);
    app.dispatch(start[0], Event::Activate).unwrap();
    assert!(matches!(
        context.route.get_untracked(),
        Route::Call { realm_id, peer: selected, .. }
            if realm_id == route_realm && selected == peer.to_string()
    ));
}
