use glory::render::{Event, NodeId, Props};

use super::*;
fn nodes(app: &glory::ui::App) -> Vec<NodeId> {
    let tree = app.tree();
    let mut pending = tree.roots().to_vec();
    let mut out = Vec::new();
    while let Some(id) = pending.pop() {
        out.push(id);
        pending.extend(tree.node(id).unwrap().children.iter().copied());
    }
    out
}
fn input(app: &glory::ui::App) -> NodeId {
    nodes(app)
        .into_iter()
        .find(|id| {
            let tree = app.tree();
            let view = tree.node(*id).unwrap().descriptor.view();
            view.classes.iter().any(|class| class == "chat-input")
                && matches!(view.props, Props::Input(_))
        })
        .expect("production embedded composer exists")
}
fn value(app: &glory::ui::App, id: NodeId) -> String {
    let tree = app.tree();
    match tree.node(id).unwrap().descriptor.view().props {
        Props::Input(input) => input.value.clone(),
        _ => panic!("message input"),
    }
}
fn class_node(app: &glory::ui::App, class: &str) -> NodeId {
    nodes(app)
        .into_iter()
        .find(|id| {
            app.tree()
                .node(*id)
                .unwrap()
                .descriptor
                .view()
                .classes
                .iter()
                .any(|value| value == class)
        })
        .unwrap_or_else(|| panic!("missing production class {class}"))
}
fn text_content(app: &glory::ui::App, class: &str) -> String {
    let mut pending = vec![class_node(app, class)];
    let mut content = String::new();
    while let Some(id) = pending.pop() {
        let tree = app.tree();
        let node = tree.node(id).unwrap();
        if node
            .descriptor
            .view()
            .semantics
            .as_ref()
            .is_some_and(|value| value.hidden)
        {
            continue;
        }
        match node.descriptor.view().props {
            Props::Text(text) => content.push_str(&text.content),
            Props::Button(button) => content.push_str(&button.label),
            _ => {}
        }
        pending.extend(node.children.iter().rev().copied());
    }
    content
}
fn settle(app: &glory::ui::App, executor: &glory::core::executor::Executor) {
    for _ in 0..64 {
        executor.poll_one();
        app.flush().unwrap();
    }
}
#[tokio::test(flavor = "current_thread")]
async fn production_card_detail_keeps_chat_draft_owner_across_current_updates_and_gaps() {
    exercise_card_detail_current_updates(false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn late_accepted_assignment_reopens_selected_without_replacing_discussion_owner() {
    exercise_card_detail_current_updates(true, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn late_accepted_assignment_refreshes_pristine_open_picker() {
    exercise_card_detail_current_updates(true, true).await;
}

async fn exercise_card_detail_current_updates(late_assignment: bool, while_open: bool) {
    let directory = tempfile::Builder::new()
        .prefix("card-detail-owner-")
        .tempdir()
        .unwrap();
    let executor = Rc::new(glory::core::executor::Executor::new(256));
    let app = glory::ui::App::with_host(executor.clone(), glory::render::memory::Memory::new);
    let authority = crate::test_support::authority("ak:did_core:web:alice.example");
    let realm = super::super::tests::TEST_REALM_ID.to_string();
    let device =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001").unwrap();
    let account:crate::config::ActiveAccountContext=serde_json::from_value(serde_json::json!({"profile_id":"card-owner","authority":authority,"principal_control_realm_id":realm,"resolution":{"did":"did:web:alice.example","method_history_head":"head-1","version_id":"1","resolution_event_ref":"accepted-resolution","updated_at":"2026-10-20T00:00:00.000Z"},"device_id":device,"server_url":"https://browser.example/"})).unwrap();
    let config = crate::config::ClientConfig {
        active_account: Some(account),
        ..Default::default()
    };
    let make_card = |byte| {
        let id = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [byte; 32],
        ))
        .to_string();
        let mut card = super::super::tests::test_card(&id, "U");
        card.primary_strand_id = id;
        card.authoring_basis = Some(arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([byte; 32]),
            stream_position: 1,
        });
        card
    };
    let mut first = make_card(0x37);
    let assigned_actor = arkret_sdk::ActorId::account(authority.clone());
    let assignment = CardAssignedToRelation {
        relation_id: "fixture-assigned-relation".into(),
        actor_id: assigned_actor.clone(),
    };
    if !late_assignment {
        first.assigned_to_relations.push(assignment.clone());
    }
    first.due = "2026-10-15".into();
    let second = make_card(0x38);
    let route = Route::KanbanTask {
        realm_id: realm.clone(),
        task_id: first.id.clone(),
        tab: "discussion".into(),
    };
    let context = InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                directory.path().join("config.json"),
            ),
            config,
            state_store: SharedStateStore::new(LocalStateStore::with_path(
                directory.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        route.clone(),
        |_| {
            Box::pin(async {
                crate::runtime::session::CurrentSessionRefresh::retry_later("fixture")
            })
        },
    );
    let scope = app.scope();
    let c = new_kanban_controller(scope, &route, vec![], None);
    c.selected_card.revise(|value| *value = Some(first.clone()));
    c.card_detail_tab
        .revise(|value| *value = CardDetailContentTab::Discussion);
    c.card_detail_discussion_mounted_for
        .revise(|value| *value = Some(first.primary_strand_id.clone()));
    let suspended = discussion_suspended(scope, c.selected_card, first.primary_strand_id.clone());
    let revisions = vec![
        CardSynthesisRevision {
            id: "history-v1".into(),
            body: "Original synthesis".into(),
            actor_id: "did:web:bob.example".into(),
            author_label: "Bob".into(),
            timestamp_label: "Earlier".into(),
            sort_key: "1".into(),
        },
        CardSynthesisRevision {
            id: "history-v2".into(),
            body: "Updated synthesis".into(),
            actor_id: authority.principal_id.to_string(),
            author_label: "Alice".into(),
            timestamp_label: "Now".into(),
            sort_key: "2".into(),
        },
    ];
    let latest = revisions.last().unwrap().clone();
    let entries = vec![CardSynthesisTrackEntry {
        id: "synthesis-entry".into(),
        body: latest.body,
        actor_id: latest.actor_id,
        author_label: latest.author_label,
        timestamp_label: latest.timestamp_label,
        sort_key: latest.sort_key,
        edited: true,
        revisions,
    }];
    app.mount(card_detail(
        scope,
        context.clone(),
        c,
        CardDetailContext {
            principal_id: authority.principal_id.clone(),
            authority: authority.clone(),
            device_id: device.clone(),
            selected_realm_id: realm.clone(),
            projection_realm_id: realm.clone(),
            pre_join_titles: scope.bond(Default::default),
            synthesis_entries: scope.bond(move || entries.clone()),
            selected_scope_security_encrypted: scope.bond(|| Some(false)),
        },
    ))
    .unwrap();
    settle(&app, &executor);
    // Accepted assignment can arrive after this card surface was mounted.
    // Reopening reads that current card, including actors outside the roster.
    if late_assignment && !while_open {
        first.assigned_to_relations.push(assignment.clone());
        c.selected_card.revise(|value| *value = Some(first.clone()));
        settle(&app, &executor);
    }
    // Exercise the actual production controls before checking the retained
    // discussion owner. The assigned actor remains visible without a roster.
    class_node(&app, "card-detail-header");
    class_node(&app, "card-detail-title-meta");
    class_node(&app, "card-detail-tabs-section");
    c.card_detail_sidebar_visible
        .revise(|visible| *visible = true);
    settle(&app, &executor);
    if !late_assignment {
        app.dispatch(
            class_node(&app, "card-detail-calendar-edit"),
            Event::Activate,
        )
        .unwrap();
        settle(&app, &executor);
        let dialog = class_node(&app, "card-detail-calendar-editor-dialog");
        let mut pending = vec![class_node(&app, "card-detail-calendar-start-input")];
        let start = loop {
            let id = pending.pop().expect("calendar input descendant");
            let tree = app.tree();
            let node = tree.node(id).unwrap();
            if let Props::Input(props) = node.descriptor.view().props {
                break (id, props.revision);
            }
            pending.extend(node.children.iter().copied());
        };
        app.dispatch(
            start.0,
            Event::ValueChanged {
                value: "2026-10-05T09:00:00".into(),
                composing: false,
                revision: start.1,
            },
        )
        .unwrap();
        settle(&app, &executor);
        context.state_revision.revise(|revision| *revision += 1);
        context.realm_live_epoch.revise(|epoch| *epoch += 1);
        c.selected_card
            .revise(|card| card.as_mut().unwrap().title = "Accepted current title".into());
        settle(&app, &executor);
        assert_eq!(
            class_node(&app, "card-detail-calendar-editor-dialog"),
            dialog,
            "background current updates must not remount the active modal or steal focus"
        );
        assert_eq!(value(&app, start.0), "2026-10-05T09:00:00");
        assert_eq!(
            c.card_edit_calendar.get_untracked().start,
            "2026-10-05T09:00:00"
        );
        app.dispatch(
            class_node(&app, "card-detail-cancel-edit-button"),
            Event::Activate,
        )
        .unwrap();
        settle(&app, &executor);
    }
    let sidebar_tabs = class_node(&app, "sapid-tab-list");
    let tab_triggers = nodes(&app)
        .into_iter()
        .filter(|id| {
            app.tree()
                .node(*id)
                .unwrap()
                .descriptor
                .view()
                .classes
                .iter()
                .any(|class| class == "sapid-tab")
        })
        .collect::<Vec<_>>();
    context.state_revision.revise(|revision| *revision += 1);
    settle(&app, &executor);
    assert_eq!(class_node(&app, "sapid-tab-list"), sidebar_tabs);
    assert_eq!(
        nodes(&app)
            .into_iter()
            .filter(|id| app
                .tree()
                .node(*id)
                .unwrap()
                .descriptor
                .view()
                .classes
                .iter()
                .any(|class| class == "sapid-tab"))
            .collect::<Vec<_>>(),
        tab_triggers
    );
    app.dispatch(
        class_node(&app, "card-detail-assignee-add"),
        Event::Activate,
    )
    .unwrap();
    settle(&app, &executor);
    class_node(&app, "assignee-popover");
    if late_assignment && while_open {
        first.assigned_to_relations.push(assignment.clone());
        c.selected_card.revise(|value| *value = Some(first.clone()));
        settle(&app, &executor);
    }
    let option = class_node(&app, "assignee-option");
    assert!(
        c.assignee_selected_actor_ids
            .get_untracked()
            .contains(&assigned_actor)
    );
    assert_eq!(
        app.tree()
            .node(option)
            .unwrap()
            .descriptor
            .view()
            .semantics
            .as_ref()
            .and_then(|value| value.pressed),
        Some(true)
    );
    app.dispatch(option, Event::Activate).unwrap();
    settle(&app, &executor);
    assert_eq!(
        class_node(&app, "assignee-option"),
        option,
        "selecting preserves the option node and focus"
    );
    assert!(
        !c.assignee_selected_actor_ids
            .get_untracked()
            .contains(&assigned_actor)
    );
    // A later current presentation must not undo an explicit draft edit.
    let mut concurrent = first.clone();
    concurrent.title = "Updated card presentation".into();
    c.selected_card.revise(|value| *value = Some(concurrent));
    settle(&app, &executor);
    assert_eq!(class_node(&app, "sapid-tab-list"), sidebar_tabs);
    assert!(
        !c.assignee_selected_actor_ids
            .get_untracked()
            .contains(&assigned_actor),
        "a user's unsaved selection survives a current update"
    );
    let filter = class_node(&app, "card-detail-assignee-filter");
    let revision = match app.tree().node(filter).unwrap().descriptor.view().props {
        Props::Input(input) => input.revision,
        _ => panic!("real assignee input"),
    };
    app.dispatch(
        filter,
        Event::ValueChanged {
            value: "no such member".into(),
            composing: false,
            revision,
        },
    )
    .unwrap();
    settle(&app, &executor);
    class_node(&app, "assignee-option-empty");
    app.dispatch(
        class_node(&app, "card-detail-assignee-cancel"),
        Event::Activate,
    )
    .unwrap();
    settle(&app, &executor);
    assert!(!c.assignee_picker_open.get_untracked());
    assert!(c.assignee_filter.get_untracked().is_empty());
    assert_eq!(
        card_assigned_actor_ids(&c.selected_card.get_untracked().unwrap()),
        vec![assigned_actor]
    );
    app.dispatch(class_node(&app, "card-detail-due-trigger"), Event::Activate)
        .unwrap();
    settle(&app, &executor);
    class_node(&app, "due-date-modal-head");
    class_node(&app, "due-date-modal-body");
    class_node(&app, "due-date-modal-actions");
    assert_eq!(
        nodes(&app)
            .into_iter()
            .filter(|id| app
                .tree()
                .node(*id)
                .unwrap()
                .descriptor
                .view()
                .classes
                .iter()
                .any(|class| class == "sapid-calendar-day"))
            .count(),
        42
    );
    let day = nodes(&app)
        .into_iter()
        .find(|id| {
            app.tree()
                .node(*id)
                .unwrap()
                .descriptor
                .view()
                .name
                .as_deref()
                == Some(
                    sapid::DateLocale::En
                        .date_label(sapid::CivilDate::parse_iso("2026-10-20").unwrap())
                        .as_str(),
                )
        })
        .unwrap();
    app.dispatch(day, Event::Activate).unwrap();
    settle(&app, &executor);
    assert_eq!(c.due_edit_value.get_untracked(), "2026-10-20");
    app.dispatch(class_node(&app, "card-detail-due-cancel"), Event::Activate)
        .unwrap();
    settle(&app, &executor);
    assert!(!c.due_picker_open.get_untracked());
    assert_eq!(
        c.selected_card.get_untracked().unwrap().due,
        "2026-10-15",
        "cancel never writes the selected card"
    );
    let editor = input(&app);
    assert!(!suspended.get());
    let revision = {
        let tree = app.tree();
        match tree.node(editor).unwrap().descriptor.view().props {
            Props::Input(input) => input.revision,
            _ => unreachable!(),
        }
    };
    app.dispatch(
        editor,
        Event::ValueChanged {
            value: "unsent card discussion".into(),
            composing: false,
            revision,
        },
    )
    .unwrap();
    assert_eq!(value(&app, editor), "unsent card discussion");
    // Select a real historical revision through the production popup while
    // the discussion input and its unsent draft remain mounted.
    app.dispatch(
        class_node(&app, "card-detail-tab-synthesis"),
        Event::Activate,
    )
    .unwrap();
    settle(&app, &executor);
    class_node(&app, "is-own");
    class_node(&app, "is-latest");
    assert_eq!(text_content(&app, "card-synthesis-author"), "AliceME");
    assert_eq!(text_content(&app, "card-synthesis-time"), "Now");
    app.dispatch(
        class_node(&app, "card-synthesis-history-trigger"),
        Event::Activate,
    )
    .unwrap();
    settle(&app, &executor);
    assert_eq!(
        text_content(&app, "card-synthesis-history-latest"),
        "latest"
    );
    assert_eq!(
        text_content(&app, "card-synthesis-history-self-badge"),
        "ME"
    );
    let old_version = nodes(&app)
        .into_iter()
        .find(|id| {
            app.tree()
                .node(*id)
                .unwrap()
                .descriptor
                .view()
                .name
                .as_deref()
                == Some("v1 Bob Earlier")
        })
        .unwrap();
    app.dispatch(old_version, Event::Activate).unwrap();
    settle(&app, &executor);
    class_node(&app, "is-history");
    assert_eq!(text_content(&app, "card-synthesis-author"), "Bob");
    assert_eq!(text_content(&app, "card-synthesis-time"), "Earlier");
    assert!(!nodes(&app).iter().any(|id| {
        app.tree()
            .node(*id)
            .unwrap()
            .descriptor
            .view()
            .classes
            .iter()
            .any(|class| class == "card-synthesis-history-menu" || class == "is-own")
    }));
    assert!(nodes(&app).iter().any(|id| matches!(app.tree().node(*id).unwrap().descriptor.view().props, Props::Text(text) if text.content == "Original synthesis")));
    app.dispatch(
        class_node(&app, "card-synthesis-latest-button"),
        Event::Activate,
    )
    .unwrap();
    settle(&app, &executor);
    class_node(&app, "is-own");
    class_node(&app, "is-latest");
    assert_eq!(text_content(&app, "card-synthesis-time"), "Now");
    app.dispatch(
        class_node(&app, "card-detail-tab-discussion"),
        Event::Activate,
    )
    .unwrap();
    settle(&app, &executor);
    assert_eq!(input(&app), editor);
    assert_eq!(value(&app, editor), "unsent card discussion");
    let mut updated = first.clone();
    updated.title = "Updated title".into();
    c.selected_card
        .revise(|value| *value = Some(updated.clone()));
    settle(&app, &executor);
    assert_eq!(input(&app), editor);
    assert_eq!(value(&app, editor), "unsent card discussion");
    assert!(nodes(&app).iter().any(|id|matches!(app.tree().node(*id).unwrap().descriptor.view().props,Props::Text(text)if text.content=="Updated title")));
    let mut gap = updated.clone();
    gap.authoring_basis = None;
    gap.state = CardState::Quarantined;
    c.selected_card.revise(|value| *value = Some(gap));
    settle(&app, &executor);
    assert!(suspended.get());
    assert_eq!(input(&app), editor);
    c.selected_card.revise(|value| *value = None);
    settle(&app, &executor);
    assert!(suspended.get());
    assert_eq!(input(&app), editor);
    assert_eq!(value(&app, editor), "unsent card discussion");
    c.selected_card.revise(|value| *value = Some(updated));
    settle(&app, &executor);
    assert!(!suspended.get());
    assert_eq!(input(&app), editor);
    assert_eq!(value(&app, editor), "unsent card discussion");
    context.route.revise(|value| {
        *value = Route::KanbanTask {
            realm_id: realm.clone(),
            task_id: second.id.clone(),
            tab: "discussion".into(),
        }
    });
    c.selected_card
        .revise(|value| *value = Some(second.clone()));
    c.card_detail_discussion_mounted_for
        .revise(|value| *value = Some(second.primary_strand_id.clone()));
    settle(&app, &executor);
    let replacement = input(&app);
    assert_ne!(replacement, editor);
    assert_eq!(value(&app, replacement), "");
    assert!(app.tree().node(editor).is_err());
    context.route.revise(|value| {
        *value = Route::KanbanRealm {
            realm_id: realm.clone(),
        }
    });
    settle(&app, &executor);
    assert!(app.tree().node(replacement).is_err());
}
