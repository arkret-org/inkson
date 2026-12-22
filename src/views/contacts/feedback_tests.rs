use super::*;
use crate::transport::auth::ApiCallError;

#[test]
fn contact_reader_survives_grant_rotation_and_restarts_for_a_new_session() {
    let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
    context.token.revise(|token| *token = "first".into());
    let stamp = ContactSessionStamp::observe(app.scope(), context.clone());
    let wakes = Rc::new(std::cell::Cell::new(0));
    let observed = wakes.clone();
    app.scope().effect(move || {
        let _ = stamp.get();
        observed.set(observed.get() + 1);
    });
    app.flush().unwrap();
    let initial = wakes.get();
    context.token.revise(|token| *token = "rotated".into());
    app.flush().unwrap();
    assert_eq!(wakes.get(), initial);
    context.session_generation.revise(|value| *value += 1);
    app.flush().unwrap();
    assert_eq!(wakes.get(), initial + 1);
}

#[test]
fn open_contact_detail_observes_acceptance_and_keeps_equal_refresh_mounted() {
    let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
    let contact = ContactView {
        peer: arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: crate::test_support::authority("did:web:bob.example"),
        },
        state: arkret_sdk::ContactState::PendingIncoming,
        request_event_ref: Some(arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [8; 32],
        )),
        request_message: Some("  欢迎👋  ".to_owned()),
        response_event_ref: None,
        tombstone_event_ref: None,
        next_prepare_input: None,
        granted_to_peer_scopes: vec![],
        granted_by_peer_scopes: vec![],
        bidirectional_scopes: vec![],
        direct_conversation: None,
        contact_agents: vec![],
        peer_endpoint: None,
    };
    let scope = app.scope();
    let contacts = context.contact_rows;
    contacts.revise(|rows| *rows = vec![contact.clone()]);
    let nav_context = context.clone();
    let selected = scope.cage(contact.peer.contact_actor_id().to_string());
    let old_busy = Rc::new(std::cell::Cell::new(None));
    let row_busy = old_busy.clone();
    let load = scope.cage(Some(Ok(Vec::new())));
    app.mount(live_contact_view(
        load,
        contacts,
        move |scope, _, mut rows| {
            row_busy.set(Some(scope.cage(false)));
            contact_row(
                scope,
                context.clone(),
                rows.remove(0),
                false,
                None,
                Rc::new(|_| {}),
            )
        },
    ))
    .unwrap();
    let class_node = |name: &str| {
        let tree = app.tree();
        let mut nodes = tree.roots().to_vec();
        while let Some(id) = nodes.pop() {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|class| class == name)
            {
                return Some(id);
            }
            nodes.extend(node.children.iter().copied());
        }
        None
    };
    app.flush().unwrap();
    assert!(class_node("contact-message").is_none());
    assert!(class_node("contact-request-message").is_some());
    let accepted = ContactView {
        state: arkret_sdk::ContactState::Accepted,
        ..contact
    };
    contacts.revise(|rows| *rows = vec![accepted.clone()]);
    app.flush().unwrap();
    let first = class_node("contact-message")
        .expect("the open Contact detail exposes Message on acceptance");
    contacts.revise(|rows| *rows = vec![accepted.clone()]);
    app.flush().unwrap();
    assert_eq!(
        class_node("contact-message"),
        Some(first),
        "an identical inbox read preserves the mounted controls"
    );
    let navigation = ContactOpenFence {
        session: ContactSessionStamp::capture(&nav_context),
        route: nav_context.route.get_untracked(),
        selected: Some(selected),
        peer: accepted.peer.contact_actor_id().to_string(),
        request: accepted.request_event_ref.clone(),
        response: accepted.response_event_ref.clone(),
        busy: old_busy.get().unwrap(),
    };
    // A changed public projection remounts the detail while a request is
    // outstanding. The accepted pair on the same page retains its intent.
    contacts.revise(|rows| rows[0].request_message = None);
    app.flush().unwrap();
    assert!(!navigation.busy.is_alive());
    assert!(navigation.current(&nav_context));
    selected.revise(|peer| *peer = "another contact".to_owned());
    assert!(!navigation.current(&nav_context));
    selected.revise(|peer| *peer = navigation.peer.clone());
    contacts.revise(|rows| rows[0].state = arkret_sdk::ContactState::Tombstoned);
    assert!(!navigation.current(&nav_context));
    contacts.revise(|rows| rows[0].state = arkret_sdk::ContactState::Accepted);
    contacts.revise(|rows| rows[0].request_event_ref = None);
    assert!(!navigation.current(&nav_context));
    contacts.revise(|rows| rows[0] = accepted);
    assert!(navigation.current(&nav_context));
    nav_context
        .session_generation
        .revise(|generation| *generation += 1);
    assert!(!navigation.current(&nav_context));
}

#[test]
fn actual_contact_list_selects_an_agent_without_opening_a_conversation() {
    let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
    let selected = app.scope().cage(String::new());
    let agent = ContactListAgent {
        key: "agent:one".into(),
        label: "Test Agent".into(),
        identity: "one".into(),
        own: true,
        target: crate::app::direct_open::DirectConversationTarget::OwnedAgent {
            agent_id: "one".into(),
            controller_principal_id: "controller".into(),
        },
    };
    app.mount(stack(
        "contact-list-items",
        contact_list_rows(
            app.scope(),
            context.clone(),
            &[],
            &[agent],
            "",
            "",
            selected,
        ),
    ))
    .unwrap();
    app.flush().unwrap();
    let tree = app.tree();
    let root = tree.roots()[0];
    let button = tree.node(root).unwrap().children[0];
    drop(tree);
    app.dispatch(button, glory::render::Event::Activate)
        .unwrap();
    app.flush().unwrap();
    assert_eq!(selected.get_untracked(), "agent:one");
    assert_eq!(
        context.route.get_untracked().settings_section(),
        Some("theme")
    );
}

#[test]
fn contact_petname_hydrates_late_and_preserves_unsaved_edits() {
    let app = glory::App::memory();
    let scope = app.scope();
    let saved = scope.cage(String::new());
    let draft = contact_petname_draft(scope, scope.bond(move || saved.get()));
    app.flush().unwrap();
    assert!(draft.get_untracked().is_empty());
    saved.revise(|value| *value = "Bee".into());
    app.flush().unwrap();
    assert_eq!(draft.get_untracked(), "Bee");

    draft.revise(|value| *value = "unsaved local edit".into());
    saved.revise(|value| *value = "new saved petname".into());
    app.flush().unwrap();
    assert_eq!(draft.get_untracked(), "unsaved local edit");

    draft.revise(String::clear);
    saved.revise(|value| *value = "another saved petname".into());
    app.flush().unwrap();
    assert!(draft.get_untracked().is_empty());

    draft.revise(|value| *value = "another saved petname".into());
    saved.revise(String::clear);
    app.flush().unwrap();
    assert!(draft.get_untracked().is_empty());
}

#[test]
fn retained_contact_feedback_rerenders_with_locale_and_keeps_opaque_values() {
    let problem: arkret_sdk::Problem = serde_json::from_value(serde_json::json!({
        "type": "https://arkret.org/problems/internal_error", "title": "Internal error",
        "status": 500, "detail": "private server detail / 原文", "code": "internal_error"
    }))
    .unwrap();
    let feedback = [
        ContactFeedback::new("contacts.action.accepting"),
        ContactFeedback::new("contacts.petname.saved"),
        ContactFeedback::new("contacts.petname.invalid")
            .with_literal("error", "{error} / contacts.title / 原文"),
        ContactFeedback::new("contacts.dm.locally_blocked")
            .with_literal("blockers", "{blockers}, local_block, consent_withdrawn"),
        ContactFeedback::new("contacts.action_failed").with_api_error(ApiCallError::Failed(
            crate::api_error::TransportClientError {
                status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                error: problem,
            }
            .into(),
        )),
        ContactFeedback::new("contacts.action_failed").with_api_error(ApiCallError::Unavailable(
            anyhow::anyhow!("private unavailable diagnostic"),
        )),
        ContactFeedback::new("contacts.action_failed").with_api_error(ApiCallError::AuthExpired(
            anyhow::anyhow!("private session diagnostic"),
        )),
        ContactFeedback::new("contacts.new.send_failed").with_api_error(ApiCallError::Failed(
            anyhow::anyhow!("{}", "local validation {error} / contacts.title / 原文"),
        )),
    ];
    let english = [
        "Accepting…",
        "Petname saved",
        "Invalid petname: {error} / contacts.title / 原文",
        "This direct chat is blocked on this device: {blockers}, local_block, consent_withdrawn",
        "Action failed: Something went wrong while talking to the server. Try again.",
        "Action failed: The server is unavailable right now. Check the server address, or wait a moment and try again.",
        "Action failed: Your session has expired. Sign in again to continue.",
        "Failed to send: local validation {error} / contacts.title / 原文",
    ];
    let chinese = [
        "正在接受…",
        "备注名已保存",
        "备注名无效：{error} / contacts.title / 原文",
        "此私聊在本机被阻止：{blockers}, local_block, consent_withdrawn",
        "操作失败:与服务器通信时出现问题。请重试。",
        "操作失败:服务器当前不可用。请检查服务器地址,或稍等片刻后重试。",
        "操作失败:登录已过期。请重新登录以继续。",
        "发送失败:local validation {error} / contacts.title / 原文",
    ];
    let expected = |values: &[&str]| {
        let mut values = values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>();
        values.sort();
        values
    };
    for (locale, copy) in [
        (crate::i18n::UiLocale::En, &english),
        (crate::i18n::UiLocale::Zh, &chinese),
        (crate::i18n::UiLocale::En, &english),
    ] {
        crate::i18n::with_test_locale(locale, || {
            let mut actual = feedback
                .iter()
                .map(ContactFeedback::render)
                .collect::<Vec<_>>();
            actual.sort();
            assert_eq!(actual, expected(copy));
            assert!(actual.iter().all(|value| !value.contains("private")));
        });
    }
}
