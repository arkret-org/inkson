use std::cell::RefCell;

use super::*;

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
        pending.extend(node.children.iter().rev().copied());
    }
    found
}

#[test]
fn withdrawal_feedback_survives_ledger_replacement_and_is_separate_per_holder() {
    let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
        std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::default()),
    );
    let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
    let account = crate::test_support::AccountFixture::new("did:web:alice.example").build();
    context
        .active_account
        .revise(|value| *value = Some(account));
    let pool = AuthorityInputPool::new(app.scope());
    let repaint = app.scope().cage(0_u64);
    let observed = Rc::new(RefCell::new(None::<WithdrawalInputs>));
    app.mount(reactive(repaint, {
        let pool = pool.clone();
        let context = context.clone();
        let observed = observed.clone();
        move |_, _| {
            *observed.borrow_mut() = pool.withdrawal_inputs(&context, "ledger-realm");
            paragraph("withdrawal-input-fixture", "ledger")
        }
    }))
    .unwrap();
    app.flush().unwrap();
    let first_node = nodes(&app, "withdrawal-input-fixture")[0];
    let command = observed.borrow().unwrap();
    command.pending.revise(|value| *value = true);
    repaint.revise(|value| *value += 1);
    app.flush().unwrap();
    assert_ne!(first_node, nodes(&app, "withdrawal-input-fixture")[0]);
    let current = observed.borrow().unwrap();
    assert!(current.pending.get_untracked());
    // The old command continuation updates the replacement ledger's read
    // dependency; it cannot be lost with the row that initiated the write.
    command
        .message
        .revise(|value| *value = "confirmed by exact current".into());
    command.refresh.revise(|value| *value += 1);
    command.pending.revise(|value| *value = false);
    assert_eq!(current.refresh.get_untracked(), 1);
    assert_eq!(
        current.message.get_untracked(),
        "confirmed by exact current"
    );
    assert!(!current.pending.get_untracked());
    context.session_generation.revise(|value| *value += 1);
    let replacement = pool.withdrawal_inputs(&context, "ledger-realm").unwrap();
    assert_eq!(replacement.refresh.get_untracked(), 0);
    assert!(replacement.message.get_untracked().is_empty());
    context.active_account.revise(|value| {
        value.as_mut().unwrap().authority.station_id =
            crate::test_support::core_id("did:web:other.example");
    });
    let foreign = pool.withdrawal_inputs(&context, "ledger-realm").unwrap();
    replacement.pending.revise(|value| *value = true);
    assert!(!foreign.pending.get_untracked());
}

#[test]
fn authority_inputs_survive_parent_replacement_and_fence_join_and_holder_changes() {
    let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
        std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::default()),
    );
    let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
    let account = crate::test_support::AccountFixture::new("did:web:alice.example").build();
    context
        .active_account
        .revise(|value| *value = Some(account.clone()));
    let event =
        |byte| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [byte; 32]);
    let realm = arkret_sdk::RealmId::from_event_id(&event(81)).to_string();
    let target = arkret_sdk::StrandId::from_event_id(&event(82)).to_string();
    let agent = arkret_sdk::DidCoreId::new("ak:did_core:web:agent.example").unwrap();
    // These values bind form inputs only, never admission or authorization.
    let basis = app.scope().cage(JoinBasis {
        controller: account.authority.clone(),
        agent: arkret_sdk::AccountId::new(agent.clone(), account.authority.station_id.clone()),
        controller_join: event(83),
        agent_join: event(84),
    });
    let pool = AuthorityInputPool::new(app.scope());
    let repaint = app.scope().cage(0_u64);
    let observed = Rc::new(RefCell::new(None::<AuthorityInputs>));
    app.mount(reactive(repaint, {
        let context = context.clone();
        let observed = observed.clone();
        let target = target.clone();
        let pool = pool.clone();
        move |scope, _| {
            let inputs = pool.inputs(&context, &realm, agent.as_str()).unwrap();
            inputs.bind_basis(Some(basis.get_untracked()));
            *observed.borrow_mut() = Some(inputs);
            choice(
                scope,
                context.clone(),
                "authority-input-fixture",
                "Scope",
                inputs.strand,
                vec![(target.clone(), "Target Chat".into())],
                scope.bond(move || !inputs.pending.get()),
                move |value| inputs.strand.revise(|selected| *selected = value),
            )
        }
    }))
    .unwrap();
    app.flush().unwrap();
    let first = nodes(&app, "native-choice-trigger")[0];
    assert!(app.dispatch(first, glory::render::Event::Activate).unwrap());
    app.flush().unwrap();
    let option = nodes(&app, "sapid-select-option")[0];
    assert!(
        app.dispatch(option, glory::render::Event::Activate)
            .unwrap()
    );
    app.flush().unwrap();
    let inputs = observed.borrow().unwrap();
    assert_eq!(inputs.strand.get_untracked(), target);
    inputs.selected.revise(|values| {
        values.insert("ak.message.create".into());
    });
    inputs.pending.revise(|value| *value = true);
    inputs
        .message
        .revise(|value| *value = "publishing the original selection".into());
    context.active_account.revise(|active| {
        active.as_mut().unwrap().resolution.version_id = "fresh-resolution".into();
    });
    repaint.revise(|revision| *revision += 1);
    app.flush().unwrap();
    let second = nodes(&app, "native-choice-trigger")[0];
    assert_ne!(
        first, second,
        "the parent actually replaced the input control"
    );
    let retained = observed.borrow().unwrap();
    assert_eq!(
        retained.strand.get_untracked(),
        target,
        "a same-holder roster refresh must keep the user's exact Strand"
    );
    assert!(
        retained
            .selected
            .get_untracked()
            .contains("ak.message.create")
    );
    assert!(retained.pending.get_untracked());
    assert_eq!(
        retained.message.get_untracked(),
        "publishing the original selection"
    );
    {
        let tree = app.tree();
        let glory::render::Props::Button(button) =
            &tree.node(second).unwrap().descriptor.view().props
        else {
            panic!("the Select trigger is a real button")
        };
        assert!(
            !button.enabled,
            "a replacement cannot admit a duplicate pending edit"
        );
    }
    let sibling = pool
        .inputs(
            &context,
            arkret_sdk::RealmId::from_event_id(&event(86)).as_ref(),
            "ak:did_core:web:another-agent.example",
        )
        .unwrap();
    assert!(sibling.strand.get_untracked().is_empty());
    assert!(!sibling.pending.get_untracked());
    basis.revise(|value| value.agent_join = event(85));
    repaint.revise(|revision| *revision += 1);
    app.flush().unwrap();
    let replaced = observed.borrow().unwrap();
    assert!(replaced.strand.get_untracked().is_empty());
    assert!(replaced.selected.get_untracked().is_empty());
    replaced.strand.revise(|value| *value = target.clone());
    context.session_generation.revise(|value| *value += 1);
    repaint.revise(|revision| *revision += 1);
    app.flush().unwrap();
    assert!(observed.borrow().unwrap().strand.get_untracked().is_empty());
    assert!(!observed.borrow().unwrap().pending.get_untracked());
    observed
        .borrow()
        .unwrap()
        .strand
        .revise(|value| *value = target.clone());
    context.active_account.revise(|value| {
        value.as_mut().unwrap().device_id = "ak:device:01964137-0000-7000-8000-000000000002"
            .parse()
            .unwrap();
    });
    repaint.revise(|revision| *revision += 1);
    app.flush().unwrap();
    assert!(observed.borrow().unwrap().strand.get_untracked().is_empty());
}
