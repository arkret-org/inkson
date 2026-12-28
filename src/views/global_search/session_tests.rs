use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::state::current_index::search::tests::authorized_store;

#[tokio::test(flavor = "current_thread")]
async fn form_accepts_a_new_query_while_the_previous_read_is_pending() {
    use glory::render::{Event, NodeId, Props};

    let (_directory, store, account, _) = authorized_store().await;
    let (dom, harness) = mount(store, account);
    let (context, _) = harness.handles.borrow().clone().unwrap();
    dom.app
        .mount(global_search_panel(dom.scope(), context, "absent".into()))
        .unwrap();
    // Flush UI effects without polling the executor that owns the index read.
    dom.app.flush().unwrap();
    let node_by_class = |class: &str| -> Option<NodeId> {
        let tree = dom.tree();
        let mut pending = tree.roots().to_vec();
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|name| name == class)
            {
                return Some(id);
            }
            pending.extend(node.children.iter().copied());
        }
        None
    };
    assert!(node_by_class("global-search-results-loading").is_some());
    let input = node_by_class("global-search-input").unwrap();
    let revision = match dom.tree().node(input).unwrap().descriptor.view().props {
        Props::Input(field) => field.revision,
        _ => panic!("expected the search text field"),
    };
    dom.dispatch(
        input,
        Event::ValueChanged {
            value: "needle".into(),
            composing: false,
            revision,
        },
    )
    .unwrap();
    dom.app.flush().unwrap();
    let submit = node_by_class("global-search-submit").unwrap();
    assert!(matches!(
        dom.tree().node(submit).unwrap().descriptor.view().props,
        Props::Button(button) if button.enabled
    ));
    dom.dispatch(submit, Event::Activate).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while node_by_class("global-search-result-item").is_none() {
            dom.flush().unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the replacement query must find the authorized message");
}

#[tokio::test(flavor = "current_thread")]
async fn accepted_search_source_remains_readable_after_cold_account_reopen() {
    let (directory, store, account, original) = authorized_store().await;
    drop(store);
    let mut cold = LocalStateStore::with_path(directory.path().join("holder.json"));
    cold.switch_active_account(&account).unwrap();
    let (view, _) = search_local(
        &cold,
        &account.authority,
        &account.device_id,
        "needle",
        &[],
        Some(&["message"]),
        100,
    )
    .await
    .unwrap();
    assert_eq!(view.results.len(), 1);
    assert_eq!(
        view.results[0]["event_id"],
        original.event.event_id.as_str()
    );
    assert_eq!(
        view.results[0]["content"]["body"],
        original.event.payload["content"]["body"]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn unrelated_presentation_revisions_keep_results_and_the_pending_search_owner() {
    let (_directory, store, account, _) = authorized_store().await;
    let (mut dom, harness) = mount(store, account);
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    let results = search.results.get_untracked();
    let completed_epoch = search.search_epoch.get_untracked();
    for _ in 0..32 {
        context.state_revision.revise(|value| *value += 1);
        dom.app.flush().unwrap();
        assert_eq!(
            search.results.get_untracked(),
            results,
            "unrelated presentation updates cannot erase already authorized results"
        );
        assert_eq!(search.search_epoch.get_untracked(), completed_epoch);
    }
    (harness.retry)(());
    assert!(search.loading.get_untracked());
    let pending_epoch = search.search_epoch.get_untracked();
    for _ in 0..32 {
        context.state_revision.revise(|value| *value += 1);
        dom.app.flush().unwrap();
        assert_eq!(
            search.search_epoch.get_untracked(),
            pending_epoch,
            "an unchanged holder and current cut cannot cancel the pending read"
        );
    }
    settle(&mut dom, &harness, 1).await;
    assert_eq!(search.results.get_untracked(), results);
}

#[tokio::test(flavor = "current_thread")]
async fn local_private_material_withdraws_results_without_advancing_the_current_cut() {
    let (_directory, store, account, original) = authorized_store().await;
    let pending = crate::sidecar::PendingSidecarSubmission {
        access: None,
        controller_account_id: account.authority.clone(),
        sidecar_id: arkret_sdk::RealmId::from_event_id(&original.event.event_id),
        source_strand_id: arkret_sdk::StrandId::from_event_id(&original.event.event_id).to_string(),
        exchange_handle: Some(original.event.event_id.to_string()),
        request_context: None,
        message_id: "search-private-source".into(),
        local_operation_id: "search-operation".into(),
    };
    let (mut dom, harness) = mount(store, account);
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    let generation = context.state_store.read(|store| store.current_generation());
    context.state_store.write(|store| {
        crate::sidecar::save_pending_sidecar_submission(store, "search-private-source", &pending)
            .unwrap();
    });
    context.state_revision.revise(|value| *value += 1);
    dom.app.flush().unwrap();
    assert!(
        search.results.get_untracked().is_empty(),
        "new private local material must withdraw the retained body before another read"
    );
    settle(&mut dom, &harness, 0).await;
    assert_eq!(
        context.state_store.read(|store| store.current_generation()),
        generation
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_host_search_uses_secure_grant_without_publishing_it_to_account_state() {
    let (_directory, mut store, account, original) = authorized_store().await;
    let grant = store.session_grant().unwrap();
    store.set_session_grant(None);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
    let reader = shared.clone();
    let writer = shared.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |read| read(&reader.lock().unwrap()),
        move |write| write(&mut writer.lock().unwrap()),
    );
    for variant in 0..4 {
        let mut candidate = grant.clone();
        match variant {
            1 => candidate.account_id.station_id = "ak:did_core:web:other.example".parse().unwrap(),
            2 => {
                candidate.device_id = "ak:device:0196419b-0000-7000-8000-000000000002"
                    .parse()
                    .unwrap()
            }
            3 => candidate.grant_expires_at = Some(arkret_canonical::Timestamp::now()),
            _ => {}
        }
        let (view, deadline) = search_native_index(
            handle.clone(),
            &account.authority,
            &account.device_id,
            &candidate,
            "needle",
            &[],
            100,
        )
        .await
        .unwrap();
        assert_eq!(view.results.len(), usize::from(variant == 0));
        assert_eq!(deadline.is_some(), variant == 0);
        if variant == 0 {
            assert_eq!(view.results[0]["event_id"], json!(original.event.event_id));
            assert_eq!(view.results[0]["covering_commit"], json!(original.commit));
        }
        assert!(shared.lock().unwrap().session_grant().is_none());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_policy_window_withdraws_and_restores_without_a_new_cut() {
    use crate::state::current_index::search::tests::{install_search_policies, search_policy};
    for kind in [
        arkret_wire::PolicyKind::Access,
        arkret_wire::PolicyKind::Moderation,
        arkret_wire::PolicyKind::Retention,
    ] {
        let (_directory, mut store, account, original) = authorized_store().await;
        let initial = arkret_canonical::Timestamp::from_millisecond(
            arkret_canonical::Timestamp::now().as_millisecond(),
        )
        .ok()
        .unwrap();
        let timer = Rc::new(ManualSearchClock::new(initial));
        let starts = initial + jiff::SignedDuration::from_secs(2);
        let ends = starts + jiff::SignedDuration::from_secs(2);
        let policy = search_policy(&original, kind, Some(starts), Some(ends));
        install_search_policies(&mut store, &[policy]).await;
        let generation = store.current_generation();
        let (mut dom, harness) =
            mount_with_clock(store, account, SearchClock::Controlled(timer.clone()));
        settle(&mut dom, &harness, 1).await;
        let (context, search) = harness.handles.borrow().clone().unwrap();
        assert_eq!(timer.now(), initial);
        assert_eq!(search.recheck_at.get_untracked(), Some(starts));
        timer.advance_to(starts);
        settle(&mut dom, &harness, 0).await;
        {
            assert_eq!(search.recheck_at.get_untracked(), Some(ends));
            assert_eq!(
                context.state_store.read(|store| store.current_generation()),
                generation
            );
            assert!(search_holder_ready(&context));
        };
        timer.advance_to(ends);
        settle(&mut dom, &harness, 1).await;
        {
            assert_eq!(search.recheck_at.get_untracked(), None);
            assert_eq!(
                context.state_store.read(|store| store.current_generation()),
                generation
            );
            assert_eq!(
                search.results.get_untracked()[0]["event_id"],
                json!(original.event.event_id)
            );
            assert_eq!(
                search.results.get_untracked()[0]["covering_commit"],
                json!(original.commit)
            );
            assert_eq!(
                search.results.get_untracked()[0]["content"]["body"],
                "exact original needle"
            );
            assert!(search.error_key.get_untracked().is_none());
        };
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_policy_replacement_cancels_the_old_boundary_and_cold_read_rechecks() {
    use crate::state::current_index::search::tests::{install_search_policies, search_policy};
    let (directory, mut store, account, original) = authorized_store().await;
    let initial = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .unwrap();
    let timer = Rc::new(ManualSearchClock::new(initial));
    let old_start = initial + jiff::SignedDuration::from_secs(2);
    let first = search_policy(
        &original,
        arkret_wire::PolicyKind::Retention,
        Some(old_start),
        None,
    );
    install_search_policies(&mut store, std::slice::from_ref(&first)).await;
    let (mut dom, harness) = mount_with_clock(
        store,
        account.clone(),
        SearchClock::Controlled(timer.clone()),
    );
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    let mut replacement = first.clone();
    replacement.not_before = Some(old_start + jiff::SignedDuration::from_secs(2));
    let mut updated = context.state_store.read(|store| store.clone());
    install_search_policies(&mut updated, &[first, replacement.clone()]).await;
    context.state_store.write(|store| *store = updated);
    settle(&mut dom, &harness, 1).await;
    timer.advance_to(old_start + jiff::SignedDuration::from_millis(100));
    settle(&mut dom, &harness, 1).await;
    {
        assert_eq!(search.results.get_untracked().len(), 1);
        assert_eq!(search.recheck_at.get_untracked(), replacement.not_before);
    };
    timer.advance_to(replacement.not_before.unwrap());
    settle(&mut dom, &harness, 0).await;
    let mut reopened = LocalStateStore::with_path(directory.path().join("holder.json"));
    reopened.switch_active_account(&account).unwrap();
    assert!(
        search_local_with_clock(
            (&reopened, SearchClock::Controlled(timer.clone())),
            &account.authority,
            &account.device_id,
            "needle",
            &[],
            None,
            50
        )
        .await
        .unwrap()
        .0
        .results
        .is_empty()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_event_crop_withdraws_visible_body_and_full_replay_cannot_restore_it() {
    use crate::state::current_index::search::tests::{
        install_current_only_search_event_redaction, install_search_disclosure,
    };
    let (directory, store, account, _) = authorized_store().await;
    let (mut dom, harness) = mount(store, account.clone());
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    let mut updated = context.state_store.read(|store| store.clone());
    install_current_only_search_event_redaction(&mut updated).await;
    {
        (harness.retry)(());
        context.state_store.write(|store| *store = updated);
    };
    settle(&mut dom, &harness, 0).await;
    let mut recovered = LocalStateStore::with_path(directory.path().join("holder.json"));
    recovered.switch_active_account(&account).unwrap();
    install_search_disclosure(&mut recovered, true, false).await;
    {
        context.state_store.write(|store| *store = recovered);
        (harness.retry)(());
    };
    settle(&mut dom, &harness, 0).await;
    assert!(search.error_key.get_untracked().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_disclosure_withdraws_and_recovers_only_after_durable_full_publication() {
    use crate::state::current_index::search::tests::install_search_disclosure;
    let (directory, store, account, original) = authorized_store().await;
    let (mut dom, harness) = mount(store, account.clone());
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    let mut updated = context.state_store.read(|store| store.clone());
    install_search_disclosure(&mut updated, false, false).await;
    context.state_store.write(|store| *store = updated);
    settle(&mut dom, &harness, 0).await;
    let mut updated = context.state_store.read(|store| store.clone());
    install_search_disclosure(&mut updated, true, true).await;
    {
        context.state_store.write(|store| *store = updated);
        (harness.retry)(());
    };
    settle(&mut dom, &harness, 0).await;
    let mut recovered = LocalStateStore::with_path(directory.path().join("holder.json"));
    recovered.switch_active_account(&account).unwrap();
    install_search_disclosure(&mut recovered, true, false).await;
    context.state_store.write(|store| *store = recovered);
    settle(&mut dom, &harness, 1).await;
    {
        let rows = search.results.get_untracked();
        assert_eq!(rows[0]["event_id"], original.event.event_id.as_str());
        assert_eq!(
            rows[0]["source_commit"],
            serde_json::to_value(&original.commit).unwrap()
        );
        assert_eq!(rows[0]["content"]["body"], "exact original needle");
    };
    let mut updated = context.state_store.read(|store| store.clone());
    install_search_disclosure(&mut updated, false, false).await;
    context.state_store.write(|store| *store = updated);
    settle(&mut dom, &harness, 0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_local_block_withdraws_visible_body_and_unblock_restores_retained_original() {
    let (directory, store, account, original) = authorized_store().await;
    let (mut dom, harness) = mount(store, account.clone());
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    let actor = original.event.actor_id.to_string();
    let (generation, revision) = {
        let store = context.state_store.read(Clone::clone);
        (
            store.current_generation(),
            store.client_blocklist_revision(),
        )
    };
    {
        assert!(context.state_store.write(|store|store.block_target(
            crate::account_data::BlocklistUiTargetKind::Actor, &actor, None,
            vec![arkret_models_collaboration::objects::productivity::AccountBlocklistSurface::Messages], None,
        )));
        let store = context.state_store.read(Clone::clone);
        assert_eq!(store.current_generation(), generation);
        assert_eq!(store.client_blocklist_revision(), revision);
    };
    settle(&mut dom, &harness, 0).await;
    (harness.retry)(());
    settle(&mut dom, &harness, 0).await;
    let mut recovered = LocalStateStore::with_path(directory.path().join("holder.json"));
    recovered.switch_active_account(&account).unwrap();
    assert!(
        local_decrypted_index_search(
            &recovered,
            &account.authority,
            &account.device_id,
            "needle",
            &[],
            None,
            50
        )
        .await
        .unwrap()
        .results
        .is_empty()
    );
    {
        context.state_store.write(|store| *store = recovered);
        assert!(
            context
                .state_store
                .write(|store| store.unblock_user(&actor))
        );
    };
    settle(&mut dom, &harness, 1).await;
    {
        let results = search.results.get_untracked();
        assert_eq!(results[0]["event_id"], original.event.event_id.as_str());
        assert_eq!(
            results[0]["covering_commit"],
            serde_json::to_value(&original.commit).unwrap()
        );
        assert_eq!(results[0]["content"]["body"], "exact original needle");
        assert!(search.error_key.get_untracked().is_none());
    };
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_blocklist_uses_exact_actor_mode_surface_and_expiry() {
    use arkret_models_collaboration::objects::productivity::{
        AccountBlocklistMode as Mode, AccountBlocklistSurface as Surface,
    };
    for scenario in [
        "block",
        "hide",
        "mute",
        "other_surface",
        "expired",
        "other_station",
    ] {
        let (_directory, store, account, original) = authorized_store().await;
        let (mut dom, harness) = mount(store, account);
        settle(&mut dom, &harness, 1).await;
        let (context, search) = harness.handles.borrow().clone().unwrap();
        let actor = if scenario == "other_station" {
            arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                original
                    .event
                    .actor_id
                    .signing_principal_id()
                    .unwrap()
                    .clone(),
                "ak:did_core:web:other.example".parse().unwrap(),
            ))
        } else {
            original.event.actor_id.clone()
        };
        let mut entry = crate::account_data::new_blocklist_entry(
            crate::account_data::BlocklistUiTargetKind::Actor,
            &actor.to_string(),
            None,
            vec![if scenario == "other_surface" {
                Surface::Calls
            } else {
                Surface::Messages
            }],
            (scenario == "expired")
                .then(|| arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1)),
            arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_mins(1),
        )
        .unwrap();
        entry.mode = match scenario {
            "hide" => Mode::Hide,
            "mute" => Mode::Mute,
            _ => Mode::Block,
        };
        context
            .state_store
            .write(|store| store.set_client_blocklist(1, vec![entry]));
        let expected = usize::from(!matches!(scenario, "block" | "hide"));
        // The explicit query also proves unchanged effective predicates remain
        // searchable when a mute, another surface or another Station is edited.
        (harness.retry)(());
        settle(&mut dom, &harness, expected).await;
        assert!(search.error_key.get_untracked().is_none(), "{scenario}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_pending_request_cannot_republish_a_newly_blocked_sender() {
    let (_directory, store, account, original) = authorized_store().await;
    let (mut dom, harness) = mount(store, account);
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    {
        (harness.retry)(());
        assert!(search.loading.get_untracked());
        assert!(context.state_store.write(|store|store.block_target(
            crate::account_data::BlocklistUiTargetKind::Actor, original.event.actor_id.to_string(), None,
            vec![arkret_models_collaboration::objects::productivity::AccountBlocklistSurface::Messages], None,
        )));
    };
    settle(&mut dom, &harness, 0).await;
    for _ in 0..10 {
        dom.flush().unwrap();
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(2)).await;
        assert!(search.results.get_untracked().is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_current_revision_hides_stale_body_and_recovers_exact_original() {
    let (_directory, store, account, original) = authorized_store().await;
    let (mut dom, harness) = mount(store, account);
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    assert_eq!(
        search.results.get_untracked()[0]["event_id"],
        original.event.event_id.as_str()
    );
    let mut updated = context.state_store.read(|store| store.clone());
    crate::state::current_index::search::tests::install_search_revision(&mut updated, false).await;
    context.state_store.write(|store| *store = updated);
    settle(&mut dom, &harness, 0).await;
    (harness.retry)(());
    settle(&mut dom, &harness, 0).await;
    let mut updated = context.state_store.read(|store| store.clone());
    let revision =
        crate::state::current_index::search::tests::install_search_revision(&mut updated, true)
            .await;
    context.state_store.write(|store| *store = updated);
    settle(&mut dom, &harness, 1).await;
    {
        let results = search.results.get_untracked();
        assert_eq!(results[0]["event_id"], original.event.event_id.as_str());
        assert_eq!(results[0]["content"]["body"], "current replacement needle");
        assert_eq!(
            results[0]["source_event_id"],
            revision.event.event_id.as_str()
        );
        assert_eq!(
            results[0]["source_commit"],
            serde_json::to_value(&revision.commit).unwrap()
        );
        assert!(search.error_key.get_untracked().is_none());
        assert_eq!(
            revision.event.payload["content"]["body"],
            "current replacement needle"
        );
    };
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_current_only_redaction_removes_visible_body_and_retry_stays_empty() {
    let (_directory, store, account, original) = authorized_store().await;
    let (mut dom, harness) = mount(store, account);
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    assert_eq!(
        search.results.get_untracked()[0]["event_id"],
        original.event.event_id.as_str()
    );
    let mut updated = context.state_store.read(|store| store.clone());
    crate::state::current_index::search::tests::install_current_only_search_redaction(&mut updated)
        .await;
    context.state_store.write(|store| *store = updated);
    settle(&mut dom, &harness, 0).await;
    (harness.retry)(());
    settle(&mut dom, &harness, 0).await;
    assert!(search.error_key.get_untracked().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_account_list_removal_withdraws_retained_body_and_cold_retry_stays_empty() {
    let (directory, store, account, original) = authorized_store().await;
    let (mut dom, harness) = mount(store, account.clone());
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    let mut updated = context.state_store.read(|store| store.clone());
    let frame = serde_json::from_value(json!({"kind":"delta","cursor":"ak:cursor:YQ",
        "realm_list_changes":{"upserts":[],"removals":[{"realm_id":original.event.require_realm_id().unwrap(),"revision":100_000}]}})).unwrap();
    crate::state::current_index::search::tests::install_account_scope_frame(&mut updated, &frame)
        .await;
    assert!(updated.search_session_matches(&account.authority, &account.device_id));
    context.state_store.write(|store| *store = updated);
    settle(&mut dom, &harness, 0).await;
    (harness.retry)(());
    settle(&mut dom, &harness, 0).await;
    assert!(search.error_key.get_untracked().is_none());
    let mut cold = LocalStateStore::with_path(directory.path().join("holder.json"));
    cold.switch_active_account(&account).unwrap();
    assert!(cold.search_session_matches(&account.authority, &account.device_id));
    let (view, _) = search_local(
        &cold,
        &account.authority,
        &account.device_id,
        "needle",
        &[],
        Some(&["message"]),
        100,
    )
    .await
    .unwrap();
    assert!(view.results.is_empty());
}
type Handles = (Rc<InksonContext>, LocalSearchState);
#[derive(Clone)]
struct Harness {
    handles: Rc<RefCell<Option<Handles>>>,
    retry: Rc<dyn Fn(())>,
    _directory: Rc<tempfile::TempDir>,
}
fn mount(
    store: LocalStateStore,
    account: crate::config::ActiveAccountContext,
) -> (TestApp, Harness) {
    mount_with_clock(store, account, SearchClock::System)
}
fn mount_with_clock(
    store: LocalStateStore,
    account: crate::config::ActiveAccountContext,
    time: SearchClock,
) -> (TestApp, Harness) {
    let directory = Rc::new(
        tempfile::Builder::new()
            .prefix("search-ui-")
            .tempdir()
            .unwrap(),
    );
    let app = TestApp::new();
    let scope = app.scope();
    let config_store =
        crate::config::LocalConfigStore::with_path(directory.path().join("config.json"));
    let config = config_store.load();
    let boot = crate::presentation::BootState {
        config_store,
        config,
        state_store: crate::presentation::SharedStateStore::new(store),
        initial_credential: String::new(),
        realm_tree_nodes: Vec::new(),
    };
    let context = InksonContext::new(scope, boot, Route::Search, |_| {
        Box::pin(async { crate::runtime::session::CurrentSessionRefresh::retry_later("unused") })
    });
    context.active_account.revise(|value| {
        *value = Some(account);
    });
    let search = local_search_with_clock(scope, context.clone(), "needle".into(), time, Vec::new());
    let ctx = context.clone();
    let owner = scope.downgrade();
    let retry = Rc::new(move |()| run_search(ctx.clone(), owner.clone(), search, "needle".into()));
    let harness = Harness {
        handles: Rc::new(RefCell::new(Some((context, search)))),
        retry,
        _directory: directory,
    };
    app.flush().unwrap();
    (app, harness)
}
async fn settle(dom: &mut TestApp, harness: &Harness, expected: usize) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            dom.flush().unwrap();
            let (_, search) = harness.handles.borrow().clone().unwrap();
            if search.has_searched.get_untracked()
                && !search.loading.get_untracked()
                && search.results.get_untracked().len() == expected
            {
                return;
            }
            crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("production search must settle at the expected authorization cut");
}
#[tokio::test(flavor = "current_thread")]
async fn native_search_visible_results_expire_at_each_holder_deadline() {
    for boundary in ["session", "projection", "authorization"] {
        let (_directory, mut store, account, original) = authorized_store().await;
        let expiry = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(2);
        let mut state = store.load();
        match boundary {
            "session" => state.session_grant.as_mut().unwrap().grant_expires_at = Some(expiry),
            "projection" => {
                state
                    .device_authoring_authority
                    .as_mut()
                    .unwrap()
                    .device_projection
                    .expires_at = expiry
            }
            _ => {
                state
                    .device_authoring_authority
                    .as_mut()
                    .unwrap()
                    .device_projection
                    .authorization_window
                    .expires_at = Some(expiry)
            }
        }
        store.save(state);
        assert_eq!(
            store.search_session_valid_until(
                &account.authority,
                &account.device_id,
                expiry - jiff::SignedDuration::from_millis(1)
            ),
            Some(expiry)
        );
        assert_eq!(
            store.search_session_valid_until(&account.authority, &account.device_id, expiry),
            None
        );
        let (mut dom, harness) = mount(store, account);
        settle(&mut dom, &harness, 1).await;
        let (_, search) = harness.handles.borrow().clone().unwrap();
        {
            let rows = search.results.get_untracked();
            assert_eq!(rows[0]["event_id"], json!(original.event.event_id));
            assert_eq!(rows[0]["covering_commit"], json!(original.commit));
            assert_eq!(rows[0]["content"]["body"], "exact original needle");
        };
        // No store mutation, query or generation change triggers this removal.
        settle(&mut dom, &harness, 0).await;
        let (context, _) = harness.handles.borrow().clone().unwrap();
        assert!(!search_holder_ready(&context));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_new_query_becomes_readable_after_not_before_without_store_change() {
    let (_directory, mut store, account, _) = authorized_store().await;
    let not_before = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(1);
    let mut state = store.load();
    state
        .device_authoring_authority
        .as_mut()
        .unwrap()
        .device_projection
        .authorization_window
        .not_before = not_before;
    state
        .device_authoring_authority
        .as_mut()
        .unwrap()
        .device_projection
        .authorization_window
        .expires_at = Some(not_before + jiff::SignedDuration::from_secs(2));
    store.save(state);
    let (mut dom, harness) = mount(store, account);
    settle(&mut dom, &harness, 0).await;
    let (context, _) = harness.handles.borrow().clone().unwrap();
    assert!(!search_holder_ready(&context));
    while arkret_canonical::Timestamp::now() <= not_before {
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(10)).await;
    }
    // The original evidence is unchanged. The real form callback must now
    // accept a new query, and its render gate must use current wall time.
    (harness.retry)(());
    settle(&mut dom, &harness, 1).await;
    assert!(search_holder_ready(&context));
    settle(&mut dom, &harness, 0).await;
    assert!(!search_holder_ready(&context));
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_renewed_holder_cancels_old_expiry_and_rechecks_new_expiry() {
    let (_directory, mut store, account, _) = authorized_store().await;
    let old_expiry = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(2);
    let mut grant = store.session_grant().unwrap();
    grant.grant_expires_at = Some(old_expiry);
    store.set_session_grant(Some(grant));
    let (mut dom, harness) = mount(store, account);
    settle(&mut dom, &harness, 1).await;
    let (context, search) = harness.handles.borrow().clone().unwrap();
    {
        let mut grant = context
            .state_store
            .read(|store| store.session_grant())
            .unwrap();
        grant.grant_expires_at = Some(old_expiry + jiff::SignedDuration::from_secs(2));
        context
            .state_store
            .write(|store| store.set_session_grant(Some(grant)));
    };
    settle(&mut dom, &harness, 1).await;
    while arkret_canonical::Timestamp::now() < old_expiry + jiff::SignedDuration::from_millis(100) {
        dom.flush().unwrap();
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        search.results.get_untracked().len(),
        1,
        "old timer must not clear a renewed holder"
    );
    settle(&mut dom, &harness, 0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_holder_replacement_revocation_and_late_request_fail_closed() {
    for boundary in ["device", "account", "grant", "revoked", "session_epoch"] {
        let (_directory, store, account, _) = authorized_store().await;
        let (mut dom, harness) = mount(store, account.clone());
        settle(&mut dom, &harness, 1).await;
        let (context, search) = harness.handles.borrow().clone().unwrap();
        {
            // Call the scope-bound event handler just like the product form,
            // then replace its holder before the UI polls candidate reads.
            (harness.retry)(());
            match boundary {
                "device" => context.active_account.revise(|value| {
                    value.as_mut().unwrap().device_id = crate::test_support::device_id(
                        "ak:device:0196419b-0000-7000-8000-000000000099",
                    )
                }),
                "account" => context.active_account.revise(|value| {
                    *value = None;
                }),
                "grant" => context
                    .state_store
                    .write(|store| store.set_session_grant(None)),
                "revoked" => {
                    let mut state = context.state_store.read(|store| store.load());
                    state.device_authoring_authority = None;
                    context.state_store.write(|store| store.save(state));
                }
                _ => context.session_generation.revise(|epoch| *epoch += 1),
            }
        };
        for _ in 0..50 {
            dom.flush().unwrap();
            crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(2)).await;
        }
        assert!(
            search.results.get_untracked().is_empty(),
            "{boundary} must not release late plaintext"
        );
    }
}

struct TestApp {
    app: glory::ui::App,
    executor: Rc<glory::core::executor::Executor>,
}
impl std::ops::Deref for TestApp {
    type Target = glory::ui::App;
    fn deref(&self) -> &Self::Target {
        &self.app
    }
}
impl TestApp {
    fn new() -> Self {
        let executor = Rc::new(glory::core::executor::Executor::new(256));
        let app = glory::ui::App::with_host(executor.clone(), glory::render::memory::Memory::new);
        Self { app, executor }
    }
    fn flush(&self) -> glory::ui::Result {
        for _ in 0..256 {
            if !self.executor.poll_one() {
                break;
            }
        }
        self.app.flush()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn manual_search_clock_retains_an_advance_before_wait_and_is_instance_local() {
    let initial = arkret_canonical::Timestamp::now();
    let first = Rc::new(ManualSearchClock::new(initial));
    let second = ManualSearchClock::new(initial);
    let boundary = initial + jiff::SignedDuration::from_secs(2);
    first.advance_to(boundary);
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        SearchClock::Controlled(first.clone())
            .wait_once(boundary, jiff::SignedDuration::from_secs(2)),
    )
    .await
    .expect("an already reached boundary must not lose its wakeup");
    assert_eq!(first.now(), boundary);
    assert_eq!(second.now(), initial);
}

#[test]
#[should_panic(expected = "search fixture clock must not move backwards")]
fn manual_search_clock_rejects_time_reversal() {
    let initial = arkret_canonical::Timestamp::now();
    let clock = ManualSearchClock::new(initial);
    clock.advance_to(initial - jiff::SignedDuration::from_millis(1));
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_holder_samples_expiry_inside_the_acquired_store_read() {
    let (_directory, mut store, account, _) = authorized_store().await;
    let grant = store.session_grant().unwrap();
    let deadline = store
        .search_valid_until_with_grant(
            &account.authority,
            &account.device_id,
            arkret_canonical::Timestamp::now(),
            Some(&grant),
        )
        .unwrap();
    let initial = deadline - jiff::SignedDuration::from_millis(1);
    assert_eq!(
        store.search_valid_until_with_grant(
            &account.authority,
            &account.device_id,
            initial,
            Some(&grant),
        ),
        Some(deadline)
    );
    store.set_session_grant(None);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
    let reader = shared.clone();
    let writer = shared.clone();
    let timer = Rc::new(ManualSearchClock::new(initial));
    let advance_after_lock = timer.current.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |read| {
            let store = reader.lock().unwrap();
            advance_after_lock.send_replace(deadline);
            read(&store)
        },
        move |write| write(&mut writer.lock().unwrap()),
    );
    assert_eq!(timer.now(), initial);
    let source = HostSearchSource {
        store: handle,
        grant: &grant,
    };
    assert_eq!(
        source.holder_deadline_with_clock(
            &account.authority,
            &account.device_id,
            &SearchClock::Controlled(timer.clone()),
        ),
        None
    );
    assert_eq!(timer.now(), deadline);
}

#[tokio::test(flavor = "current_thread")]
async fn native_search_applies_sensitive_body_rules_before_query_matching() {
    use crate::state::current_index::search::tests::install_search_field_rule;
    for handling in ["redact", "hash", "omit"] {
        let (_directory, mut store, account, _) = authorized_store().await;
        install_search_field_rule(&mut store, handling).await;
        let original = local_decrypted_index_search(
            &store,
            &account.authority,
            &account.device_id,
            "needle",
            &[],
            None,
            10,
        )
        .await
        .unwrap();
        assert!(original.results.is_empty());
        let masked = local_decrypted_index_search(
            &store,
            &account.authority,
            &account.device_id,
            "redacted",
            &[],
            None,
            10,
        )
        .await
        .unwrap();
        if handling == "redact" {
            assert_eq!(masked.results.len(), 1);
            assert_eq!(masked.results[0]["content"]["body"], "[redacted]");
        } else {
            assert!(masked.results.is_empty());
        }
    }
}
