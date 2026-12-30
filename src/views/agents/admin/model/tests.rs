use arkret_sdk::AgentRuntimeState;

use super::*;
#[test]
fn newly_created_agent_selection_survives_directory_refresh_and_follows_filter_changes() {
    fn agent(slug: &str, lifecycle: AgentLifecycleState) -> AgentView {
        let mut projection = test_agent_projection(lifecycle, AgentRuntimeState::PendingRuntimeKey);
        projection.agent_id =
            crate::mls_api_helpers::principal_core_id(&format!("did:web:agents.example:{slug}"))
                .unwrap();
        projection.slug = slug.to_owned();
        AgentView {
            agent: projection,
            grants: Vec::new().into(),
            key_state: None,
        }
    }
    let app = glory::ui::App::memory();
    let scope = app.scope();
    let agents = scope.cage(vec![agent("old", AgentLifecycleState::Active)]);
    let selected = scope.cage(agent_id(&agent("old", AgentLifecycleState::Active)));
    let filter = scope.cage("all".to_owned());
    let query = scope.cage(String::new());
    mount_agent_selection(
        scope,
        agents,
        selected,
        filter,
        scope.bond(move || query.get()),
    );
    app.flush().unwrap();
    let new = agent("new", AgentLifecycleState::Active);
    let new_id = agent_id(&new);
    selected.revise(|value| {
        *value = new_id.clone();
    });
    app.flush().unwrap();
    assert_eq!(
        selected.get_untracked(),
        new_id,
        "creation selects the new Agent before its directory row arrives"
    );
    agents.revise(|value| {
        *value = vec![agent("old", AgentLifecycleState::Active), new.clone()];
    });
    app.flush().unwrap();
    assert_eq!(
        selected.get_untracked(),
        new_id,
        "a fresh directory retains the newly selected Agent"
    );
    let paused = agent("paused", AgentLifecycleState::Paused);
    let paused_id = agent_id(&paused);
    agents.revise(|value| {
        *value = vec![paused, new.clone()];
    });
    app.flush().unwrap();
    assert_eq!(selected.get_untracked(), new_id);
    filter.revise(|value| {
        *value = "paused".to_owned();
    });
    app.flush().unwrap();
    assert_eq!(
        selected.get_untracked(),
        paused_id,
        "route filter changes still reconcile the visible selection"
    );
    agents.revise(|value| {
        *value = vec![new];
    });
    app.flush().unwrap();
    assert!(
        selected.get_untracked().is_empty(),
        "directory removal clears a selection outside the current filter"
    );
    filter.revise(|value| {
        *value = "all".to_owned();
    });
    app.flush().unwrap();
    assert_eq!(
        selected.get_untracked(),
        new_id,
        "returning to all selects the remaining Agent"
    );
    query.revise(|value| *value = "other".into());
    app.flush().unwrap();
    assert!(selected.get_untracked().is_empty());
    query.revise(|value| *value = "new".into());
    app.flush().unwrap();
    assert_eq!(selected.get_untracked(), new_id);
}

#[test]
fn agent_slug_input_is_trimmed_and_lowercased() {
    assert_eq!(normalize_agent_slug(" AA "), "aa");
    assert_eq!(normalize_agent_slug("Summary_V2"), "summary_v2");
    assert_eq!(normalize_agent_slug("Équipe"), "équipe");
    assert_eq!(normalize_agent_slug("a/b"), "a/b");
}

#[test]
fn directory_refresh_updates_status_without_dropping_loaded_details() {
    let mut rows = vec![AgentView {
        agent: test_agent_projection(
            AgentLifecycleState::Active,
            AgentRuntimeState::PendingRuntimeKey,
        ),
        grants: vec![arkret_sdk::AgentGrantView {
            grant_id: arkret_sdk::GrantId::new(
                "ak:grant:AdIokNbDGo5OV8uIK_7oyEOrSIU423PwmxNVThDeiPwQ",
            )
            .unwrap(),
            realm_id: arkret_sdk::RealmId::new(
                "ak:realm:AYzH43fmsgS6dn7noiHeYxAKUUdkhaJBnOGaWvu3MlBC",
            )
            .unwrap(),
            grant_digest: None,
            expires_at: None,
        }]
        .into(),
        key_state: None,
    }];
    let directory_rows = vec![test_agent_projection(
        AgentLifecycleState::Active,
        AgentRuntimeState::Ready,
    )];

    replace_agent_directory(&mut rows, directory_rows);

    assert_eq!(rows[0].agent.lifecycle, AgentLifecycleState::Active);
    assert_eq!(
        crate::views::agents::model::agent_projection_runtime_state(&rows[0].agent),
        AgentRuntimeState::Ready
    );
    let grant = &rows[0].grants[0];
    assert_eq!(
        grant.grant_id.as_str(),
        "ak:grant:AdIokNbDGo5OV8uIK_7oyEOrSIU423PwmxNVThDeiPwQ"
    );
}

fn test_agent_projection(
    status: AgentLifecycleState,
    runtime_state: AgentRuntimeState,
) -> arkret_sdk::AgentProjection {
    arkret_sdk::AgentProjection {
        agent_id: crate::mls_api_helpers::principal_core_id("did:web:agents.example:summary")
            .unwrap(),
        display_name: None,
        slug: "summary".to_owned(),
        avatar_blob_ref: None,
        lifecycle: status,
        readiness: arkret_sdk::AgentReadiness {
            state: if runtime_state == AgentRuntimeState::Ready {
                arkret_sdk::AgentReadinessState::Ready
            } else {
                arkret_sdk::AgentReadinessState::NotReady
            },
            blockers: match runtime_state {
                AgentRuntimeState::Ready => Vec::new(),
                AgentRuntimeState::PendingRuntimeKey => {
                    vec![arkret_sdk::AgentReadinessBlocker::RuntimeKeyMissing]
                }
            },
        },
        presence: arkret_sdk::AgentPresence {
            state: arkret_sdk::AgentPresenceState::Unknown,
            expires_at: crate::clock::now_utc(),
            refresh_at: crate::clock::now_utc(),
        },
        created_at: None,
        updated_at: None,
    }
}

fn keyed_authorizations()
-> Vec<arkret_models_kernel::governance::agent_artifacts::AgentKeyAuthorizationState> {
    vec![
        arkret_models_kernel::governance::agent_artifacts::AgentKeyAuthorizationState {
            key_id: arkret_wire::AgentKeyId::new("runtime-key-1").unwrap(),
            runtime_installation_id: None,
            verification_method: arkret_sdk::DidUrl::new(
                "did:web:agents.example:summary#runtime-key-1",
            )
            .unwrap(),
            authorized_event_ref: arkret_sdk::EventId::new(
                "ak:event:ASlHbbnJj2aIvNxwyukjGz90ltQwXHCbjIihxsRDrRR5",
            )
            .unwrap(),
            expires_at: None,
        },
    ]
}

#[test]
fn interactive_key_omits_private_replies_by_default() {
    let controller = arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
    let content = [AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent];
    let services = AgentServiceScopePreset::DEFAULTS;
    let scope = interactive_runtime_scope(&controller, &content, &services, false).unwrap();
    assert!(!includes_private_reply_action(&scope));
    assert_eq!(
        Some(scope),
        requested_scope_for_presets(&controller, &content, &services)
    );
}

#[test]
fn interactive_key_requires_both_private_reply_presets() {
    let controller = arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
    // Organizer can create messages but does not select Reply as agent.
    for (content, service) in [
        (
            AgentGrantPreset::Organizer,
            AgentServiceScopePreset::SecureMessaging,
        ),
        (
            AgentGrantPreset::ReplyAsAgent,
            AgentServiceScopePreset::SubscribeEvents,
        ),
    ] {
        assert!(interactive_runtime_scope(&controller, &[content], &[service], false).is_some());
        assert!(interactive_runtime_scope(&controller, &[content], &[service], true).is_none());
    }
}

#[test]
fn interactive_key_adds_only_the_private_reply_action() {
    let controller = arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
    let content = [
        AgentGrantPreset::ReplyAsAgent,
        AgentGrantPreset::ActOnBehalf,
    ];
    let services = AgentServiceScopePreset::DEFAULTS;
    let mut expected = requested_scope_for_presets(&controller, &content, &services).unwrap();
    assert!(!includes_private_reply_action(&expected));
    expected
        .actions
        .push(arkret_wire::CapabilityActionId::SIDECAR_WRITE.to_owned());
    let scope = interactive_runtime_scope(&controller, &content, &services, true).unwrap();
    assert!(includes_private_reply_action(&scope));
    assert_eq!(scope, expected);
}

#[test]
fn requested_scope_restores_configured_content_capabilities() {
    let scope = requested_scope_for_presets(
        &arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        &[AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent],
        &[AgentServiceScopePreset::SubscribeEvents],
    )
    .unwrap();

    assert!(requested_scope_matches_content_preset(
        Some(&scope),
        AgentGrantPreset::Read,
    ));
    assert!(requested_scope_matches_content_preset(
        Some(&scope),
        AgentGrantPreset::ReplyAsAgent,
    ));
    assert!(!requested_scope_matches_content_preset(
        Some(&scope),
        AgentGrantPreset::ActOnBehalf,
    ));
}

#[test]
fn selected_agent_binding_compares_stable_core_ids_directly() {
    let row = test_agent_view(AgentLifecycleState::Active, AgentRuntimeState::Ready);
    let key_state = row.key_state.as_ref().unwrap();

    assert!(selected_agent_binding_matches(
        key_state.agent_id.as_str(),
        &key_state.controller_account_id.principal_id,
        key_state,
    ));
    assert!(!selected_agent_binding_matches(
        "did:web:agents.example:summary",
        &key_state.controller_account_id.principal_id,
        key_state,
    ));
    assert!(!selected_agent_binding_matches(
        key_state.agent_id.as_str(),
        &arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        key_state,
    ));
}

fn test_agent_view(status: AgentLifecycleState, runtime_state: AgentRuntimeState) -> AgentView {
    let agent_id = arkret_sdk::project_did_to_core_id(
        &arkret_sdk::Did::new("did:web:agents.example:summary").unwrap(),
    )
    .unwrap();
    let controller_principal_id =
        arkret_sdk::project_did_to_core_id(&arkret_sdk::Did::new("did:web:alice.example").unwrap())
            .unwrap();
    let scope = requested_scope_for_presets(
        &controller_principal_id,
        &[AgentGrantPreset::Read],
        &AgentServiceScopePreset::DEFAULTS,
    )
    .unwrap();
    // Keyed agents (ready/replacing) carry an active authorization; never-keyed
    // agents (pending_runtime_key) do not.
    let active_authorizations = match runtime_state {
        AgentRuntimeState::Ready => keyed_authorizations(),
        AgentRuntimeState::PendingRuntimeKey => Vec::new(),
    };
    AgentView {
        agent: test_agent_projection(status, runtime_state),
        grants: Vec::new().into(),
        key_state: Some(KeyState {
            agent_id,
            controller_account_id: arkret_sdk::AccountId::new(
                controller_principal_id,
                arkret_sdk::DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap(),
            ),
            principal_control_realm_id: arkret_sdk::RealmId::new(
                "ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5".to_owned(),
            )
            .unwrap(),
            requested_scope: scope,
            active_authorizations: active_authorizations.into(),
            current_signer_evidence: None,
            current_key_authorization: None,
            control_commit_id: arkret_sdk::StreamCommitId::from_digest([1; 32]),
        }),
    }
}

fn now_before_expiry() -> String {
    crate::clock::now_timestamp()
}

#[test]
fn agent_detail_keeps_checked_scopes_through_directory_and_detail_readback() {
    let app = glory::App::memory();
    let scope = app.scope();
    let mut row = test_agent_view(AgentLifecycleState::Active, AgentRuntimeState::Ready);
    let selected = scope.cage(agent_id(&row));
    let agents = scope.cage(vec![row.clone()]);
    let source = agent_detail_source(
        scope,
        agents,
        selected,
        scope.cage(false),
        scope.cage("all".to_owned()),
    );
    let forms = Rc::new(std::cell::RefCell::new(Vec::new()));
    let mounted = forms.clone();
    app.mount(reactive(source, move |scope, _| {
        let presets = scope.cage(Vec::new());
        let (content, _) = scope_choices(
            scope,
            "agent-key",
            presets,
            scope.cage(Vec::new()),
            scope.bond(|| true),
        );
        mounted.borrow_mut().push(presets);
        stack("agent-admin-preset-list", content)
    }))
    .unwrap();
    let checked = forms.borrow()[0];
    checked.revise(|values| values.push(AgentGrantPreset::Read));
    app.flush().unwrap();

    // Presence is stamped on every directory read. Neither that read nor
    // the subsequent authoritative detail response changes this key.
    row.agent.presence.refresh_at += jiff::SignedDuration::from_secs(1);
    row.agent.presence.expires_at += jiff::SignedDuration::from_secs(1);
    agents.revise(|rows| replace_agent_directory(rows, vec![row.agent.clone()]));
    app.flush().unwrap();
    agents.revise(|rows| rows[0] = row);
    app.flush().unwrap();
    assert_eq!(forms.borrow().len(), 1);
    assert_eq!(checked.get_untracked(), vec![AgentGrantPreset::Read]);

    // A different control cut invalidates even an otherwise identical form.
    agents.revise(|rows| {
        rows[0].key_state.as_mut().unwrap().control_commit_id =
            arkret_sdk::StreamCommitId::from_digest([2; 32]);
    });
    app.flush().unwrap();
    assert!(!checked.is_alive());
    let replacement = forms.borrow()[1];
    assert!(replacement.get_untracked().is_empty());
    agents.revise(|rows| rows[0].key_state = None);
    app.flush().unwrap();
    assert!(!replacement.is_alive());
    let pending = forms.borrow()[2];
    selected.revise(String::clear);
    app.flush().unwrap();
    assert!(!pending.is_alive());
}

#[test]
fn panel_view_picks_the_empty_state_copy_from_the_same_filter_the_list_uses() {
    let deactivated = test_agent_view(
        AgentLifecycleState::Deactivated,
        AgentRuntimeState::PendingRuntimeKey,
    );
    assert_eq!(
        agent_empty_state(&[deactivated], "all", "", AgentListPhase::Ready),
        Some(AgentEmptyState::FirstUse)
    );

    let paused = test_agent_view(AgentLifecycleState::Paused, AgentRuntimeState::Ready);
    let rows = [paused];
    assert_eq!(
        agent_empty_state(&rows, "active", "", AgentListPhase::Ready),
        Some(AgentEmptyState::Filtered)
    );
    assert_eq!(
        agent_empty_state(&rows, "all", "does-not-exist", AgentListPhase::Ready),
        Some(AgentEmptyState::Filtered)
    );
    assert_eq!(
        agent_empty_state(&rows, "paused", "", AgentListPhase::Ready),
        None
    );
    assert_eq!(
        agent_empty_state(&[], "all", "", AgentListPhase::Failed),
        Some(AgentEmptyState::Failed)
    );
}

#[test]
fn panel_view_drops_a_selection_the_active_filter_excludes() {
    let rows = vec![test_agent_view(
        AgentLifecycleState::Paused,
        AgentRuntimeState::Ready,
    )];
    let selected = agent_id(&rows[0]);

    let matching = build_agent_admin_view(&rows, &selected, "paused", &now_before_expiry());
    assert_eq!(matching.selected_status, "paused");
    assert!(matching.selected_has_pcr_binding);

    // The list filter and the selection are independent inputs; a selection the
    // filter excludes renders the empty detail pane rather than a row the list
    // beside it is not showing.
    let excluded = build_agent_admin_view(&rows, &selected, "active", &now_before_expiry());
    assert!(excluded.selected_status.is_empty());
    assert!(!excluded.selected_has_pcr_binding);
}

#[test]
fn panel_never_projects_birth_permissions_without_an_accepted_authorization() {
    let rows = vec![test_agent_view(
        AgentLifecycleState::Active,
        AgentRuntimeState::Ready,
    )];
    let view = build_agent_admin_view(&rows, &agent_id(&rows[0]), "all", &now_before_expiry());

    // The fixture requests Read and default services at birth but has no signed authorization.
    let content: Vec<_> = view
        .selected_content_capabilities
        .iter()
        .filter(|(_, on)| *on)
        .map(|(preset, _)| *preset)
        .collect();
    assert!(content.is_empty());
    let services: Vec<_> = view
        .selected_service_capabilities
        .iter()
        .filter(|(_, on)| *on)
        .map(|(preset, _)| *preset)
        .collect();
    assert!(services.is_empty());

    // With nothing selected every row must read off, not stay stuck on the
    // previous Agent's ceiling.
    let empty = build_agent_admin_view(&rows, "", "all", &now_before_expiry());
    assert!(
        empty
            .selected_content_capabilities
            .iter()
            .all(|(_, on)| !on)
    );
    assert!(
        empty
            .selected_service_capabilities
            .iter()
            .all(|(_, on)| !on)
    );
}
