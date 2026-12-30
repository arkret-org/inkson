use super::*;

pub(super) fn session_page(
    scope: &Scope,
    context: Rc<InksonContext>,
    route: Route,
    header: crate::presentation::widgets::WorkspaceHeader,
) -> View {
    let filter = match route {
        Route::SettingsSection { section, filter } if section == "agents" => {
            normalize_agent_filter(&filter).to_owned()
        }
        _ => "all".into(),
    };
    let filter = scope.cage(filter);
    let filter_context = context.clone();
    scope.effect(move || {
        if let Route::SettingsSection {
            section,
            filter: query,
        } = filter_context.route.get()
            && section == "agents"
        {
            let next = normalize_agent_filter(&query);
            if filter.get_untracked() != next {
                filter.revise(|value| *value = next.to_owned());
            }
        }
    });
    let controller = AgentAdminController {
        context: context.clone(),
        owner: scope.downgrade(),
        agents: scope.cage(Vec::new()),
        list_status: scope.cage(String::new()),
        list_phase: scope.cage(if context.token.get_untracked().is_empty() {
            AgentListPhase::SignInRequired
        } else {
            AgentListPhase::Loading
        }),
        last_op_status: scope.cage(String::new()),
        runtime_target: scope.cage(None),
        refresh_epoch: scope.cage(0),
        detail_refresh_epoch: scope.cage(0),
        selected_agent_id: scope.cage(String::new()),
        create_mode: scope.cage(false),
        new_agent_avatar_blob_ref: scope.cage(String::new()),
        provision_in_flight: scope.cage(false),
        provision_operation_id: scope.cage(None),
        deactivate_dialog_open: scope.cage(false),
        deactivate_confirm: scope.cage(String::new()),
        key_auth_state: scope.cage(RuntimeKeyOpState::Idle),

        owned_agents_rev: context.owned_agents_rev,
        state_store: context.state_store.clone(),
    };
    let state = AgentPage {
        context: context.clone(),
        controller: controller.clone(),
        slug: scope.cage(String::new()),
        presets: scope.cage(vec![AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent]),
        services: scope.cage(AgentServiceScopePreset::DEFAULTS.to_vec()),
        replace_open: scope.cage(false),
    };
    let refresh = controller.clone();
    let refresh_context = context.clone();
    let previous = Rc::new(std::cell::RefCell::new(None));
    scope.effect(move || {
        let session = (
            refresh_context.session_generation.get(),
            refresh_context.base_url.get(),
            refresh_context.token.get(),
            refresh_context
                .active_account
                .get()
                .map(|a| (a.authority, a.device_id)),
        );
        let key = (session.clone(), refresh_context.owned_agents_rev.get());
        if previous.borrow().as_ref() == Some(&key) {
            return;
        }
        let changed = previous
            .replace(Some(key))
            .is_some_and(|(old, _)| old != session);
        if changed {
            refresh.agents.revise(Vec::clear);
            refresh.selected_agent_id.revise(String::clear);
            refresh.runtime_target.revise(|target| *target = None);
            refresh
                .key_auth_state
                .revise(|value| *value = RuntimeKeyOpState::Idle);
            refresh
                .deactivate_dialog_open
                .revise(|value| *value = false);
            refresh.deactivate_confirm.revise(String::clear);
            refresh.last_op_status.revise(String::clear);
            refresh
                .detail_refresh_epoch
                .revise(|value| *value = value.saturating_add(1));
        }
        let (_, base, token, account) = session;
        if token.trim().is_empty() || account.is_none() {
            refresh
                .refresh_epoch
                .revise(|value| *value = value.saturating_add(1));
            refresh
                .list_phase
                .revise(|phase| *phase = AgentListPhase::SignInRequired);
            refresh.list_status.revise(String::clear);
            return;
        }
        refresh.clone().refresh_agents(base, token);
    });
    let query = scope.cage(String::new());
    let search = scope.bond(move || query.get().trim().to_lowercase());
    mount_agent_selection(
        scope,
        controller.agents,
        controller.selected_agent_id,
        filter,
        search,
    );
    let details = controller.clone();
    let replace_open = state.replace_open;
    let deactivate_open = controller.deactivate_dialog_open;
    let deactivate_confirm = controller.deactivate_confirm;
    let selected_id = controller.selected_agent_id;
    let creation_mode = controller.create_mode;
    scope.effect(move || {
        let _ = (selected_id.get(), creation_mode.get());
        replace_open.revise(|value| *value = false);
        deactivate_open.revise(|value| *value = false);
        deactivate_confirm.revise(String::clear);
    });
    let detail_context = context.clone();
    scope.effect(move || {
        let id = details.selected_agent_id.get();
        if !id.is_empty() {
            details.clone().load_agent_details(
                detail_context.base_url.get(),
                detail_context.token.get(),
                id,
            );
        }
    });
    let resume = controller.clone();
    let resume_context = context.clone();
    scope.effect(move || {
        let _ = resume_context.owned_agents_rev.get();
        if resume.provision_operation_id.get().is_some()
            && !resume.provision_in_flight.get()
            && resume.create_mode.get()
        {
            resume.clone().reconcile_completed_provision(
                resume_context.base_url.get(),
                resume_context.token.get(),
            );
        }
    });
    let agents = controller.agents;
    let selected = controller.selected_agent_id;
    let create = controller.create_mode;
    let list_phase = controller.list_phase;
    let list_header = {
        let context = context.clone();
        let refresh = state.controller.clone();
        let refresh_context = context.clone();
        let begin = state.clone();
        crate::presentation::widgets::navigation_heading(
            scope,
            context.clone(),
            "agents-navigation-search",
            heading(
                2,
                "workspace-list-title",
                context.translated(scope, "settings.section.agents"),
            ),
            "agents.search",
            query,
            vec![
                agent_icon_action(
                    scope,
                    context.clone(),
                    "agent-admin-refresh-button",
                    "agents.refresh",
                    "refresh",
                    scope.bond(move || {
                        !matches!(
                            list_phase.get(),
                            AgentListPhase::Loading | AgentListPhase::SignInRequired
                        )
                    }),
                    move || {
                        refresh.clone().refresh_agents(
                            refresh_context.base_url.get(),
                            refresh_context.token.get(),
                        )
                    },
                ),
                agent_icon_action(
                    scope,
                    context.clone(),
                    "agent-admin-create-open-button",
                    "agents.create",
                    "plus",
                    scope.bond(move || {
                        list_phase.get() != AgentListPhase::SignInRequired
                            && !controller.provision_in_flight.get()
                    }),
                    move || begin.begin_creation(),
                ),
            ],
        )
    };
    let filter_context = context.clone();
    let filters = Box::new(
        sapid::segmented_control("agent-list-filter")
            .theme(context.theme_tokens())
            .size(sapid::Size::Small)
            .name(context.translated(scope, "agents.lifecycle"))
            .class("agent-admin-filter-bar")
            .with_item_borders(false)
            .value(scope.bond(move || {
                let value = filter.get();
                // The audit route is deliberately absent from the normal filter choices.
                if value == "deactivated" {
                    String::new()
                } else {
                    value
                }
            }))
            .segments(AGENT_LIST_FILTERS.into_iter().map(|(value, label)| {
                sapid::segment(value)
                    .class(format!("agent-admin-filter-{value}"))
                    .label(context.translated(scope, label))
            }))
            .on_value_change(move |value| {
                if filter.get_untracked() != value {
                    filter_context.navigate(Route::SettingsSection {
                        section: "agents".into(),
                        filter: value,
                    });
                }
            }),
    ) as View;
    let list_state = state.clone();
    let list_rows = reactive(
        scope.bond(move || {
            (
                agents.get(),
                selected.get(),
                create.get(),
                filter.get(),
                search.get(),
            )
        }),
        move |scope, (rows, selected_id, is_create, current_filter, search)| {
            let state = list_state.clone();
            let context = state.context.clone();
            let mut agent_rows = Vec::new();
            for agent in rows
                .iter()
                .filter(|agent| agent_visible(agent, &current_filter, &search))
            {
                let id = agent_id(agent);
                let target = id.clone();
                let navigation = context.workspace_navigation.clone();
                let choose = state.controller.selected_agent_id;
                let create = state.controller.create_mode;
                let slug = agent_slug_label(agent);
                let lifecycle = agent_lifecycle_wire(agent.agent.lifecycle);
                let runtime = agent_runtime_state_wire(
                    super::super::model::agent_projection_runtime_state(&agent.agent),
                );
                let selected = !is_create && id == selected_id;
                let avatar = crate::components::generated_avatar::identity_avatar_inline(
                    scope,
                    context.clone(),
                    crate::components::IdentityAvatarProps {
                        seed: id.clone(),
                        alt_text: slug.clone(),
                        blob_ref: agent
                            .agent
                            .avatar_blob_ref
                            .as_ref()
                            .map(ToString::to_string),
                        class: "avatar-img agent-admin-row-avatar".into(),
                        test_id: Some("agent-admin-avatar".into()),
                    },
                );
                agent_rows.push(Box::new(
                    sapid::button()
                        .unstyled()
                        .class(if selected {
                            "agent-admin-list-row agent-admin-row active"
                        } else {
                            "agent-admin-list-row agent-admin-row"
                        })
                        .name(slug.clone())
                        .pressed(selected)
                        .enabled(scope.bond(move || !state.controller.provision_in_flight.get()))
                        .fill(
                            glory::ui::group().fill((
                                avatar,
                                glory::ui::text()
                                    .class("agent-admin-row-title")
                                    .content(slug),
                                glory::ui::text()
                                    .class(super::super::model::agent_state_badge_class(lifecycle))
                                    .content(context.translated(scope, agent_state_key(lifecycle))),
                                glory::ui::text()
                                    .class(super::super::model::agent_state_badge_class(runtime))
                                    .content(context.translated(scope, agent_state_key(runtime))),
                                glory::ui::text()
                                    .class("sr-only agent-actor-identity")
                                    .content(
                                        crate::mls_api_helpers::local_account_actor_id(&id)
                                            .map(|actor| actor.to_string())
                                            .unwrap_or_else(|_| id.clone()),
                                    ),
                            )),
                        )
                        .on_press(move || {
                            create.revise(|value| *value = false);
                            choose.revise(|value| *value = target.clone());
                            navigation.open_detail();
                        }),
                ) as View);
            }
            stack("agent-admin-list-rows", agent_rows)
        },
    );
    let navigation = context.workspace_navigation.clone();
    let placeholder = scope.bond(move || {
        let in_detail = navigation.pane_visible(true);
        if in_detail && create.get() {
            return None;
        }
        let rows = agents.get();
        agent_empty_state(&rows, &filter.get(), &search.get(), list_phase.get())
            .map(|state| (in_detail, state))
    });
    let empty_pane = |in_detail| {
        let state = state.clone();
        crate::presentation::widgets::reactive_distinct(placeholder, move |scope, placement| {
            match placement {
                Some((target, kind)) if target == in_detail => {
                    agent_placeholder(scope, &state, kind, query)
                }
                _ => empty(),
            }
        })
    };
    let list_status = controller.list_status;
    let feedback = scope.bond(move || {
        if list_phase.get() == AgentListPhase::Failed && agents.get().is_empty() {
            String::new()
        } else {
            list_status.get()
        }
    });
    let detail_state = state.clone();
    let detail = reactive(
        agent_detail_source(scope, agents, selected, create, filter),
        move |scope, detail| match detail {
            AgentDetail::Create => creation(scope, &detail_state),
            AgentDetail::Empty => empty(),
            AgentDetail::Selected(id, view) => details_view(scope, &detail_state, *view, id),
        },
    );
    stack(
        "agent-admin-page agent-admin",
        vec![line(
            "agent-admin-layout",
            vec![
                crate::presentation::widgets::workspace_list_pane(
                    scope,
                    &context,
                    "agents",
                    stack(
                        "agent-admin-list-pane agent-admin-list",
                        vec![
                            list_header,
                            filters,
                            stack(
                                "agent-admin-list-content",
                                vec![status(feedback), empty_pane(false), list_rows],
                            ),
                        ],
                    ),
                ),
                crate::presentation::widgets::workspace_detail(
                    scope,
                    &context,
                    &header,
                    "agent-admin-detail-content",
                    stack(
                        "agent-admin-detail-stack",
                        vec![status(controller.last_op_status), empty_pane(true), detail],
                    ),
                ),
            ],
        )],
    )
}

pub(super) fn agent_placeholder(
    scope: &Scope,
    state: &AgentPage,
    kind: AgentEmptyState,
    query: Cage<String>,
) -> View {
    let context = state.context.clone();
    let (message, icon) = match kind {
        AgentEmptyState::Loading => ("agents.empty.loading", "refresh"),
        AgentEmptyState::Failed => ("agents.empty.failed", "alert"),
        AgentEmptyState::SignIn => ("agents.empty.sign_in", "user"),
        AgentEmptyState::Filtered => ("agents.empty.filtered", "search"),
        AgentEmptyState::FirstUse => ("agents.empty.none", "bot"),
    };
    let placeholder = sapid::empty_state()
        .unstyled()
        .class("agent-placeholder")
        .heading_level(3)
        .title(context.translated(scope, message))
        .illustration(crate::components::icons::ui_icon_with_class(
            icon,
            "agent-placeholder-icon",
        ));
    let state = state.clone();
    let placeholder = match kind {
        AgentEmptyState::FirstUse => placeholder.actions(action(
            scope,
            context.clone(),
            "agent-empty-create",
            "agents.create",
            "primary",
            true,
            move || state.begin_creation(),
        )),
        AgentEmptyState::Filtered => placeholder.actions(action(
            scope,
            context.clone(),
            "agent-empty-clear",
            "agents.clear_filters",
            "secondary",
            true,
            move || {
                query.revise(String::clear);
                context.navigate(Route::SettingsSection {
                    section: "agents".into(),
                    filter: "all".into(),
                });
            },
        )),
        AgentEmptyState::Failed => placeholder.actions(action(
            scope,
            context.clone(),
            "agent-empty-retry",
            "common.retry",
            "secondary",
            true,
            move || {
                state
                    .controller
                    .clone()
                    .refresh_agents(context.base_url.get(), context.token.get())
            },
        )),
        AgentEmptyState::SignIn => placeholder.actions(action(
            scope,
            context.clone(),
            "agent-empty-signin",
            "login.title",
            "secondary",
            true,
            move || context.navigate(Route::Login),
        )),
        AgentEmptyState::Loading => placeholder,
    };
    Box::new(
        glory::ui::view()
            .role(glory::render::Role::Status)
            .class("agent-list-state")
            .fill(placeholder),
    )
}

pub(super) fn agent_state_key(state: &str) -> &str {
    match state {
        "pending" | "pending_runtime_key" => "realm_admin.roster.agent_awaiting",
        "ready" => "realm_admin.roster.agent_ready",

        "active" => "realm_admin.roster.agent_active",

        "paused" => "realm_admin.roster.agent_paused",
        "deactivated" => "realm_admin.roster.agent_deactivated",
        other => other,
    }
}

#[derive(Clone)]
pub(super) enum AgentDetail {
    Create,
    Empty,
    Selected(String, Box<AgentAdminView>),
}

pub(super) fn agent_detail_source(
    scope: &Scope,
    agents: Cage<Vec<AgentView>>,
    selected: Cage<String>,
    create: Cage<bool>,
    filter: Cage<String>,
) -> glory::Bond<AgentDetail> {
    scope
        .bond(move || {
            if create.get() {
                return AgentDetail::Create;
            }
            let id = selected.get();
            if id.is_empty() {
                return AgentDetail::Empty;
            }
            let filter = filter.get();
            let now = crate::clock::now_timestamp();
            let view = agents.with(|rows| build_agent_admin_view(rows, &id, &filter, &now));
            AgentDetail::Selected(id, Box::new(view))
        })
        // A directory refresh and the following authoritative read can both
        // publish the same detail. Retain the open form and its generated key id.
        .with_eq(|left, right| match (left, right) {
            (AgentDetail::Create, AgentDetail::Create)
            | (AgentDetail::Empty, AgentDetail::Empty) => true,
            (AgentDetail::Selected(id, view), AgentDetail::Selected(next_id, next)) => {
                id == next_id && view.same_detail(next)
            }
            _ => false,
        })
}
