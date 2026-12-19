//! Agent settings panel.
//!
//! This view is deliberately limited to settings backed by live server
//! calls: the agent directory row, runtime pairing/key state, lifecycle,
//! capability grants, and lifecycle controls. Per-Realm participation is
//! configured from that Realm's Members area.

use std::rc::Rc;
use std::time::Duration;

use arkret_models_collaboration::agent_operations::{
    AgentLifecycleState, AgentRuntimeState, AgentView, KeyState,
};
use glory::{Cage, Scope};

use super::model::{
    AgentGrantPreset, AgentServiceScopePreset, PresetLabel, agent_lifecycle_wire,
    agent_runtime_state_wire, agent_view_from_directory_row, key_state_runtime_state,
    requested_scope_for_presets,
};
use crate::presentation::{InksonContext, SharedStateStore, View};
use crate::routes::Route;
use crate::transport::auth::{with_authed_sdk_client, with_event_submitter};
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;

mod controller;
mod key_auth;
mod model;

use controller::*;
use garth::agent_runtime::{VerifiedAgentKeyClaim, runtime_subject, verify_imported_agent_claim};
use key_auth::*;
use model::*;

#[derive(Clone)]
struct AgentPage {
    context: Rc<InksonContext>,
    controller: AgentAdminController,
    slug: Cage<String>,
    presets: Cage<Vec<AgentGrantPreset>>,
    services: Cage<Vec<AgentServiceScopePreset>>,
    replace_open: Cage<bool>,
}
impl AgentPage {
    fn begin_creation(&self) {
        self.context.workspace_navigation.open_detail();
        if self.controller.create_mode.get_untracked()
            || self.controller.provision_in_flight.get_untracked()
        {
            return;
        }
        self.presets
            .revise(|value| *value = vec![AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent]);
        self.services
            .revise(|value| *value = AgentServiceScopePreset::DEFAULTS.to_vec());
        self.slug.revise(String::clear);
        self.controller
            .new_agent_avatar_blob_ref
            .revise(String::clear);
        self.controller.last_op_status.revise(String::clear);
        self.controller
            .provision_operation_id
            .revise(|value| *value = None);
        self.controller.create_mode.revise(|value| *value = true);
    }
}
pub fn page(scope: &Scope, context: Rc<InksonContext>, route: Route) -> View {
    page_with_header(scope, context, route, Rc::new(|_| empty()))
}

pub(crate) fn page_with_header(
    _scope: &Scope,
    context: Rc<InksonContext>,
    route: Route,
    header: crate::presentation::widgets::WorkspaceHeader,
) -> View {
    // Replacing a login also retires its pending confirmation controls,
    // cached controller projections and scoped async work.
    crate::presentation::widgets::reactive_distinct(context.session_generation, move |scope, _| {
        session_page(scope, context.clone(), route.clone(), header.clone())
    })
}

fn session_page(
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
        let key = (
            refresh_context.token.get(),
            refresh_context.owned_agents_rev.get(),
        );
        if previous.borrow().as_ref() == Some(&key) {
            return;
        }
        *previous.borrow_mut() = Some(key.clone());
        if !key.0.trim().is_empty() {
            refresh
                .clone()
                .refresh_agents(refresh_context.base_url.get(), key.0);
        }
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
        let _ = detail_context.owned_agents_rev.get();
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
                    super::model::agent_projection_runtime_state(&agent.agent),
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
                                    .class(super::model::agent_state_badge_class(lifecycle))
                                    .content(context.translated(scope, agent_state_key(lifecycle))),
                                glory::ui::text()
                                    .class(super::model::agent_state_badge_class(runtime))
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
        move |scope, (rows, id, create, current_filter)| {
            let state = detail_state.clone();
            if create {
                return creation(scope, &state);
            }
            if id.is_empty() {
                return empty();
            }
            let now = crate::clock::now_timestamp();
            let view = build_agent_admin_view(&rows, &id, &current_filter, &now);
            details_view(scope, &state, view, id)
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
fn agent_placeholder(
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

fn agent_state_key(state: &str) -> &str {
    match state {
        "pending" | "pending_runtime_key" => "realm_admin.roster.agent_awaiting",
        "ready" => "realm_admin.roster.agent_ready",

        "active" => "realm_admin.roster.agent_active",

        "paused" => "realm_admin.roster.agent_paused",
        "deactivated" => "realm_admin.roster.agent_deactivated",
        other => other,
    }
}

fn agent_detail_source(
    scope: &Scope,
    agents: Cage<Vec<AgentView>>,
    selected: Cage<String>,
    create: Cage<bool>,
    filter: Cage<String>,
) -> glory::Bond<(Vec<AgentView>, String, bool, String)> {
    scope.bond(move || {
        if create.get() {
            return (Vec::new(), String::new(), true, String::new());
        }
        (agents.get(), selected.get(), false, filter.get())
    })
}

fn creation(scope: &Scope, state: &AgentPage) -> View {
    let context = state.context.clone();
    let busy = state.controller.provision_in_flight;
    let enabled = scope.bond(move || !busy.get());
    let presets = state.presets;
    let services = state.services;
    let slug = state.slug;
    let valid_slug =
        scope.bond(move || arkret_models_identity::validate_agent_slug(&slug.get()).is_ok());
    let avatar = state.controller.new_agent_avatar_blob_ref;
    let preview_seed = scope.bond(move || {
        let slug = slug.get();
        if slug.trim().is_empty() {
            "New agent".to_owned()
        } else {
            slug.trim().to_owned()
        }
    });
    let avatar_context = context.clone();
    let avatar_picker = reactive(avatar, move |scope, current| {
        crate::components::avatar_uploader::avatar_uploader_with_seed(
            scope,
            avatar_context.clone(),
            crate::components::AvatarUploaderProps {
                current_blob_ref: current,
                alt_text: "Agent avatar".into(),
                api_token: avatar_context.token.get(),
                upload_realm_id: None,
                test_id_prefix: "agent-admin-avatar".into(),
                on_uploaded: Rc::new(move |next| avatar.revise(|value| *value = next)),
                on_clear: Rc::new(move |()| avatar.revise(|value| value.clear())),
            },
            preview_seed.into(),
        )
    });
    let (content, service) = scope_choices(scope, "agent-create", presets, services, enabled);
    let principal = context.principal_id;
    let provision = state.clone();
    let cancel = state.controller.clone();
    stack(
        "event agent-admin-detail-pane",
        vec![
            line(
                "event-head",
                vec![heading(
                    2,
                    "entity-title",
                    context.translated(scope, "agents.create"),
                )],
            ),
            field(
                scope,
                context.clone(),
                "agent-admin-provision-agent-slug",
                "agents.slug",
                slug,
                enabled,
                false,
                move |next| slug.revise(|value| *value = normalize_agent_slug(&next)),
            ),
            reactive(
                scope.bond(move || !slug.get().is_empty() && !valid_slug.get()),
                {
                    let context = context.clone();
                    move |scope, invalid| {
                        if invalid {
                            paragraph(
                                "agent-admin-field-hint",
                                context.translated(scope, "agents.slug_help"),
                            )
                        } else {
                            empty()
                        }
                    }
                },
            ),
            avatar_picker,
            heading(
                3,
                "agent-admin-section-head",
                context.translated(scope, "agents.content_capabilities"),
            ),
            stack("agent-admin-preset-list", content),
            heading(
                3,
                "agent-admin-section-head",
                context.translated(scope, "agents.runtime_services"),
            ),
            stack("agent-admin-preset-list", service),
            reactive(services, {
                let context = context.clone();
                move |scope, selected| {
                    if selected.is_empty() {
                        paragraph(
                            "agent-admin-field-hint",
                            context.translated(scope, "agents.services_required"),
                        )
                    } else {
                        empty()
                    }
                }
            }),
            line(
                "actions",
                vec![
                    action(
                        scope,
                        context.clone(),
                        "agent-admin-provision-button",
                        "agents.create",
                        "primary",
                        scope.bond(move || {
                            !busy.get()
                                && principal.get().is_some()
                                && valid_slug.get()
                                && !services.get().is_empty()
                        }),
                        move || {
                            let Some(principal) = provision.context.principal_id.get() else {
                                return;
                            };
                            provision.controller.clone().provision_agent(
                                provision.context.base_url.get(),
                                provision.context.token.get(),
                                ProvisionAgentRequest {
                                    controller_principal_id: principal,
                                    slug: slug.get(),
                                    avatar_blob_ref: avatar.get(),
                                    content_presets: presets.get(),
                                    service_scopes: services.get(),
                                },
                            );
                        },
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-admin-create-cancel-button",
                        "common.cancel",
                        "secondary",
                        enabled,
                        move || {
                            cancel
                                .new_agent_avatar_blob_ref
                                .revise(|value| value.clear());
                            cancel.provision_operation_id.revise(|value| *value = None);
                            cancel.create_mode.revise(|value| *value = false);
                            cancel.context.workspace_navigation.show_list();
                        },
                    ),
                ],
            ),
        ],
    )
}

fn details_view(scope: &Scope, state: &AgentPage, view: AgentAdminView, id: String) -> View {
    let context = state.context.clone();
    let mut children = vec![
        stack(
            "agent-admin-detail-head",
            vec![stack(
                "agent-admin-detail-identity",
                vec![
                    heading(
                        3,
                        "entity-title agent-admin-slug-title",
                        view.selected_title.clone(),
                    ),
                    paragraph("mono muted", id.clone()),
                ],
            )],
        ),
        line(
            "agent-admin-detail-meta",
            vec![
                stack(
                    "agent-admin-detail-meta-item",
                    vec![
                        paragraph("muted", context.translated(scope, "agents.created")),
                        plain(if view.selected_created_at.is_empty() {
                            "-".into()
                        } else {
                            view.selected_created_at.clone()
                        }),
                    ],
                ),
                stack(
                    "agent-admin-detail-meta-item",
                    vec![
                        paragraph(
                            "muted",
                            context.translated(scope, "dashboard.strand_updated"),
                        ),
                        plain(if view.selected_updated_at.is_empty() {
                            "-".into()
                        } else {
                            view.selected_updated_at.clone()
                        }),
                    ],
                ),
            ],
        ),
    ];
    children.push(permission_overview(scope, context.clone(), &view));
    let mut capabilities = Vec::new();
    for (preset, checked) in view.selected_content_capabilities {
        capabilities.push(capability_row(
            format!("agent-content-{}", preset.preset_name()),
            preset.label(),
            preset.help(),
            checked,
            false,
            None,
        ));
    }
    let mut services = Vec::new();
    for (preset, checked) in view.selected_service_capabilities {
        services.push(capability_row(
            format!("agent-service-{}", preset.preset_name()),
            preset.label(),
            preset.help(),
            checked,
            false,
            None,
        ));
    }
    let mut capability_section = vec![
        line(
            "agent-admin-section-head",
            vec![paragraph(
                "agent-admin-section-title",
                context.translated(scope, "agents.content_capabilities"),
            )],
        ),
        stack(
            "agent-admin-preset-list agent-admin-content-capability-list",
            capabilities,
        ),
        line(
            "agent-admin-section-head",
            vec![paragraph(
                "agent-admin-section-title",
                context.translated(scope, "agents.runtime_services"),
            )],
        ),
        stack(
            "agent-admin-preset-list agent-admin-service-capability-list",
            services,
        ),
    ];
    if view.selected_status == "deactivated" {
        capability_section.push(paragraph(
            "agent-admin-terminal-note agent-admin-deactivated-capabilities-note",
            "Historical grants have been revoked and are no longer usable.",
        ));
    }
    let mut exact = Some(stack(
        "agent-admin-section agent-admin-capabilities",
        capability_section,
    ));
    children.push(Box::new(
        sapid::collapsible(format!("agent-ceiling-{}", scope.id().slot()))
            .unstyled()
            .class("agent-admin-exact-permissions")
            .label(context.translated(scope, "permissions.exact"))
            .default_open(false)
            .content_policy(sapid::ContentPolicy::KeepMounted)
            .content(move || exact.take().unwrap_or_else(empty)),
    ));
    let terminal = view.selected_status == "deactivated";
    if !terminal && let Some(key_state) = view.selected_key_state_owned.clone() {
        let target = state.controller.runtime_target;
        let key = key_state.clone();
        children.push(reactive(target, move |_, target| {
            let Some(target) = target else {
                return empty();
            };
            let Ok(connection) = target.connection(&key) else {
                return empty();
            };
            let Ok(config) = serde_json::to_string(&target) else {
                return empty();
            };
            // A replacement runtime needs the target before it can issue its
            // claim, even when another runtime is still authorized.
            let mut deliveries = vec![paragraph("agent-runtime-target mono", config)];
            if let Some(connection) = connection
                && let Ok(config) = serde_json::to_string(&connection)
            {
                deliveries.push(paragraph("agent-runtime-connection mono", config));
            }
            stack("agent-runtime-deliveries", deliveries)
        }));
        children.push(runtime_key_section(scope, state, key_state, id.clone()));
    }
    let enable = state.clone();
    let key = view.selected_key_state_owned.clone();
    let target = id.clone();
    let mut lifecycle = vec![line(
        "agent-admin-section-head",
        vec![paragraph(
            "agent-admin-section-title",
            context.translated(scope, "agents.lifecycle"),
        )],
    )];
    if !terminal {
        if matches!(view.selected_status.as_str(), "active" | "paused") {
            lifecycle.push(line(
                "agent-admin-lifecycle-toggle-row",
                vec![
                    line(
                        "agent-admin-lifecycle-summary",
                        vec![
                            paragraph(
                                "agent-admin-section-title",
                                context.translated(scope, "agents.enabled"),
                            ),
                            paragraph(
                                if view.selected_status == "active" {
                                    "badge green"
                                } else {
                                    "badge amber"
                                },
                                context.translated(scope, agent_state_key(&view.selected_status)),
                            ),
                            paragraph(
                                format!(
                                    "{} agent-admin-runtime-state-badge",
                                    super::model::agent_state_badge_class(
                                        &view.selected_runtime_state
                                    )
                                ),
                                context.translated(
                                    scope,
                                    agent_state_key(&view.selected_runtime_state),
                                ),
                            ),
                        ],
                    ),
                    Box::new(
                        sapid::switch()
                            .unstyled()
                            .class("agent-admin-enabled-switch")
                            .name(context.translated(scope, "agents.enabled"))
                            .checked(view.selected_status == "active")
                            .enabled(view.selected_has_pcr_binding)
                            .on_checked_change(move |next| {
                                let Some(principal) = enable.context.principal_id.get() else {
                                    return;
                                };
                                enable.controller.clone().set_agent_enabled(
                                    enable.context.base_url.get(),
                                    enable.context.token.get(),
                                    target.clone(),
                                    principal,
                                    key.clone(),
                                    next,
                                );
                            }),
                    ),
                ],
            ));
        }
        let open = state.controller.deactivate_dialog_open;
        let text = state.controller.deactivate_confirm;
        lifecycle.push(action(
            scope,
            context.clone(),
            "agent-admin-deactivate-button",
            "Deactivate",
            "destructive",
            true,
            move || {
                text.revise(|value| value.clear());
                open.revise(|value| *value = true);
            },
        ));
        let deactivate = state.clone();
        let target = id.clone();
        let key = view.selected_key_state_owned.clone();
        let deactivate_state = view.deactivate_status;
        lifecycle.push(reactive(open,move|scope,show|{
   if !show{return empty()}let state=deactivate.clone();let context=state.context.clone();let confirm=state.clone();let target=target.clone();let key=key.clone();
   confirmation(scope,context.clone(),"agent-admin-deactivate-modal","Deactivate agent",stack("modal-body workflow-form agent-admin-deactivate-modal-body",vec![
    paragraph("muted","This action is terminal. The Agent identity will be deactivated and its runtime key revoked."),
    input(scope,context.clone(),"agent-admin-deactivate-confirm-input","Type DEACTIVATE to confirm.",text,true),
    action(scope,context.clone(),"agent-admin-deactivate-confirm-button","Deactivate agent","destructive",scope.bond(move||text.get()=="DEACTIVATE"),move||{
     if text.get_untracked()!="DEACTIVATE"{return}
     let Some(principal)=confirm.context.principal_id.get()else{return};
     confirm.controller.clone().deactivate_agent(confirm.context.base_url.get(),confirm.context.token.get(),target.clone(),principal,deactivate_state,key.clone());
    }),
   ]),move||{open.revise(|value|*value=false);text.revise(|value|value.clear());})
  }));
    } else {
        lifecycle.push(paragraph(
            "agent-admin-terminal-note",
            "This Agent is deactivated. Lifecycle intent cannot be restored.",
        ));
    }
    children.push(stack(
        "agent-admin-section agent-admin-agent-actions",
        lifecycle,
    ));
    stack("event agent-admin-detail-pane agent-admin-detail", children)
}

fn runtime_key_section(scope: &Scope, state: &AgentPage, key_state: KeyState, id: String) -> View {
    let context = state.context.clone();
    let import_open = scope.cage(false);
    let claim_input = scope.cage(String::new());
    let fingerprint_key = scope.cage(Option::<String>::None);
    let revoke_confirm_key = scope.cage(Option::<String>::None);
    let op_state = state.controller.key_auth_state;
    let busy = scope.bond(move || matches!(op_state.get(), RuntimeKeyOpState::Submitting));

    let head = line(
        "agent-admin-section-head",
        vec![
            paragraph(
                "agent-admin-section-title",
                context.translated(scope, "agents.key.section"),
            ),
            action(
                scope,
                context.clone(),
                "agent-key-import-toggle",
                "agents.key.import_toggle",
                "secondary",
                scope.bond(move || !busy.get()),
                move || {
                    import_open.revise(|open| *open = !*open);
                },
            ),
        ],
    );

    let mut rows: Vec<View> = Vec::new();
    if key_state.active_authorizations.is_empty() {
        rows.push(paragraph(
            "muted agent-key-empty",
            context.translated(scope, "agents.key.none"),
        ));
    } else {
        for entry in &key_state.active_authorizations {
            let key_id_str = entry.key_id.as_str().to_owned();
            let method_str = entry.verification_method.as_str().to_owned();
            let toggle_id = key_id_str.clone();
            let revoke_id = key_id_str.clone();
            let show_fp_id = key_id_str.clone();
            let confirm_id = key_id_str.clone();
            let renew = state.clone();
            let renew_key = key_id_str.clone();
            let renew_state = key_state.clone();
            let renew_id = id.clone();
            let key_id_for_submit = entry.key_id.clone();
            let key_state_for_revoke = key_state.clone();
            let state_for_revoke = state.clone();
            let agent_id_for_revoke = id.clone();
            let fp_digest = garth::agent_runtime::prepare_reconfirmation(&key_state, &key_id_str)
                .and_then(|renewal| renewal.fingerprint())
                .ok()
                .map(|digest| digest.to_string());
            let row_head = line(
                "event-head agent-key-row",
                vec![
                    paragraph("mono", short_protocol_id(&key_id_str)),
                    paragraph(
                        "badge green",
                        context.translated(scope, "agents.key.active_badge"),
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-key-fingerprint-toggle",
                        "agents.key.fingerprint",
                        "secondary",
                        true,
                        move || {
                            fingerprint_key.revise(|current| {
                                *current = if current.as_deref() == Some(toggle_id.as_str()) {
                                    None
                                } else {
                                    Some(toggle_id.clone())
                                };
                            });
                        },
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-key-reconfirm-button",
                        "agents.key.reconfirm",
                        "secondary",
                        scope.bond(move || !busy.get()),
                        move || {
                            renew.controller.clone().authorize_agent_runtime_key(
                                renew.context.base_url.get(),
                                renew.context.token.get(),
                                renew_id.clone(),
                                renew_state.clone(),
                                RuntimeAuthorization::Reconfirm(renew_key.clone()),
                            )
                        },
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-key-revoke-button",
                        "agents.key.revoke",
                        "destructive",
                        scope.bond(move || !busy.get()),
                        move || {
                            revoke_confirm_key.revise(|current| {
                                *current = if current.as_deref() == Some(revoke_id.as_str()) {
                                    None
                                } else {
                                    Some(revoke_id.clone())
                                };
                            });
                        },
                    ),
                ],
            );
            let fp_view = reactive(fingerprint_key, {
                let method_str = method_str.clone();
                let fp_digest = fp_digest.clone();
                move |_, selected| {
                    if selected.as_deref() != Some(show_fp_id.as_str()) {
                        return empty();
                    }
                    let mut items = vec![paragraph("mono muted", method_str.clone())];
                    if let Some(digest) = &fp_digest {
                        items.push(paragraph("mono muted", digest.clone()));
                    }
                    stack("nested-card agent-key-fingerprint-panel", items)
                }
            });
            let revoke_view = reactive(revoke_confirm_key, {
                let context = context.clone();
                let method_str = method_str.clone();
                move |scope, selected| {
                    if selected.as_deref() != Some(confirm_id.as_str()) {
                        return empty();
                    }
                    let state_for_revoke = state_for_revoke.clone();
                    let key_state_for_revoke = key_state_for_revoke.clone();
                    let agent_id_for_revoke = agent_id_for_revoke.clone();
                    let key_id_for_submit = key_id_for_submit.clone();
                    stack(
                        "callout danger agent-key-revoke-confirm",
                        vec![
                            paragraph("mono", method_str.clone()),
                            line(
                                "actions",
                                vec![
                                    action(
                                        scope,
                                        context.clone(),
                                        "agent-key-revoke-cancel",
                                        "common.cancel",
                                        "secondary",
                                        true,
                                        move || {
                                            revoke_confirm_key.revise(|v| *v = None);
                                        },
                                    ),
                                    action(
                                        scope,
                                        context.clone(),
                                        "agent-key-revoke-confirm-button",
                                        "agents.key.confirm_revoke",
                                        "destructive",
                                        scope.bond(move || !busy.get()),
                                        move || {
                                            revoke_confirm_key.revise(|v| *v = None);
                                            state_for_revoke
                                                .controller
                                                .clone()
                                                .revoke_agent_runtime_key(
                                                    state_for_revoke.context.base_url.get(),
                                                    state_for_revoke.context.token.get(),
                                                    agent_id_for_revoke.clone(),
                                                    key_state_for_revoke.clone(),
                                                    key_id_for_submit.clone(),
                                                );
                                        },
                                    ),
                                ],
                            ),
                        ],
                    )
                }
            });
            rows.push(stack(
                "agent-key-entry",
                vec![row_head, fp_view, revoke_view],
            ));
        }
    }

    let op_status_view = reactive(op_state, {
        let context = context.clone();
        move |scope, phase| match phase {
            RuntimeKeyOpState::Idle => empty(),
            RuntimeKeyOpState::Submitting => paragraph(
                "badge agent-key-op-submitting",
                context.translated(scope, "agents.key.submitting"),
            ),
            RuntimeKeyOpState::Accepted(short_ref) => paragraph(
                "badge green agent-key-op-accepted",
                format!("{} · {short_ref}", crate::i18n::tr("agents.key.accepted")),
            ),
            RuntimeKeyOpState::Rejected(reason) => paragraph(
                "callout danger agent-key-op-rejected",
                format!("{}: {reason}", crate::i18n::tr("agents.key.rejected")),
            ),
        }
    });

    let import_form = reactive(import_open, {
        let context = context.clone();
        let state = state.clone();
        let key_state = key_state.clone();
        let id = id.clone();
        move |scope, open| {
            if !open {
                return empty();
            }
            let presets = scope.cage(Vec::new());
            let services = scope.cage(Vec::new());
            let (content, service) = scope_choices(
                scope,
                "agent-key",
                presets,
                services,
                scope.bond(move || !busy.get()),
            );
            let verify_state = key_state.clone();
            let verify_ctx = context.clone();
            let verified = scope.bond(move || {
                let raw = claim_input.get();
                let Some(account) = verify_ctx.active_account.get() else {
                    return Err("Active controller account is unavailable.".to_owned());
                };
                let selected_scope = requested_scope_for_presets(
                    &account.authority.principal_id,
                    &presets.get(),
                    &services.get(),
                )
                .ok_or_else(|| crate::i18n::tr("agents.key.choose_scope").to_string())?;
                verify_imported_agent_claim(
                    &raw,
                    &verify_state,
                    &account.authority,
                    selected_scope,
                    crate::clock::now_utc_millis(),
                )
            });
            let claim_field = Box::new(
                sapid::field(format!("agent-key-claim-{}", scope.id().slot()))
                    .unstyled()
                    .class("form-row agent-key-claim-field")
                    .label(context.translated(scope, "agents.key.claim_label"))
                    .control(move |control| {
                        sapid::text_field()
                            .unstyled()
                            .class("input mono agent-key-claim-input")
                            .field(control)
                            .value(claim_input)
                            .multiline(true)
                            .on_value_change(move |next| {
                                claim_input.revise(|value| *value = next);
                            })
                    }),
            ) as View;
            let preview = reactive(verified, {
                let context = context.clone();
                let state = state.clone();
                let key_state = key_state.clone();
                let id = id.clone();
                move |scope, result| match result {
                    Err(reason) => {
                        if claim_input.get_untracked().trim().is_empty() {
                            empty()
                        } else {
                            paragraph("callout danger agent-key-claim-error", reason)
                        }
                    }
                    Ok(valid) => {
                        let mut detail_items = vec![
                            paragraph(
                                "mono muted",
                                format!("Agent: {}", valid.claim().agent_account_id),
                            ),
                            paragraph(
                                "mono muted",
                                format!("Controller: {}", valid.claim().controller_account_id),
                            ),
                            paragraph(
                                "mono muted",
                                format!("PCR: {}", valid.claim().principal_control_realm_id),
                            ),
                            paragraph(
                                "mono muted",
                                format!("SHA-256: {}", valid.public_key_digest()),
                            ),
                        ];
                        if !valid.replaces_keys().is_empty() {
                            detail_items.push(paragraph(
                                "muted",
                                format!(
                                    "{}: {}",
                                    crate::i18n::tr("agents.key.replaces"),
                                    valid.replaces_keys().join(", ")
                                ),
                            ));
                        }
                        let mut detail_box = Some(stack("nested-card", detail_items));
                        let submit_state = state.clone();
                        let submit_key_state = key_state.clone();
                        let submit_id = id.clone();
                        let submit_valid = valid.clone();
                        let runtime_key_id = format!("agent-key-{}", crate::operation::uuid_v7());
                        let proposal = match runtime_subject(&valid, &key_state, &runtime_key_id)
                            .map_err(anyhow::Error::from)
                            .and_then(|subject| {
                                crate::identity::endpoint_issuance::propose(
                                    &key_state.controller_account_id,
                                    subject,
                                )
                            }) {
                            Ok(proposal) => proposal,
                            Err(error) => return paragraph("callout danger", error.to_string()),
                        };
                        let exchange = match valid
                            .candidate(&key_state, proposal.clone(), crate::clock::now_utc_millis())
                            .map_err(anyhow::Error::from)
                            .and_then(|candidate| Ok(serde_json::to_string(&candidate)?))
                        {
                            Ok(exchange) => exchange,
                            Err(error) => return paragraph("callout danger", error.to_string()),
                        };
                        let signed_response = scope.cage(String::new());
                        stack(
                            "agent-key-verified-box",
                            vec![
                                paragraph(
                                    "muted",
                                    "Send this request to the Agent runtime. Paste its signed response below before authorizing the key.",
                                ),
                                paragraph("mono", exchange),
                                Box::new(
                                    sapid::text_field()
                                        .unstyled()
                                        .class("input mono agent-key-candidate")
                                        .multiline(true)
                                        .value(signed_response)
                                        .on_value_change(move |next| {
                                            signed_response.revise(|v| *v = next)
                                        }),
                                ),
                                line(
                                    "event-head",
                                    vec![
                                        paragraph(
                                            "badge green",
                                            context.translated(scope, "agents.key.verified"),
                                        ),
                                        paragraph(
                                            "mono",
                                            short_protocol_id(valid.public_key_digest().as_str()),
                                        ),
                                    ],
                                ),
                                Box::new(
                                    sapid::collapsible(format!(
                                        "agent-key-details-{}",
                                        scope.id().slot()
                                    ))
                                    .unstyled()
                                    .class("agent-key-details-collapsible")
                                    .label(context.translated(scope, "agents.key.details_toggle"))
                                    .default_open(false)
                                    .content(move || detail_box.take().unwrap_or_else(empty)),
                                ),
                                line(
                                    "actions",
                                    vec![
                                        action(
                                            scope,
                                            context.clone(),
                                            "agent-key-authorize-cancel",
                                            "common.cancel",
                                            "secondary",
                                            true,
                                            move || {
                                                claim_input.revise(String::clear);
                                                import_open.revise(|v| *v = false);
                                            },
                                        ),
                                        action(
                                            scope,
                                            context.clone(),
                                            "agent-key-authorize-submit",
                                            "agents.key.sign_authorize",
                                            "primary",
                                            scope.bond(move || {
                                                !busy.get()
                                                    && !signed_response.get().trim().is_empty()
                                            }),
                                            move || {
                                                submit_state
                                                    .controller
                                                    .clone()
                                                    .authorize_agent_runtime_key(
                                                        submit_state.context.base_url.get(),
                                                        submit_state.context.token.get(),
                                                        submit_id.clone(),
                                                        submit_key_state.clone(),
                                                        RuntimeAuthorization::Claim(Box::new((
                                                            submit_valid.clone(),
                                                            proposal.clone(),
                                                            signed_response.get_untracked(),
                                                        ))),
                                                    );
                                            },
                                        ),
                                    ],
                                ),
                            ],
                        )
                    }
                }
            });
            stack(
                "nested-card agent-key-import-form",
                vec![
                    claim_field,
                    heading(
                        3,
                        "agent-admin-section-head",
                        context.translated(scope, "agents.content_capabilities"),
                    ),
                    stack("agent-admin-preset-list", content),
                    heading(
                        3,
                        "agent-admin-section-head",
                        context.translated(scope, "agents.runtime_services"),
                    ),
                    stack("agent-admin-preset-list", service),
                    preview,
                ],
            )
        }
    });

    let mut section = vec![head];
    section.extend(rows);
    section.push(op_status_view);
    section.push(import_form);
    stack("agent-admin-section agent-admin-runtime-keys", section)
}

fn mount_agent_selection(
    scope: &Scope,
    agents: Cage<Vec<AgentView>>,
    selected: Cage<String>,
    filter: Cage<String>,
    search: glory::Bond<String>,
) {
    scope.effect(move || {
        let rows = agents.get();
        let filter = filter.get();
        let search = search.get();
        let current = selected.get_untracked();
        let next = if rows
            .iter()
            .any(|row| agent_id(row) == current && agent_visible(row, &filter, &search))
        {
            current.clone()
        } else {
            rows.iter()
                .find(|row| agent_visible(row, &filter, &search))
                .map(agent_id)
                .unwrap_or_default()
        };
        if next != current {
            selected.revise(|value| *value = next);
        }
    });
}

fn agent_icon_action(
    scope: &Scope,
    context: Rc<InksonContext>,
    key: &str,
    label: &str,
    icon: &str,
    enabled: impl Into<glory::Vary<bool>>,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(format!("btn icon secondary {key}"))
            .name(context.translated(scope, label))
            .enabled(enabled)
            .fill(crate::components::ui_icon(icon))
            .on_press(handler),
    )
}

fn scope_choices(
    scope: &Scope,
    prefix: &str,
    presets: Cage<Vec<AgentGrantPreset>>,
    services: Cage<Vec<AgentServiceScopePreset>>,
    enabled: glory::Bond<bool>,
) -> (Vec<View>, Vec<View>) {
    let mut content = Vec::new();
    for preset in AgentGrantPreset::ALL {
        let checked = scope.bond(move || presets.get().contains(&preset));
        content.push(capability_row(
            format!("{prefix}-content-{}", preset.preset_name()),
            preset.label(),
            preset.help(),
            checked,
            enabled,
            Some(Rc::new(move |checked| {
                presets.revise(|values| {
                    values.retain(|value| *value != preset);
                    if checked {
                        values.push(preset);
                    }
                })
            })),
        ));
    }
    let mut service = Vec::new();
    for preset in AgentServiceScopePreset::ALL {
        let checked = scope.bond(move || services.get().contains(&preset));
        service.push(capability_row(
            format!("{prefix}-service-{}", preset.preset_name()),
            preset.label(),
            preset.help(),
            checked,
            enabled,
            Some(Rc::new(move |checked| {
                services.revise(|values| {
                    values.retain(|value| *value != preset);
                    if checked {
                        values.push(preset);
                    }
                })
            })),
        ));
    }
    (content, service)
}

fn capability_row(
    key: String,
    title: &str,
    help: &str,
    checked: impl Into<glory::Vary<bool>>,
    enabled: impl Into<glory::Vary<bool>>,
    changed: Option<Rc<dyn Fn(bool)>>,
) -> View {
    let checked = checked.into();
    let enabled = enabled.into();
    let readonly = changed.is_none();
    Box::new(
        sapid::field(key)
            .unstyled()
            .class(if readonly {
                "agent-admin-preset-row readonly"
            } else {
                "agent-admin-preset-row"
            })
            .label(title.to_owned())
            .description(help.to_owned())
            .enabled(enabled.clone())
            .control(move |field| {
                let input = sapid::checkbox()
                    .unstyled()
                    .field(field)
                    .checked(checked.clone())
                    .enabled(enabled.clone());
                if let Some(changed) = changed.clone() {
                    input.on_checked_change(move |next| changed(next))
                } else {
                    input
                }
            }),
    )
}

fn permission_overview(scope: &Scope, context: Rc<InksonContext>, view: &AgentAdminView) -> View {
    let labels = |presets: &[AgentGrantPreset]| {
        view.selected_content_capabilities
            .iter()
            .filter(|(preset, checked)| *checked && presets.contains(preset))
            .map(|(preset, _)| preset.label())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let read = labels(&[AgentGrantPreset::Read]);
    let write = labels(&[
        AgentGrantPreset::Draft,
        AgentGrantPreset::ReplyAsAgent,
        AgentGrantPreset::ActOnBehalf,
        AgentGrantPreset::Organizer,
    ]);
    let mut rows = vec![
        paragraph(
            "agent-permission-state",
            format!(
                "{} · {}",
                crate::i18n::tr(agent_state_key(&view.selected_runtime_state)),
                crate::i18n::tr(agent_state_key(&view.selected_status))
            ),
        ),
        paragraph(
            "muted",
            context.translated(scope, "permissions.ceiling_note"),
        ),
        paragraph(
            "",
            format!(
                "{}: {}",
                crate::i18n::tr("permissions.read_ceiling"),
                if read.is_empty() {
                    crate::i18n::tr("permissions.none")
                } else {
                    read
                }
            ),
        ),
        paragraph(
            "",
            format!(
                "{}: {}",
                crate::i18n::tr("permissions.write_ceiling"),
                if write.is_empty() {
                    crate::i18n::tr("permissions.none")
                } else {
                    write
                }
            ),
        ),
    ];
    if let Some(key) = &view.selected_key_state_owned {
        rows.push(paragraph(
            "agent-permission-controller",
            format!(
                "{}: {}",
                crate::i18n::tr("permissions.controller"),
                short_protocol_id(key.controller_account_id.principal_id.as_str())
            ),
        ));
        rows.push(paragraph(
            "agent-permission-station",
            format!(
                "{}: {}",
                crate::i18n::tr("permissions.account_station"),
                short_protocol_id(key.controller_account_id.station_id.as_str())
            ),
        ));
        rows.push(paragraph(
            "muted",
            context.translated(scope, "permissions.runtime_location_note"),
        ));
        if key.active_authorizations.is_empty() {
            rows.push(paragraph(
                "muted agent-permission-expiry",
                context.translated(scope, "permissions.no_runtime_key"),
            ));
        } else {
            for authorization in &key.active_authorizations {
                rows.push(paragraph(
                    "agent-permission-expiry",
                    format!(
                        "{} · {}: {}",
                        short_protocol_id(authorization.verification_method.as_str()),
                        crate::i18n::tr("permissions.key_expiry"),
                        authorization
                            .expires_at
                            .map(|date| date.format_rfc3339(false))
                            .unwrap_or_else(|| crate::i18n::tr("permissions.no_fixed_expiry"))
                    ),
                ));
            }
        }
        let disclosure = serde_json::json!({"controller_account_id":key.controller_account_id,"principal_control_realm_id":key.principal_control_realm_id,
            "requested_scope":key.requested_scope,"active_authorizations":key.active_authorizations,"reported_grants":view.selected_grants});
        let mut source = Some(paragraph(
            "mono permission-source-json",
            serde_json::to_string_pretty(&disclosure).unwrap_or_default(),
        ));
        rows.push(Box::new(
            sapid::collapsible(format!("agent-source-{}", scope.id().slot()))
                .unstyled()
                .class("permission-source")
                .label(context.translated(scope, "permissions.sources"))
                .default_open(false)
                .content_policy(sapid::ContentPolicy::KeepMounted)
                .content(move || source.take().unwrap_or_else(empty)),
        ));
    } else {
        rows.push(paragraph(
            "muted",
            context.translated(scope, "permissions.details_unavailable"),
        ));
    }
    stack("agent-admin-section agent-permission-overview", rows)
}

#[cfg(test)]
mod retained_creation_tests {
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
}
