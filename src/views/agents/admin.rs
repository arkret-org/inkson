//! Agent settings panel.
//!
//! This view is deliberately limited to settings backed by live server
//! calls: the agent directory row, runtime key state, lifecycle,
//! capability grants, and lifecycle controls. Per-Realm participation is
//! configured from that Realm's Members area.

use std::rc::Rc;
use std::time::Duration;

use arkret_models_collaboration::agent_operations::{AgentLifecycleState, AgentView, KeyState};
use glory::{Cage, Scope};

use super::model::{
    AgentGrantPreset, AgentServiceScopePreset, PresetLabel, agent_lifecycle_wire,
    agent_runtime_state_wire, requested_scope_for_presets,
};
use crate::presentation::{InksonContext, SharedStateStore, View};
use crate::routes::Route;
use crate::transport::auth::{with_authed_sdk_client, with_event_submitter};
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;

mod confirmation;
mod controller;
mod key_auth;
mod model;

use controller::*;
use garth::agent_runtime::review_runtime_enrollment;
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

/// A cold directory read can deliver the completed provision before connect
/// has verified this Device. Both exports must wake up when that probe finishes.
/// The caller still resolves the actual issuer generation for each export.
fn runtime_controller(
    scope: &Scope,
    active: Cage<Option<crate::config::ActiveAccountContext>>,
    checked: Cage<bool>,
    needs_authorization: Cage<bool>,
    controller: arkret_sdk::AccountId,
) -> glory::Bond<Option<arkret_sdk::AccountId>> {
    scope.bond(move || {
        if !checked.get() || needs_authorization.get() {
            return None;
        }
        active
            .get()
            .map(|account| account.authority)
            .filter(|account| account == &controller)
    })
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
        let controller = runtime_controller(
            scope,
            context.active_account,
            context.device_authorization_check_complete,
            context.needs_device_authorization,
            key_state.controller_account_id.clone(),
        );
        let provision = state.controller.runtime_target;
        let target = scope.bond(move || {
            controller.get()?;
            provision.get()
        });
        let key = key_state.clone();
        children.push(reactive(target, move |_, target| {
            let Some((station, receipt)) = target else {
                return empty();
            };
            let Some(evidence) = &key.current_signer_evidence else {
                return empty();
            };
            let Some((_, fragment)) = evidence
                .authenticated_signer_evidence
                .verification_method
                .as_str()
                .split_once('#')
            else {
                return empty();
            };
            let Ok(id) = arkret_wire::AgentKeyId::new(fragment) else {
                return empty();
            };
            let Ok(generation) = crate::identity::endpoint_issuance::controller_generation(
                &key.controller_account_id,
            ) else {
                return empty();
            };
            let Ok(target) = arkret_sdk::http_client::Client::agent_runtime_target(
                &station,
                &receipt,
                id,
                generation,
                key.requested_scope.clone(),
            ) else {
                return empty();
            };
            let Ok(Some(connection)) = target.connection(&key) else {
                return empty();
            };
            match serde_json::to_string(&connection) {
                Ok(config) => paragraph("agent-runtime-connection mono", config),
                Err(_) => empty(),
            }
        }));
        children.push(runtime_key_section(
            scope,
            state,
            key_state,
            id.clone(),
            controller,
        ));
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
                                enable.controller.clone().change_lifecycle(
                                    enable.context.base_url.get(),
                                    enable.context.token.get(),
                                    target.clone(),
                                    principal,
                                    key.clone(),
                                    if next {
                                        garth::agent_runtime::LifecycleAction::Resume
                                    } else {
                                        garth::agent_runtime::LifecycleAction::Pause
                                    },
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
     confirm.controller.clone().change_lifecycle(
         confirm.context.base_url.get(), confirm.context.token.get(), target.clone(), principal,
         key.clone(), garth::agent_runtime::LifecycleAction::Deactivate(deactivate_state),
     );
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
    help: String,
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
            .description(help)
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
mod retained_creation_tests;

mod runtime_keys;
use runtime_keys::{agent_icon_action, mount_agent_selection, runtime_key_section};

mod sessions;
#[cfg(test)]
use sessions::agent_detail_source;
use sessions::{agent_state_key, session_page};
