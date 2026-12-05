//! The authenticated application frame retains its controls across routes.
use std::rc::Rc;

use glory::prelude::*;
#[cfg(not(target_arch = "wasm32"))]
use glory::render::{Event, KeyboardCommand};
use glory::render::{EventKind, Role};

use super::shell_state::ShellState;
use super::*;
use crate::presentation::widgets::*;
use crate::presentation::{InksonContext, View};

pub(super) fn block(class: impl Into<String>, children: Vec<View>) -> View {
    Box::new(view().class(class.into()).fill(children))
}
pub(super) fn action(
    class: impl Into<String>,
    label: impl Into<Vary<String>>,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(class.into())
            .label(label)
            .on_press(handler),
    )
}
pub(super) fn account_page_action(
    class: &str,
    icon: &str,
    label: impl Into<Vary<String>>,
    enabled: impl Into<Vary<bool>>,
    handler: impl FnMut() + 'static,
) -> View {
    let label = label.into();
    Box::new(
        sapid::button()
            .unstyled()
            .class(format!("btn btn-ghost account-page-action {class}"))
            .label("")
            .name(label.clone())
            .enabled(enabled)
            .fill((
                crate::components::icons::ui_icon_with_class(
                    icon,
                    "ui-icon account-page-action-icon",
                ),
                text().class("account-page-action-label").content(label),
            ))
            .on_press(handler),
    )
}
pub(super) fn icon_action(
    class: &str,
    label: impl Into<Vary<String>>,
    icon: &str,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(class.to_owned())
            .name(label)
            .fill(crate::components::ui_icon(icon))
            .on_press(handler),
    )
}
pub(super) fn nav(
    context: Rc<InksonContext>,
    route: Route,
    class: impl Into<String>,
    label: impl Into<Vary<String>>,
    icon: &str,
) -> View {
    let label = label.into();
    let children = if icon.is_empty() {
        vec![plain(label.clone())]
    } else {
        vec![
            block("sidebar-nav-icon", vec![crate::components::ui_icon(icon)]),
            Box::new(text().class("grow truncate").content(label.clone())) as View,
        ]
    };
    Box::new(
        internal_link()
            .target(route.to_string())
            .name(label)
            .class(class.into())
            .fill(children)
            .on(EventKind::Activate, move |_| {
                context.navigate(route.clone())
            }),
    )
}
fn route_boundary(
    scope: &Scope,
    context: Rc<InksonContext>,
    render: impl Fn(&Scope, Route) -> View + 'static,
) -> View {
    let route = context.route;
    let description = context.server_description;
    let generation = context.session_generation;
    let account = context.active_account;
    let selected_realm = context.selected_realm_id;
    let notification_focus = context.notification_focus;
    let phase = scope.bond(move || {
        let route = route.get();
        let description = description.get();
        let phase = super::route_surface::capability_phase(&route, description.as_ref());
        let route = match route {
            Route::SettingsSection { section, .. } if section == "agents" => {
                Route::SettingsSection {
                    section,
                    filter: String::new(),
                }
            }
            Route::KanbanTask {
                realm_id, task_id, ..
            } => Route::KanbanTask {
                realm_id,
                task_id,
                tab: String::new(),
            },
            Route::KanbanBoardTask {
                realm_id,
                board_id,
                task_id,
                ..
            } => Route::KanbanBoardTask {
                realm_id,
                board_id,
                task_id,
                tab: String::new(),
            },
            route => route,
        };
        let implicit_realm = if matches!(route, Route::Kanban) {
            Some(selected_realm.get())
        } else {
            None
        };
        let account = account.get().map(|account| {
            (
                account.authority,
                account.device_id,
                account.profile_id,
                account.server_url,
                account.principal_control_realm_id,
            )
        });
        let focus = notification_focus.get().filter(|(target, id)| {
            target == &route && arkret_sdk::MessageId::new(id.clone()).is_ok()
        });
        (
            route,
            phase,
            generation.get(),
            account,
            implicit_realm,
            focus,
        )
    });
    reactive_distinct(phase, move |scope, _| render(scope, route.get_untracked()))
}

pub(super) fn shell(scope: &Scope, context: Rc<InksonContext>) -> View {
    crate::components::agent_runtime_approval_prompt::resume_agent_custody(scope, context.clone());
    let ui = ShellState::new(scope, &context);
    let realm_members_open = ui.realm_members_open;
    super::shell_effects::install(scope, context.clone(), ui.clone());
    #[cfg(target_arch = "wasm32")]
    super::global_shortcuts::install(scope, context.clone(), ui.clone());
    let content = route_boundary(scope, context.clone(), {
        let context = context.clone();
        let ui = ui.clone();
        move |scope, route| {
            let header_context = context.clone();
            let header: WorkspaceHeader = Rc::new(move |scope| {
                topbar(scope, header_context.clone(), false, realm_members_open)
            });
            super::route_surface::surface(scope, context.clone(), route, ui.clone(), header)
        }
    });
    let outer_header = reactive_distinct(
        scope.bond({
            let context = context.clone();
            move || super::sidebar::has_page_columns(&context.route.get())
        }),
        {
            let context = context.clone();
            move |scope, page_columns| {
                if page_columns {
                    empty()
                } else {
                    topbar(scope, context.clone(), true, realm_members_open)
                }
            }
        },
    );
    let notification_detail = super::sidebar::notifications::source_detail(scope, context.clone());
    let outer_header = block("workspace-outer-header", vec![outer_header]);
    let class = scope.bond({
        let context = context.clone();
        move || {
            let chrome =
                super::shell_model::shell_chrome(context.locale.get().direction(), false, false);
            let navigation = &context.workspace_navigation;
            format!(
                "{} workspace-shell{}{}",
                chrome.shell_class,
                if navigation.layout.mobile().get() {
                    " workspace-mobile"
                } else {
                    ""
                },
                if !navigation.list_expanded.get() {
                    " workspace-list-collapsed"
                } else {
                    ""
                }
            )
        }
    });
    #[cfg(not(target_arch = "wasm32"))]
    let keyboard_ui = ui.clone();
    #[cfg(not(target_arch = "wasm32"))]
    let keyboard_ctx = context.clone();
    let measured = context.workspace_navigation.layout.clone();
    let frame = view()
        .class(class)
        .role(Role::Group)
        .on(EventKind::Resize, move |event| {
            if let glory::render::Event::Resize { size, .. } = event
                && let Err(error) = measured.observe_width(size.width)
            {
                tracing::warn!(%error, "workspace measurement failed");
            }
        });
    #[cfg(not(target_arch = "wasm32"))]
    let frame = frame.on(EventKind::Keyboard, move |event| {
        if let Event::Keyboard { command, .. } = event {
            match command {
                KeyboardCommand::Palette => keyboard_ui.search_open.revise(|value| *value = true),
                KeyboardCommand::Search => keyboard_ctx.navigate(Route::Search),
                KeyboardCommand::Help => keyboard_ui.shortcut_open.revise(|value| *value = !*value),
                KeyboardCommand::Dismiss => {
                    keyboard_ui.search_open.revise(|value| *value = false);
                }
                _ => {}
            }
        }
    });
    let frame = frame
        .on(EventKind::Palette, {
            let ui = ui.clone();
            move |_| ui.search_open.revise(|value| *value = true)
        })
        .fill(vec![
            super::command_palette::command_palette(scope, context.clone(), ui.clone()),
            crate::components::toast_host(scope, context.clone()),
            crate::components::did_resolution_health_banner(
                scope,
                context.clone(),
                context.did_resolution_health,
            ),
            crate::components::recovery_key_setup_prompt(scope, context.clone()),
            health_prompt(scope, context.clone()),
            super::sidebar::sidebar(scope, context.clone(), ui.clone()),
            Box::new(
                view()
                    .class(scope.bond({
                        let context = context.clone();
                        move || {
                            if super::sidebar::workspace_list_kind(&context.route.get()).is_some() {
                                "workspace workspace-has-list"
                            } else {
                                "workspace"
                            }
                            .to_owned()
                        }
                    }))
                    .fill(vec![
                        super::sidebar::workspace_list(scope, context.clone(), ui.clone()),
                        Box::new(view().class(scope.bond({
                            let context = context.clone();
                            move || {
                                let external = super::sidebar::workspace_list_kind(&context.route.get()).is_some();
                                format!("main realm{}", if external {
                                    if context.workspace_navigation.pane_visible(true) { " workspace-pane workspace-pane-detail is-visible" } else { " workspace-pane workspace-pane-detail is-hidden" }
                                } else { "" })
                            }
                        })).semantics(scope.bond({let context=context.clone();move || Some(Box::new(glory::render::Semantics { hidden: super::sidebar::workspace_list_kind(&context.route.get()).is_some() && !context.workspace_navigation.pane_visible(true), ..Default::default() }))})).fill(vec![outer_header,notification_detail,content])),
                    ]),
            ),
            crate::components::shortcut_help_overlay(scope, context.clone(), ui.shortcut_open),
            crate::views::realm_admin::invite_dialog(scope, context.clone(), ui.invite_realm),
            super::realm_members_drawer::drawer(scope, context.clone(), ui.realm_members_open),
            super::manage_pages::confirmations(scope, context.clone(), ui.clone()),
        ]);
    Box::new(frame)
}
fn health_prompt(scope: &Scope, context: Rc<InksonContext>) -> View {
    let source = scope.bond({
        let context = context.clone();
        move || {
            let _ = context.state_revision.get();
            let route = context.route.get();
            let recovery = context.account_recovery_configured.get();
            let other = context.account_has_other_devices.get();
            let local = context
                .state_store
                .read(crate::views::recovery::recovery_options_configured);
            let prompt =
                crate::account_health::resolve(crate::account_health::AccountHealthInputs {
                    has_session: !context.token.get().trim().is_empty()
                        && context.active_account.get().is_some(),
                    sync_bootstrap_complete: context.sync_bootstrap_complete.get(),
                    device_check_complete: context.device_authorization_check_complete.get(),
                    on_recovery_route: matches!(route, Route::Recovery | Route::SettingsRecovery),
                    on_onboarding_route: matches!(route, Route::Onboarding),
                    recovery_check_complete: recovery.is_some(),
                    needs_device_authorization: context.needs_device_authorization.get(),
                    account_has_other_devices: other,
                    needs_mls_unlock: context.needs_mls_unlock.get(),
                    needs_mls_backup: context.needs_mls_backup.get(),
                    needs_mls_recovery_setup: context.needs_mls_recovery_setup.get(),
                    recovery_unconfigured: super::recovery_setup_prompt_required_for_account_state(
                        recovery, local, other,
                    ),
                });
            (prompt, context.recovery_key_setup_open.get())
        }
    });
    reactive_distinct(source, move |scope, (prompt, setup_open)| {
        use crate::account_health::AccountHealthPrompt::*;
        match prompt {
            DeviceAuthorization => crate::components::device_authorization_prompt(
                scope,
                context.clone(),
                context.needs_device_authorization,
            ),
            MlsUnlock if !setup_open => {
                crate::components::mls_unlock_prompt(scope, context.clone())
            }
            MlsBackup if !setup_open => {
                crate::components::mls_backup_prompt(scope, context.clone())
            }
            RecoverySetupMissing if !setup_open => {
                crate::components::mls_recovery_setup_missing_banner(scope, context.clone())
            }
            RecoverySetupReminder if !setup_open => block(
                "event recovery-setup-banner",
                vec![
                    block(
                        "event-head",
                        vec![
                            plain(context.translated(scope, "app.recovery.incomplete_title")),
                            paragraph("muted", "first-time setup"),
                        ],
                    ),
                    paragraph(
                        "muted",
                        context.translated(scope, "app.recovery.incomplete_body"),
                    ),
                    block(
                        "actions",
                        vec![
                            action(
                                "btn primary",
                                context.translated(scope, "app.recovery.configure"),
                                {
                                    let context = context.clone();
                                    move || {
                                        context
                                            .recovery_key_setup_open
                                            .revise(|value| *value = true)
                                    }
                                },
                            ),
                            nav(
                                context.clone(),
                                Route::SettingsSection {
                                    section: "encryption".into(),
                                    filter: String::new(),
                                },
                                "secondary",
                                context.translated(scope, "app.recovery.history_status"),
                                "lock",
                            ),
                        ],
                    ),
                    paragraph(
                        "muted",
                        context.translated(scope, "app.recovery.history_status_body"),
                    ),
                ],
            ),
            _ => empty(),
        }
    })
}
fn connection_status_region(scope: &Scope, context: Rc<InksonContext>) -> View {
    let cursor = context.sync_cursor;
    let error = reactive(context.last_error, |_, error| match error {
        Some(error) => Box::new(text().class("last-error").content(error)) as View,
        None => empty(),
    });
    Box::new(
        view()
            .class("sr-only connection-status")
            .role(Role::Status)
            .fill(vec![
                Box::new(
                    text()
                        .class("status-label")
                        .content(context.connection_status),
                ) as View,
                Box::new(
                    text()
                        .class("network-state-badge")
                        .content(context.network_state),
                ),
                Box::new(
                    text()
                        .class("mono sync-cursor")
                        .content(scope.bond(move || format!("cursor {}", cursor.get()))),
                ),
                error,
            ]),
    )
}
fn topbar(
    scope: &Scope,
    context: Rc<InksonContext>,
    board_header: bool,
    realm_members_open: Cage<bool>,
) -> View {
    let source = scope.bond({
        let context = context.clone();
        move || {
            context.state_revision.get();
            let route = context.route.get();
            let navigation = super::sidebar::navigation_model(&context, &route, "");
            let id = navigation.active_projection_realm_id;
            let active = route_uses_realm_context(&route) && !id.is_empty();
            let (allows_spaces, current) = if active {
                context.state_store.read(|store| {
                    (
                        store.realm_allows_spaces(&id),
                        super::resolve_realm_surface(
                            &route,
                            store,
                            &super::principal_id_owned(context.principal_id.get()),
                            Some(&id),
                        ),
                    )
                })
            } else {
                (false, None)
            };
            (
                route,
                id,
                navigation.selected_preview.map(|node| node.title),
                navigation.active_realm_security_encrypted,
                allows_spaces,
                current,
                context.locale.get(),
            )
        }
    });
    let title_model = scope.bond({
        let context = context.clone();
        move || {
            let (route, id, preview, encrypted, _, current, ..) = source.get();
            let title = if matches!(
                route,
                Route::PrivateChats
                    | Route::NewPrivateChat
                    | Route::Account
                    | Route::AccountInviteLocator
            ) {
                context.tr(route_label_key(&route))
            } else {
                preview.unwrap_or_else(|| context.tr(route_label_key(&route)))
            };
            let title_class =
                if matches!(route, Route::Contacts) || super::sidebar::is_agents_route(&route) {
                    "topbar-context-title workspace-detail-mobile-title"
                } else {
                    "topbar-context-title"
                };
            let realm = if route_uses_realm_context(&route) && !id.is_empty() {
                let (label, icon) = match current {
                    Some(surface) => (context.tr(surface.short_label_key()), surface.icon_name()),
                    None if matches!(route, Route::RealmMembers { .. }) => {
                        (context.tr("realm_admin.members"), "users")
                    }
                    None => (context.tr("nav.settings"), "settings"),
                };
                Some((id, encrypted, label, icon))
            } else {
                None
            };
            (title, title_class, realm)
        }
    });
    let security = reactive_distinct(
        scope.bond(move || title_model.get().2.map(|(_, encrypted, ..)| encrypted)),
        {
            let context = context.clone();
            move |scope, security| {
                let Some(encrypted) = security else {
                    return empty();
                };
                crate::components::realm_security_indicator(
                    scope,
                    context.clone(),
                    encrypted,
                    false,
                    "realm-header",
                )
            }
        },
    );
    let realm_info = reactive_distinct(
        scope.bond(move || {
            title_model
                .get()
                .2
                .map(|(id, _, label, icon)| (id, label, icon))
        }),
        {
            let context = context.clone();
            move |scope, realm| {
                let Some((id, _label, _icon)) = realm else {
                    return empty();
                };
                Box::new(glory::ui::group().fill(vec![
                        Box::new(
                            text()
                                .class("sr-only mono selected-realm-id")
                                .content(id.clone()),
                        ) as View,
                        crate::components::mls_creator_retry::creator_mls_retry(
                            scope,
                            context.clone(),
                            crate::components::mls_creator_retry::CreatorMlsRetryProps {
                                realm_id: id.into(),
                                refresh_hint: scope
                                    .bond({
                                        let error = context.last_error;
                                        move || error.get().unwrap_or_default()
                                    })
                                    .into(),
                                token: context.token,
                            },
                        ),
                    ]))
            }
        },
    );
    let title = block(
        "topbar-context",
        vec![
            Box::new(
                text()
                    .class(scope.bond(move || title_model.get().1.to_owned()))
                    .content(scope.bond(move || title_model.get().0)),
            ),
            security,
            if board_header {
                Box::new(sapid::portal_target(
                    &context.workspace_navigation.header_portals,
                    "board-status",
                ))
            } else {
                empty()
            },
            realm_info,
        ],
    );
    let realm_navigation_target = scope.bond(move || {
        let (route, id, _, _, allows_spaces, ..) = source.get();
        (route_uses_realm_context(&route) && !id.is_empty() && allows_spaces).then_some(id)
    });
    let realm_navigation = reactive_distinct(realm_navigation_target, {
        let context = context.clone();
        move |scope, target| match target {
            Some(realm) => {
                super::context_bar::context_bar(scope, context.clone(), realm, scope.cage(false))
            }
            None => empty(),
        }
    });
    block(
        "topbar realm-header",
        vec![
            block(
                "topbar-left",
                vec![
                    account_rail::mobile_back(scope, context.clone()),
                    workspace_navigation_button(
                        scope,
                        context.clone(),
                        scope.bond({
                            let context = context.clone();
                            move || {
                                super::sidebar::workspace_list_kind(&context.route.get()).is_some()
                                    || super::sidebar::has_page_columns(&context.route.get())
                            }
                        }),
                    ),
                    title,
                ],
            ),
            reactive_distinct(realm_navigation_target, {
                let context = context.clone();
                move |scope, realm| match realm {
                    Some(realm) => {
                        crate::views::kanban::search::header(scope, context.clone(), realm)
                    }
                    None => empty(),
                }
            }),
            block(
                "topbar-realm-actions",
                vec![
                    realm_navigation,
                    super::realm_members_drawer::header_button(
                        scope,
                        context.clone(),
                        realm_members_open,
                    ),
                ],
            ),
            connection_status_region(scope, context),
        ],
    )
}
pub(super) fn account_page_avatar(
    scope: &Scope,
    context: Rc<InksonContext>,
    principal: String,
    blob: String,
    label: String,
    class: &str,
) -> View {
    crate::components::generated_avatar::identity_avatar_inline(
        scope,
        context,
        crate::components::IdentityAvatarProps {
            seed: principal,
            alt_text: label,
            blob_ref: (!blob.is_empty()).then_some(blob),
            class: class.into(),
            test_id: None,
        },
    )
}
mod account_rail;
pub(super) use account_rail::account_rail_link;

pub(super) fn account_page(scope: &Scope, context: Rc<InksonContext>, ui: Rc<ShellState>) -> View {
    let profile = scope.cage((String::new(), String::new()));
    let account = context.active_account.get_untracked();
    let token = context.token.get_untracked();
    if account.is_some() && !token.is_empty() {
        let ctx = context.clone();
        let generation = ctx.session_generation.get_untracked();
        let base = ctx.base_url.get_untracked();
        let _ = scope.owner().spawn(async move {
            let result =
                crate::transport::auth::with_authed_sdk_client(&base, token, |http| async move {
                    crate::transport::account::account_viewer(&http).await
                })
                .await;
            if ctx.session_matches(generation, &account)
                && let Some(data) = result.ok().and_then(|viewer| viewer.profile)
            {
                let data = data.into_inner();
                let bio = data
                    .profile_fields
                    .get("biography")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                profile.revise(|v| *v = (data.display_name, bio));
            }
        });
    }
    let identity = scope.bond({
        let context = context.clone();
        move || {
            let _ = context.locale.get();
            let _ = context.state_revision.get();
            let principal = super::principal_id_owned(context.principal_id.get());
            let label = context.state_store.read(|store| {
                super::shell_model::account_display_label(
                    super::shell_model::AccountIdentityInput {
                        has_session: !context.token.get().is_empty(),
                        personal_handles: &context.personal_handles.get(),
                        account_display_name: &ui.display_name.get(),
                        principal_id_value: &principal,
                        store,
                    },
                )
            });
            let (name, bio) = profile.get();
            let handle = context.account_primary_handle.get();
            let station = context
                .active_account
                .get()
                .and_then(|a| a.server_url.host_str().map(str::to_owned))
                .unwrap_or_default();
            (
                principal,
                context.account_avatar_display(),
                if name.trim().is_empty() { label } else { name },
                handle,
                bio,
                station,
            )
        }
    });
    let switching = scope.cage(false);
    let managing = scope.cage(false);
    let inviting = scope.cage(false);
    let mobile = context.workspace_navigation.layout.mobile();
    let home = reactive_distinct(
        scope.bond(move || (mobile.get(), mobile.get() && switching.get())),
        {
            let context = context.clone();
            move |scope, (small, switch)| {
                let current = reactive_distinct(identity, {
                    let context = context.clone();
                    move |scope, (principal, blob, name, handle, bio, station)| {
                        let mut fields = vec![
                            account_page_avatar(
                                scope,
                                context.clone(),
                                principal,
                                blob,
                                name.clone(),
                                "avatar-img account-page__avatar",
                            ),
                            Box::new(text().class("who").content(name.clone())),
                        ];
                        if switch {
                            fields.push(block(
                                "account-current-mark",
                                vec![
                                    crate::components::ui_icon("check"),
                                    Box::new(
                                        text().content(
                                            context.translated(scope, "app.account.current"),
                                        ),
                                    ),
                                ],
                            ));
                        }
                        if !switch {
                            let detail = [handle, station]
                                .into_iter()
                                .filter(|v| !v.is_empty() && *v != name)
                                .collect::<Vec<_>>()
                                .join(" · ");
                            if !detail.is_empty() {
                                fields.push(paragraph("account-profile-detail", detail));
                            }
                            if !bio.trim().is_empty() {
                                fields.push(paragraph("account-profile-bio", bio));
                            }
                            fields.push(block(
                                "account-profile-buttons",
                                vec![
                                    nav(
                                        context.clone(),
                                        Route::SettingsSection {
                                            section: "account".into(),
                                            filter: String::new(),
                                        },
                                        "account-page-action account-edit-profile",
                                        context.translated(scope, "app.account.edit_profile"),
                                        "user",
                                    ),
                                    if small {
                                        nav(
                                            context.clone(),
                                            Route::AccountInviteLocator,
                                            "account-page-action account-page-invite",
                                            context
                                                .translated(scope, "settings.invite_locator.title"),
                                            "qr-code",
                                        )
                                    } else {
                                        account_page_action(
                                            "account-page-invite",
                                            "qr-code",
                                            context
                                                .translated(scope, "settings.invite_locator.title"),
                                            true,
                                            move || inviting.revise(|v| *v = true),
                                        )
                                    },
                                ],
                            ));
                        }
                        block(
                            if switch {
                                "account-page-current account-list-current"
                            } else {
                                "account-page-current account-profile-card"
                            },
                            fields,
                        )
                    }
                });
                let manage = account_page_action(
                    "account-open-manage",
                    "users",
                    context.translated(scope, "app.account.manage"),
                    true,
                    move || managing.revise(|v| *v = true),
                );
                if switch {
                    return block(
                        "account-switch-view",
                        vec![
                            account_page_action(
                                "account-switch-back",
                                "chevron-left",
                                context.translated(scope, "workspace.back"),
                                true,
                                move || switching.revise(|v| *v = false),
                            ),
                            heading(
                                2,
                                "account-list-title",
                                context.translated(scope, "app.account.switch_accounts"),
                            ),
                            current,
                            super::account_switch::account_switcher(
                                scope,
                                context.clone(),
                                super::account_switch::AccountListMode::Switch,
                            ),
                            manage,
                        ],
                    );
                }
                let switch_key = "app.account.switch_accounts";
                let switch_control = if small {
                    account_page_action(
                        "account-open-switch",
                        "users",
                        context.translated(scope, switch_key),
                        true,
                        move || switching.revise(|v| *v = true),
                    )
                } else {
                    let ctx = context.clone();
                    let label = context.translated(scope, switch_key);
                    let popover = sapid::popover(format!("account-switch-{}", scope.id().slot()))
                        .unstyled()
                        .class("account-switch-popover")
                        .label(label)
                        .open(switching)
                        .on_open_change(move |open| switching.revise(|v| *v = open))
                        .show_close(false)
                        .width(sapid::PopoverWidth::Px(264.0))
                        .placement(
                            glory::render::AnchorPlacement::new(
                                glory::render::AnchorSide::Right,
                                glory::render::AnchorAlign::Start,
                            )
                            .gap(6.0),
                        )
                        .trigger_content(move || {
                            glory::ui::group().fill((
                                crate::components::ui_icon("users"),
                                text().content(label),
                                crate::components::ui_icon("chevron-right"),
                            ))
                        })
                        .content(move || {
                            let ctx = ctx.clone();
                            glory::ui::widget(move |scope| {
                                let current = reactive_distinct(identity, {
                                    let ctx = ctx.clone();
                                    move |scope, (principal, blob, name, ..)| {
                                        block(
                                            "account-list-current",
                                            vec![
                                                account_page_avatar(
                                                    scope,
                                                    ctx.clone(),
                                                    principal,
                                                    blob,
                                                    name.clone(),
                                                    "account-switch-avatar",
                                                ),
                                                Box::new(text().class("who").content(name)),
                                                paragraph(
                                                    "account-list-state",
                                                    ctx.translated(scope, "app.account.current"),
                                                ),
                                            ],
                                        )
                                    }
                                });
                                block(
                                    "account-submenu-body",
                                    vec![
                                        current,
                                        super::account_switch::account_switcher(
                                            scope,
                                            ctx.clone(),
                                            super::account_switch::AccountListMode::Switch,
                                        ),
                                        account_page_action(
                                            "account-open-manage",
                                            "users",
                                            ctx.translated(scope, "app.account.manage"),
                                            true,
                                            move || managing.revise(|v| *v = true),
                                        ),
                                    ],
                                )
                                .show_in(scope)
                            })
                        });
                    block("account-switch-anchor", vec![Box::new(popover)])
                };
                block(
                    "account-home",
                    vec![
                        current,
                        block("account-tools-group", vec![switch_control]),
                        block(
                            "account-page__actions",
                            vec![nav(
                                context.clone(),
                                Route::Settings,
                                "account-page-action account-page-settings",
                                context.translated(scope, "nav.settings"),
                                "settings",
                            )],
                        ),
                    ],
                )
            }
        },
    );
    let invite_popup = reactive_distinct(inviting, {
        let ctx = context.clone();
        move |scope, open| {
            if !open {
                return empty();
            }
            let ctx = ctx.clone();
            crate::components::dismissible_popup(
                scope,
                ctx.clone(),
                crate::components::DismissiblePopupProps {
                    overlay_class: "account-manager-layer".into(),
                    surface_class: "account-invite-dialog".into(),
                    aria_label: ctx.tr("settings.invite_locator.title"),
                    on_dismiss: Rc::new(move |()| inviting.revise(|v| *v = false)),
                    overlay_test_id: None,
                    surface_test_id: None,
                    overlay_style: None,
                    surface_style: None,
                    children: Rc::new(move |scope| {
                        block(
                            "account-invite-dialog-body",
                            vec![
                                icon_action(
                                    "btn icon account-invite-close",
                                    ctx.translated(scope, "common.close"),
                                    "x",
                                    move || inviting.revise(|v| *v = false),
                                ),
                                crate::views::settings::invite_locator::page(scope, ctx.clone()),
                            ],
                        )
                    }),
                },
            )
        }
    });
    let dialog = reactive_distinct(managing, move |scope, open| {
        if !open {
            return empty();
        }
        let ctx = context.clone();
        crate::components::dismissible_popup(
            scope,
            context.clone(),
            crate::components::DismissiblePopupProps {
                overlay_class: "account-manager-layer".into(),
                surface_class: "account-manager".into(),
                aria_label: context.tr("app.account.manage"),
                on_dismiss: Rc::new(move |_| managing.revise(|v| *v = false)),
                overlay_test_id: None,
                surface_test_id: Some("account-manager-dialog".into()),
                overlay_style: None,
                surface_style: None,
                children: Rc::new(move |scope| {
                    let active = reactive_distinct(identity, {
                        let ctx = ctx.clone();
                        move |scope, (principal, blob, name, ..)| {
                            block(
                                "account-list-current",
                                vec![
                                    account_page_avatar(
                                        scope,
                                        ctx.clone(),
                                        principal,
                                        blob,
                                        name.clone(),
                                        "account-switch-avatar",
                                    ),
                                    Box::new(text().class("who").content(name)),
                                    paragraph(
                                        "account-list-state",
                                        ctx.translated(scope, "app.account.current"),
                                    ),
                                ],
                            )
                        }
                    });
                    block(
                        "account-manager-body",
                        vec![
                            block(
                                "account-manager-head",
                                vec![
                                    heading(
                                        2,
                                        "account-list-title",
                                        ctx.translated(scope, "app.account.manage"),
                                    ),
                                    icon_action(
                                        "btn icon account-manager-close",
                                        ctx.translated(scope, "common.close"),
                                        "x",
                                        move || managing.revise(|v| *v = false),
                                    ),
                                ],
                            ),
                            active,
                            super::account_switch::account_switcher(
                                scope,
                                ctx.clone(),
                                super::account_switch::AccountListMode::Manage,
                            ),
                        ],
                    )
                }),
            },
        )
    });
    block("account-page", vec![home, dialog, invite_popup])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_switches_retain_one_global_palette_and_restore_the_outer_header() {
        let directory = tempfile::tempdir().unwrap();
        let app = glory::App::with_host(
            Rc::new(glory::core::executor::Executor::new(64)),
            glory::render::memory::Memory::new,
        );
        let account =
            crate::test_support::AccountFixture::new("ak:did_core:web:example.net:alice").build();
        let context = InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    directory.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::authenticated(account, String::new()),
                state_store: crate::presentation::SharedStateStore::new(
                    LocalStateStore::with_path(directory.path().join("state.json")),
                ),
                initial_credential: String::new(),
                realm_tree_nodes: Vec::new(),
            },
            Route::SettingsSection {
                section: "theme".into(),
                filter: String::new(),
            },
            |_| Box::pin(std::future::pending()),
        );
        context.server_description.revise(|description| {
            *description = Some(ServiceDescribe::development(
                arkret_sdk::Did::new("did:web:station.example").unwrap(),
                arkret_sdk::TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
                arkret_sdk::ServiceKind::Station,
                vec!["ak.operation_bundle.station.http_core_current.v1".to_owned()],
                vec![arkret_sdk::TransportBinding::HttpJson {
                    base_url: "https://station.example/".to_owned(),
                    extension_profile_required: (),
                }],
            ));
        });
        let realm = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
        context.realm_tree_nodes.revise(|nodes| {
            nodes.push(crate::models::RealmTreeNode {
                id: realm.to_owned(),
                realm_id: realm.to_owned(),
                title: "Project".to_owned(),
                description: None,
                tags: Default::default(),
                public: false,
                category: None,
                direct_conversation: false,
                parent_space_id: None,
                child_space_ids: Vec::new(),
                kind: crate::models::RealmTreeNodeKind::Realm,
            });
        });
        app.mount(shell(app.scope(), context.clone())).unwrap();
        app.flush().unwrap();
        let class_nodes = |class: &str| {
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
                pending.extend(node.children.iter().copied());
            }
            found
        };
        let palette = class_nodes("command-palette");
        assert_eq!(palette.len(), 1);
        for width in [1440.0, 390.0] {
            context
                .workspace_navigation
                .layout
                .observe_width(width)
                .unwrap();
            for route in [
                Route::RealmsManage,
                Route::Contacts,
                Route::Settings,
                Route::Realm {
                    realm_id: realm.to_owned(),
                },
                Route::Account,
                Route::SettingsSection {
                    section: "agents".into(),
                    filter: String::new(),
                },
                Route::Dashboard,
                Route::SettingsSection {
                    section: "theme".into(),
                    filter: String::new(),
                },
                Route::RealmsManage,
            ] {
                context.route.revise(|current| *current = route.clone());
                app.flush().unwrap();
                assert_eq!(class_nodes("command-palette"), palette, "{route:?}");
                assert_eq!(class_nodes("realm-header").len(), 1, "{route:?}");
                assert_eq!(class_nodes("rail-shortcuts").len(), 1, "{route:?}");
                assert!(class_nodes("theme-toggle-button").is_empty(), "{route:?}");
            }
        }
    }

    #[test]
    fn card_tab_query_preserves_the_page_owned_mention_until_a_real_target_changes() {
        use super::*;

        let app = glory::App::memory();
        let directory = tempfile::tempdir().unwrap();
        let task = |id: &str, tab: &str| Route::KanbanTask {
            realm_id: "realm-a".into(),
            task_id: id.into(),
            tab: tab.into(),
        };
        let context = InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    directory.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::default(),
                state_store: crate::presentation::SharedStateStore::new(
                    LocalStateStore::with_path(directory.path().join("state.json")),
                ),
                initial_credential: String::new(),
                realm_tree_nodes: vec![],
            },
            task("task-a", "description"),
            |_| Box::pin(std::future::pending()),
        );
        let input = app.scope().cage(None);
        let mention = app.scope().cage(None::<Cage<Option<String>>>);
        app.mount(route_boundary(
            app.scope(),
            context.clone(),
            move |scope, _| {
                mention.revise(|value| *value = Some(scope.cage(None)));
                Box::new(sapid::text_field().node_ref(input))
            },
        ))
        .unwrap();
        app.flush().unwrap();
        let original = input.get_untracked();
        let original_mention = mention.get_untracked().unwrap();
        original_mention
            .revise(|value| *value = Some("typed recipient at original Station".into()));
        for tab in ["discussion", "synthesis", "description"] {
            context.route.revise(|route| *route = task("task-a", tab));
            app.flush().unwrap();
            assert_eq!(input.get_untracked(), original);
            assert_eq!(
                original_mention.get_untracked().as_deref(),
                Some("typed recipient at original Station")
            );
        }
        context
            .route
            .revise(|route| *route = task("task-b", "discussion"));
        app.flush().unwrap();
        assert_ne!(input.get_untracked(), original);
        assert!(!original_mention.is_alive());
        let board_task = |board: &str, id: &str, tab: &str| Route::KanbanBoardTask {
            realm_id: "realm-a".into(),
            board_id: board.into(),
            task_id: id.into(),
            tab: tab.into(),
        };
        context
            .route
            .revise(|route| *route = board_task("board-a", "task-b", "description"));
        app.flush().unwrap();
        let board_input = input.get_untracked();
        let board_mention = mention.get_untracked().unwrap();
        board_mention.revise(|value| *value = Some("board-scoped recipient".into()));
        context
            .route
            .revise(|route| *route = board_task("board-a", "task-b", "discussion"));
        app.flush().unwrap();
        assert_eq!(input.get_untracked(), board_input);
        assert_eq!(
            board_mention.get_untracked().as_deref(),
            Some("board-scoped recipient")
        );
        context
            .route
            .revise(|route| *route = board_task("board-b", "task-b", "discussion"));
        app.flush().unwrap();
        assert_ne!(input.get_untracked(), board_input);
        assert!(!board_mention.is_alive());
    }

    #[test]
    fn agents_filter_navigation_retains_the_page_but_leaving_or_changing_session_retires_it() {
        use std::cell::Cell;

        use super::*;

        let app = glory::App::memory();
        let dir = tempfile::tempdir().unwrap();
        let agents = |filter: &str| Route::SettingsSection {
            section: "agents".into(),
            filter: filter.into(),
        };
        let context = InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    dir.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::default(),
                state_store: crate::presentation::SharedStateStore::new(
                    LocalStateStore::with_path(dir.path().join("state.json")),
                ),
                initial_credential: String::new(),
                realm_tree_nodes: vec![],
            },
            agents("all"),
            |_| Box::pin(std::future::pending()),
        );
        let mounted = Rc::new(Cell::new(0));
        let retired = Rc::new(Cell::new(0));
        let input = app.scope().cage(None);
        app.mount(route_boundary(app.scope(), context.clone(), {
            let mounted = mounted.clone();
            let retired = retired.clone();
            move |scope, _| {
                mounted.set(mounted.get() + 1);
                let retired = retired.clone();
                scope
                    .on_cleanup(move || retired.set(retired.get() + 1))
                    .unwrap();
                Box::new(sapid::text_field().node_ref(input))
            }
        }))
        .unwrap();
        app.flush().unwrap();
        let original = input.get_untracked();
        let owners = app.stats().owners;
        for query in ["paused", "all", "active", "", "all"] {
            context.route.revise(|route| *route = agents(query));
            app.flush().unwrap();
            assert_eq!(mounted.get(), 1);
            assert_eq!(retired.get(), 0);
            assert_eq!(input.get_untracked(), original);
            assert_eq!(app.stats().owners, owners);
        }
        context
            .session_generation
            .revise(|generation| *generation += 1);
        app.flush().unwrap();
        assert_eq!(mounted.get(), 2);
        assert_eq!(retired.get(), 1);
        assert_ne!(input.get_untracked(), original);
        context.route.revise(|route| {
            *route = Route::SettingsSection {
                section: "account".into(),
                filter: String::new(),
            }
        });
        app.flush().unwrap();
        assert_eq!(mounted.get(), 3);
        assert_eq!(retired.get(), 2);
        context.route.revise(|route| *route = agents("paused"));
        app.flush().unwrap();
        assert_eq!(mounted.get(), 4);
        assert_eq!(retired.get(), 3);
        for realm in ["one", "two"] {
            context.route.revise(|route| {
                *route = Route::RealmAdminSection {
                    realm_id: realm.into(),
                    section: "access".into(),
                }
            });
            app.flush().unwrap();
        }
        assert_eq!(mounted.get(), 6);
        assert_eq!(retired.get(), 5);
    }

    #[test]
    fn implicit_board_realm_arrival_replaces_the_target_and_explicit_routes_ignore_other_selection()
    {
        use std::cell::Cell;

        use super::*;

        let app = glory::App::memory();
        let dir = tempfile::tempdir().unwrap();
        let context = InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    dir.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::default(),
                state_store: crate::presentation::SharedStateStore::new(
                    LocalStateStore::with_path(dir.path().join("state.json")),
                ),
                initial_credential: String::new(),
                realm_tree_nodes: vec![],
            },
            Route::Kanban,
            |_| Box::pin(std::future::pending()),
        );
        let mounted = Rc::new(Cell::new(0));
        let retired = Rc::new(Cell::new(0));
        let reference = app.scope().cage(None);
        app.mount(route_boundary(app.scope(), context.clone(), {
            let mounted = mounted.clone();
            let retired = retired.clone();
            move |scope, _| {
                mounted.set(mounted.get() + 1);
                let retired = retired.clone();
                scope
                    .on_cleanup(move || retired.set(retired.get() + 1))
                    .unwrap();
                Box::new(sapid::text_field().node_ref(reference))
            }
        }))
        .unwrap();
        app.flush().unwrap();
        let initial = reference.get_untracked();
        context
            .selected_realm_id
            .revise(|realm| *realm = "realm-a".into());
        app.flush().unwrap();
        assert_eq!(mounted.get(), 2);
        assert_eq!(retired.get(), 1);
        assert_ne!(reference.get_untracked(), initial);
        let first_realm = reference.get_untracked();
        context
            .selected_realm_id
            .revise(|realm| *realm = "realm-b".into());
        app.flush().unwrap();
        assert_eq!(mounted.get(), 3);
        assert_eq!(retired.get(), 2);
        assert_ne!(reference.get_untracked(), first_realm);
        context.route.revise(|route| {
            *route = Route::KanbanRealm {
                realm_id: "realm-a".into(),
            }
        });
        app.flush().unwrap();
        assert_eq!(mounted.get(), 4);
        let explicit = reference.get_untracked();
        context
            .selected_realm_id
            .revise(|realm| *realm = "unrelated-realm".into());
        app.flush().unwrap();
        assert_eq!(mounted.get(), 4);
        assert_eq!(retired.get(), 3);
        assert_eq!(reference.get_untracked(), explicit);
        context.route.revise(|route| {
            *route = Route::KanbanRealm {
                realm_id: "realm-b".into(),
            }
        });
        app.flush().unwrap();
        assert_eq!(mounted.get(), 5);
        assert_eq!(retired.get(), 4);
        assert_ne!(reference.get_untracked(), explicit);
    }

    #[test]
    fn route_capability_arrival_mounts_the_child_without_remounting_on_an_unrelated_refresh() {
        use std::cell::Cell;

        use super::*;
        fn description(bundles: &[&str], host: &str) -> ServiceDescribe {
            ServiceDescribe::development(
                arkret_sdk::Did::new("did:web:station.example").unwrap(),
                arkret_sdk::TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
                arkret_sdk::ServiceKind::Station,
                bundles.iter().map(|bundle| (*bundle).to_owned()).collect(),
                vec![arkret_sdk::TransportBinding::HttpJson {
                    base_url: format!("https://{host}/"),
                    extension_profile_required: (),
                }],
            )
        }
        let app = glory::App::memory();
        let dir = tempfile::tempdir().unwrap();
        let context = InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    dir.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::default(),
                state_store: crate::presentation::SharedStateStore::new(
                    LocalStateStore::with_path(dir.path().join("state.json")),
                ),
                initial_credential: String::new(),
                realm_tree_nodes: vec![],
            },
            Route::Chat {
                realm_id: "realm".into(),
                message: String::new(),
            },
            |_| Box::pin(std::future::pending()),
        );
        let mounts = Rc::new(Cell::new(0));
        let input = app.scope().cage(None);
        let draft = app.scope().cage(String::new());
        app.mount(route_boundary(app.scope(), context.clone(), {
            let context = context.clone();
            let mounts = mounts.clone();
            move |scope, route| {
                let description = context.server_description.get_untracked();
                if matches!(
                    super::super::route_surface::capability_phase(&route, description.as_ref()),
                    super::super::route_surface::CapabilityPhase::Ready
                ) {
                    mounts.set(mounts.get() + 1);
                    Box::new(
                        sapid::text_field()
                            .value(draft)
                            .node_ref(input)
                            .on_value_change(move |value| draft.revise(|draft| *draft = value)),
                    )
                } else {
                    super::super::feature_gate::feature_gate_notice(
                        scope,
                        context.clone(),
                        StationFeature::Discussion,
                        StationFeature::Discussion.missing_requirements(description.as_ref()),
                        description.is_none(),
                    )
                }
            }
        }))
        .unwrap();
        assert_eq!(mounts.get(), 0);
        assert!(input.get_untracked().is_none());
        context.server_description.revise(|value| {
            *value = Some(description(
                &["ak.operation_bundle.station.http_core_current.v1"],
                "one.example",
            ))
        });
        app.flush().unwrap();
        assert_eq!(mounts.get(), 1);
        let original = input
            .get_untracked()
            .expect("the capability-gated child mounted");
        let revision = {
            let tree = app.tree();
            let glory::render::Props::Input(props) =
                tree.node(original).unwrap().descriptor.view().props
            else {
                panic!("expected child editor")
            };
            props.revision
        };
        assert!(
            app.dispatch(
                original,
                glory::render::Event::ValueChanged {
                    value: "unsaved discussion draft".into(),
                    composing: false,
                    revision
                }
            )
            .unwrap()
        );
        context.server_description.revise(|value| {
            *value = Some(description(
                &[
                    "ak.operation_bundle.station.describe.v1",
                    "ak.operation_bundle.station.http_core_current.v1",
                ],
                "two.example",
            ))
        });
        app.flush().unwrap();
        assert_eq!(mounts.get(), 1);
        assert_eq!(input.get_untracked(), Some(original));
        assert_eq!(draft.get_untracked(), "unsaved discussion draft");
        context
            .server_description
            .revise(|value| *value = Some(description(&[], "two.example")));
        app.flush().unwrap();
        assert!(input.get_untracked().is_none());
        assert_eq!(draft.get_untracked(), "unsaved discussion draft");
        context.server_description.revise(|value| {
            *value = Some(description(
                &["ak.operation_bundle.station.http_core_current.v1"],
                "two.example",
            ))
        });
        app.flush().unwrap();
        assert_eq!(mounts.get(), 2);
        assert_ne!(input.get_untracked(), Some(original));
        assert_eq!(draft.get_untracked(), "unsaved discussion draft");
    }

    #[test]
    fn account_page_marks_current_account_and_links_to_settings() {
        use super::*;
        fn class_nodes(app: &glory::App, class: &str) -> Vec<glory::render::NodeId> {
            let tree = app.tree();
            let mut pending: Vec<_> = tree.roots().to_vec();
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
                pending.extend(node.children.iter().copied());
            }
            found
        }
        let app = glory::App::memory();
        let dir = tempfile::tempdir().unwrap();
        let context = InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    dir.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::default(),
                state_store: crate::presentation::SharedStateStore::new(
                    LocalStateStore::with_path(dir.path().join("state.json")),
                ),
                initial_credential: String::new(),
                realm_tree_nodes: vec![],
            },
            Route::Dashboard,
            |_| Box::pin(std::future::pending()),
        );
        let ui = ShellState::new(app.scope(), &context);
        app.mount(account_page(app.scope(), context.clone(), ui))
            .unwrap();
        assert_eq!(class_nodes(&app, "account-page__avatar").len(), 1);
        assert!(class_nodes(&app, "account-current-mark").is_empty());
        assert!(class_nodes(&app, "account-page-sign-out-current").is_empty());
        assert_eq!(class_nodes(&app, "account-page-invite").len(), 1);
        let settings = class_nodes(&app, "account-page-settings")[0];
        app.dispatch(settings, glory::render::Event::Activate)
            .unwrap();
        app.flush().unwrap();
        assert_eq!(context.route.get_untracked(), Route::Settings);
    }

    #[test]
    fn realm_menu_survives_background_updates_and_retargets_on_navigation() {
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
                pending.extend(node.children.iter().copied());
            }
            found
        }
        let realm = |byte| {
            arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [byte; 32],
            ))
            .to_string()
        };
        let first = realm(0x71);
        let second = realm(0x72);
        let app = glory::App::memory();
        let directory = tempfile::tempdir().unwrap();
        let account =
            crate::test_support::AccountFixture::new("ak:did_core:web:header.example").build();
        let mut store =
            crate::state::LocalStateStore::with_path(directory.path().join("state.json"));
        store.switch_active_account(&account).unwrap();
        let context = InksonContext::new(
            app.scope(),
            crate::presentation::BootState {
                config_store: crate::config::LocalConfigStore::with_path(
                    directory.path().join("config.json"),
                ),
                config: crate::config::ClientConfig::authenticated(
                    account,
                    "fixture-session".into(),
                ),
                state_store: crate::presentation::SharedStateStore::new(store),
                initial_credential: "fixture-session".into(),
                realm_tree_nodes: vec![
                    item(&first, "First Realm").node,
                    item(&second, "Second Realm").node,
                ],
            },
            Route::KanbanRealm {
                realm_id: first.clone(),
            },
            |_| Box::pin(std::future::pending()),
        );
        let board = |seed| {
            arkret_sdk::SpaceId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [seed; 32],
            ))
            .to_string()
        };
        for (realm, seed, title) in [
            (&first, 0x73, "First board"),
            (&second, 0x74, "Second board"),
        ] {
            let inventory = context
                .realm_navigation
                .contents(context.clone(), realm.clone())
                .unwrap();
            inventory.data.revise(|data| {
                *data = Some(Ok(crate::presentation::realm_navigation::RealmContents {
                    chat_current: Default::default(),
                    boards: vec![crate::presentation::realm_navigation::NavigationEntry {
                        id: board(seed),
                        title: title.to_owned(),
                    }],
                    chats: vec![],
                }))
            });
        }
        context
            .selected_realm_id
            .revise(|value| *value = first.clone());
        app.mount(topbar(
            app.scope(),
            context.clone(),
            false,
            app.scope().cage(false),
        ))
        .unwrap();
        app.flush().unwrap();
        let menu_node = |class| {
            let found = nodes(&app, class);
            assert_eq!(found.len(), 1, "expected one Realm {class}");
            found[0]
        };
        let open = || {
            !app.tree()
                .node(menu_node("realm-content-menu"))
                .unwrap()
                .descriptor
                .view()
                .hidden()
        };
        let trigger = menu_node("sapid-menu-trigger");
        app.dispatch(trigger, glory::render::Event::Activate)
            .unwrap();
        app.flush().unwrap();
        assert!(open());
        let panel = menu_node("realm-content-menu");
        for _ in 0..3 {
            context.state_revision.revise(|revision| *revision += 1);
            app.flush().unwrap();
            assert_eq!(menu_node("sapid-menu-trigger"), trigger);
            assert_eq!(menu_node("realm-content-menu"), panel);
            assert!(open());
        }
        context.route.revise(|route| {
            *route = Route::KanbanBoard {
                realm_id: first.clone(),
                board_id: board(0x73),
            }
        });
        app.flush().unwrap();
        assert!(
            open(),
            "canonicalizing a route in the same Realm preserves the open menu"
        );
        context.route.revise(|route| {
            *route = Route::KanbanRealm {
                realm_id: second.clone(),
            }
        });
        context
            .selected_realm_id
            .revise(|value| *value = second.clone());
        app.flush().unwrap();
        assert!(!open(), "the new Realm starts with a closed menu");
        let next = menu_node("sapid-menu-trigger");
        assert_ne!(trigger, next);
        app.dispatch(next, glory::render::Event::Activate).unwrap();
        app.flush().unwrap();
        app.dispatch(
            menu_node("realm-content-option"),
            glory::render::Event::Activate,
        )
        .unwrap();
        app.flush().unwrap();
        assert_eq!(
            context.route.get_untracked(),
            Route::KanbanBoard {
                realm_id: second,
                board_id: board(0x74)
            }
        );
    }

    fn item(id: &str, title: &str) -> crate::realm_tree::RealmTreeItem {
        crate::realm_tree::RealmTreeItem {
            node: crate::models::RealmTreeNode {
                id: id.to_owned(),
                title: title.to_owned(),
                description: None,
                tags: Default::default(),
                public: false,
                category: None,
                direct_conversation: false,
                parent_space_id: None,
                child_space_ids: Vec::new(),
                kind: crate::models::RealmTreeNodeKind::Realm,
                realm_id: id.to_owned(),
            },
            depth: 0,
            descendant_count: 0,
        }
    }
}
