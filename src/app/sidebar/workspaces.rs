use super::*;

pub(in super::super) fn workspace_list(
    scope: &Scope,
    context: Rc<InksonContext>,
    ui: Rc<ShellState>,
) -> View {
    let kind = scope.bond({
        let context = context.clone();
        move || {
            let route = context.route.get();
            (workspace_list_kind(&route), route == Route::NewPrivateChat)
        }
    });
    reactive_distinct(kind, move |scope, (kind, picking)| {
        let Some(direct) = kind else {
            return empty();
        };
        let (value, label, title) = if picking {
            (
                ui.contact_query,
                "sidebar.search_contacts",
                "direct.new_chat",
            )
        } else if direct {
            (
                scope.cage(String::new()),
                "direct.search_chats",
                "nav.private_chats",
            )
        } else {
            (ui.realm_query, "sidebar.search_realms", "nav.realms")
        };
        let toolbar_action = if direct {
            icon_link(
                context.clone(),
                if picking {
                    Route::Contacts
                } else {
                    Route::NewPrivateChat
                },
                "sidebar-toolbar-action",
                context.translated(
                    scope,
                    if picking {
                        "contacts.empty_add"
                    } else {
                        "direct.new_chat"
                    },
                ),
                "plus",
            )
        } else {
            let create = context.clone();
            let join = context.clone();
            block(
                "realm-list-actions",
                vec![Box::new(
                    sapid::dropdown_menu("realms-actions")
                        .unstyled()
                        .class("realm-row-actions-panel realm-list-actions-menu")
                        .width(208.0)
                        .label(context.translated(scope, "app.sidebar.realm_actions"))
                        .trigger_content(crate::components::ui_icon("more-horizontal"))
                        .position(
                            glory::render::AnchorPlacement::new(
                                glory::render::AnchorSide::Bottom,
                                glory::render::AnchorAlign::End,
                            )
                            .gap(4.),
                        )
                        .item(
                            sapid::menu_item("create")
                                .class("sidebar-row-menu-item")
                                .label(context.translated(scope, "setup.new_realm"))
                                .on_activate(move || {
                                    create.navigate(Route::SetupSection {
                                        section: "realms".into(),
                                    })
                                }),
                        )
                        .item(
                            sapid::menu_item("join")
                                .class("sidebar-row-menu-item")
                                .label(context.translated(scope, "app.sidebar.join_realm"))
                                .on_activate(move || {
                                    join.navigate(Route::RealmsManage);
                                    join.workspace_navigation.open_detail();
                                }),
                        ),
                )],
            )
        };
        let rows = if picking {
            contacts(scope, context.clone(), ui.clone())
        } else if direct {
            private_chats::list(scope, context.clone(), ui.clone(), value)
        } else {
            realm_rows(scope, context.clone(), ui.clone())
        };
        let paging = if direct {
            empty()
        } else {
            reactive_distinct(
                scope.bond({
                    let context = context.clone();
                    move || {
                        let _ = context.state_revision.get();
                        context
                            .state_store
                            .read(|store| store.sync_realm_list_after().is_some())
                    }
                }),
                {
                    let context = context.clone();
                    move |scope, available| {
                        if !available {
                            return empty();
                        }
                        let next = context.clone();
                        action(
                            "sidebar-toolbar-action",
                            context.translated(scope, "directory.load_more_realms"),
                            move || {
                                next.state_store
                                    .write(|store| store.request_next_sync_realm_list_page())
                            },
                        )
                    }
                },
            )
        };
        workspace_list_pane(
            scope,
            &context,
            if direct { "direct" } else { "realms" },
            block(
                "workspace-list",
                vec![
                    navigation_heading(
                        scope,
                        context.clone(),
                        if direct {
                            "direct-navigation-search"
                        } else {
                            "realms-navigation-search"
                        },
                        heading(2, "workspace-list-title", context.translated(scope, title)),
                        label,
                        value,
                        vec![toolbar_action],
                    ),
                    block(
                        "workspace-list-rows",
                        vec![
                            if direct {
                                empty()
                            } else {
                                notifications::realm_notices(scope, context.clone())
                            },
                            rows,
                            paging,
                        ],
                    ),
                ],
            ),
        )
    })
}

pub(super) fn realm_link_with_description(
    scope: &Scope,
    key: &str,
    description: String,
    link: glory::ui::Link,
) -> View {
    let id = match glory::render::SemanticId::new(format!("{key}-description")) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    Box::new(
        glory::ui::group().fill((
            link.semantics(Some(Box::new(glory::render::Semantics {
                described_by: Some(id.clone()),
                ..Default::default()
            }))),
            glory::ui::text()
                .class("sr-only realm-security-description")
                .content(description)
                .semantics(Some(Box::new(glory::render::Semantics {
                    id: Some(id),
                    ..Default::default()
                }))),
        )),
    )
}

pub(super) fn open_sidebar_realm(context: &InksonContext, realm_id: String) {
    context
        .selected_realm_id
        .revise(|value| *value = realm_id.clone());
    context.navigate(Route::Realm { realm_id });
}
