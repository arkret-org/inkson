use super::*;

pub(super) fn realm_rows(scope: &Scope, context: Rc<InksonContext>, ui: Rc<ShellState>) -> View {
    let source = scope.bond({
        let context = context.clone();
        let ui = ui.clone();
        move || {
            // Sync revisions can arrive between pointer-down and activation.
            // Compare the rendered tree so unrelated updates retain its controls.
            context.state_revision.get();
            let route = context.route.get();
            let model = navigation_model(&context, &route, &ui.realm_query.get());
            let activity = NavigationNotifications::current(&context).realms;
            let unlisted = activity
                .iter()
                .filter(|(id, _)| {
                    !context
                        .realm_tree_nodes
                        .get_untracked()
                        .iter()
                        .any(|node| &node.id == *id)
                })
                .map(|(id, items)| (id.clone(), items.clone()))
                .collect::<Vec<_>>();
            let items = context.state_store.read(|store| {
                let remarks = store.realm_remarks();
                let security = store.realm_security_states();
                model
                    .filtered_realm_tree
                    .into_iter()
                    .map(|item| {
                        let remark = remarks.get(&item.node.id).cloned();
                        let encrypted = security
                            .get(item.node.projection_realm_id())
                            .copied()
                            .flatten();
                        let notices = if item.node.kind == crate::models::RealmTreeNodeKind::Realm {
                            activity.get(&item.node.id).cloned().unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        (item, remark, encrypted, notices)
                    })
                    .collect::<Vec<_>>()
            });
            (
                model.active_projection_realm_id,
                model.collaboration_nodes.is_empty(),
                items,
                context.locale.get(),
                super::super::route_uses_realm_context(&route),
                unlisted,
            )
        }
    });
    let viewed_realm = scope.bond(move || {
        let projection = source.get();
        if projection.4 {
            projection.0
        } else {
            String::new()
        }
    });
    let expanded_realms = ui.expanded_realms;
    scope.effect({
        let context = context.clone();
        let previous_navigation = std::cell::RefCell::new(None);
        move || {
            let realm = viewed_realm.get();
            let navigation = (context.route.get(), realm.clone());
            if previous_navigation.borrow().as_ref() == Some(&navigation) {
                return;
            }
            *previous_navigation.borrow_mut() = Some(navigation);
            // Open the destination on navigation, while allowing manual folds
            // to survive ordinary sync/permission updates on the same page.
            if realm.is_empty() || expanded_realms.get_untracked().contains(&realm) {
                return;
            }
            expanded_realms.revise(|expanded| {
                expanded.insert(realm);
            });
            realm_expansion::save(&context, &expanded_realms.get_untracked());
        }
    });
    reactive_distinct(source, move |scope, projection| {
        let (active_realm_id, tree_empty, items, _, _, unlisted) = projection;
        let mut rows = Vec::new();
        for (item, remark, encrypted, notices) in items {
            let node = item.node;
            let id = node.id.clone();
            let target = node.projection_realm_id().to_owned();
            let label = remark
                .as_ref()
                .map(|remark| remark.display_name(&node.title).to_owned())
                .unwrap_or_else(|| node.title.clone());
            let class =
                if node.kind == crate::models::RealmTreeNodeKind::Realm && active_realm_id == id {
                    "sidebar-nav-item realm-tree-item is-active sidebar-row-main"
                } else {
                    "sidebar-nav-item realm-tree-item sidebar-row-main"
                };
            let mut badges = Vec::new();
            if remark
                .as_ref()
                .is_some_and(|remark| !remark.local_name.is_empty())
            {
                badges.push(paragraph(
                    "pill muted xs",
                    context.translated(scope, "app.sidebar.remark"),
                ));
            }
            if remark
                .as_ref()
                .is_some_and(|remark| remark.pinned.unwrap_or_default())
            {
                badges.push(block(
                    "pill muted xs realm-pin-badge",
                    vec![crate::components::ui_icon("pin")],
                ));
            }
            if item.descendant_count > 0 && node.kind == crate::models::RealmTreeNodeKind::Realm {
                badges.push(paragraph(
                    "pill muted xs",
                    item.descendant_count.to_string(),
                ));
            } else if node.kind != crate::models::RealmTreeNodeKind::Realm {
                badges.push(paragraph(
                    "pill muted xs",
                    context.translated(scope, "friendly.space"),
                ));
            }
            let mut content = if node.kind == crate::models::RealmTreeNodeKind::Realm {
                vec![block(
                    "realm-sidebar-title",
                    vec![
                        paragraph("truncate realm-sidebar-name", label.clone()),
                        crate::components::realm_security_indicator(
                            scope,
                            context.clone(),
                            encrypted,
                            true,
                            &id,
                        ),
                    ],
                )]
            } else {
                vec![
                    block(
                        "sidebar-nav-icon",
                        vec![crate::components::ui_icon("folder")],
                    ),
                    paragraph("grow truncate", label.clone()),
                ]
            };
            content.extend(badges);
            let description = if node.kind == crate::models::RealmTreeNodeKind::Realm {
                context.tr(crate::components::EncryptionState::from_verified(encrypted).title_key())
            } else {
                context.tr("friendly.space")
            };
            use sha2::Digest;
            let hint_key = format!(
                "realm-security-{}",
                &hex::encode(sha2::Sha256::digest(id.as_bytes()))[..24]
            );
            let main = realm_link_with_description(
                scope,
                &hint_key,
                description,
                internal_link()
                    .class(format!("{class} sidebar-row-depth-{}", item.depth.min(6)))
                    .target(
                        Route::Realm {
                            realm_id: target.clone(),
                        }
                        .to_string(),
                    )
                    .name(label.clone())
                    .fill(content)
                    .on(EventKind::Activate, {
                        let context = context.clone();
                        let realm = target.clone();
                        move |_| {
                            if !expanded_realms.get_untracked().contains(&realm) {
                                expanded_realms.revise(|expanded| {
                                    expanded.insert(realm.clone());
                                });
                                realm_expansion::save(&context, &expanded_realms.get_untracked());
                            }
                            open_sidebar_realm(&context, realm.clone());
                        }
                    }),
            );
            let menu_key = format!("realm:{id}");
            let weak = scope.downgrade();
            let show_context = context.clone();
            let show_ui = ui.clone();
            let key = menu_key;
            let realm = target.clone();
            let selected = ui.row_menu;
            let open_key = key.clone();
            let open = scope.bond(move || selected.get().as_ref() == Some(&open_key));
            let change_open = Rc::new(move |open: bool| {
                if !open {
                    selected.revise(|value| {
                        if value.as_ref() == Some(&key) {
                            *value = None;
                        }
                    });
                    return;
                }
                selected.revise(|value| *value = Some(key.clone()));
                if weak.upgrade().is_some() {
                    refresh_sidebar_row_perms(&show_context, &realm, show_ui.row_perms);
                }
            });
            let menu_context = context.clone();
            let pending_leave = ui.pending_leave;
            let invite_realm = ui.invite_realm;
            let perms = ui.row_perms;
            let realm_node = node.clone();
            let folder_label = label.clone();
            let build_menu = move |scope: &Scope| {
                let mut actions = Vec::new();
                let link_context = menu_context.clone();
                let menu_link = move |scope: &Scope, route: Route, label: &str, icon: &str| {
                    let context = link_context.clone();
                    let label = context.translated(scope, label);
                    Box::new(
                        internal_link()
                            .target(route.to_string())
                            .class("sidebar-row-menu-item")
                            .name(label)
                            .fill((crate::components::ui_icon(icon), plain(label)))
                            .on(EventKind::Activate, move |_| {
                                selected.revise(|value| *value = None);
                                context.navigate(route.clone());
                            }),
                    ) as View
                };
                if realm_node.kind == crate::models::RealmTreeNodeKind::Realm {
                    let context = menu_context.clone();
                    let id = id.clone();
                    let existing = remark.clone();
                    let next = !existing
                        .as_ref()
                        .is_some_and(|remark| remark.pinned.unwrap_or_default());
                    actions.push(realm_menu_button(
                        "sidebar-row-menu-item",
                        context.translated(scope, if next { "realm.pin" } else { "realm.unpin" }),
                        "pin",
                        move || {
                            selected.revise(|value| *value = None);
                            toggle_sidebar_realm_pin(
                                context.clone(),
                                id.clone(),
                                existing.clone(),
                                next,
                                context.state_store.clone(),
                                context.base_url.get(),
                                context.token.get(),
                            )
                        },
                    ));
                }
                if realm_node.kind == crate::models::RealmTreeNodeKind::Realm {
                    for (label, icon, route) in [
                        (
                            "kanban.ui.new_board",
                            "board",
                            Route::KanbanRealm {
                                realm_id: target.clone(),
                            },
                        ),
                        (
                            "chat.new_chat",
                            "message",
                            Route::Chat {
                                realm_id: target.clone(),
                                message: String::new(),
                            },
                        ),
                    ] {
                        let context = menu_context.clone();
                        actions.push(realm_menu_button(
                            "sidebar-row-menu-item",
                            context.translated(scope, label),
                            icon,
                            move || {
                                selected.revise(|value| *value = None);
                                context.navigate_to_create(route.clone());
                            },
                        ));
                    }
                } else {
                    let context = menu_context.clone();
                    let parent = realm_node.id.clone();
                    let home = target.clone();
                    actions.push(realm_menu_button(
                        "sidebar-row-menu-item",
                        menu_context.translated(scope, "setup.space.new_space"),
                        "folder",
                        move || {
                            context
                                .selected_realm_id
                                .revise(|value| *value = home.clone());
                            context
                                .new_space_context_node
                                .revise(|value| *value = parent.clone());
                            selected.revise(|value| *value = None);
                            context.navigate(Route::SetupSection {
                                section: "new-space".into(),
                            });
                        },
                    ));
                }
                let permission = scope.bond({
                    let target = target.clone();
                    move || perms.with(|cache| cache.get(&target).copied().unwrap_or_default())
                });
                let realm = target.clone();
                actions.push(menu_link(
                    scope,
                    Route::RealmMembers { realm_id: realm },
                    "realm_admin.members",
                    "users",
                ));
                let realm = target.clone();
                let invite_context = menu_context.clone();
                actions.push(reactive_distinct(permission, move |scope, permission| {
                    if !permission.can_add_member {
                        return empty();
                    }
                    let realm = realm.clone();
                    realm_menu_button(
                        "sidebar-row-menu-item",
                        invite_context.translated(scope, "realm_admin.roster.invite_member"),
                        "user-plus",
                        move || {
                            selected.revise(|value| *value = None);
                            invite_realm.revise(|value| *value = Some(realm.clone()));
                        },
                    )
                }));
                let realm = target.clone();
                let applet_context = menu_context.clone();
                let applet_realm = realm.clone();
                actions.push(reactive_distinct(permission, move |scope, permission| {
                    if !permission.can_manage_applets {
                        return empty();
                    }
                    let context = applet_context.clone();
                    let target = applet_realm.clone();
                    realm_menu_button(
                        "sidebar-row-menu-item",
                        context.translated(scope, "route.applets"),
                        "settings",
                        move || {
                            selected.revise(|value| *value = None);
                            context
                                .selected_realm_id
                                .revise(|value| *value = target.clone());
                            context.navigate(Route::RealmApplets {
                                realm_id: target.clone(),
                            });
                        },
                    )
                }));
                // Navigation is available to Realm members independently of
                // the capability to author a Realm profile update.
                actions.push(menu_link(
                    scope,
                    Route::RealmAdmin { realm_id: realm },
                    "realm.settings",
                    "settings",
                ));
                if realm_node.kind == crate::models::RealmTreeNodeKind::Realm {
                    let pending = pending_leave;
                    let id = target.clone();
                    let name = label.clone();
                    actions.push(realm_menu_button(
                        "sidebar-row-menu-item danger",
                        menu_context.translated(scope, "realm_admin.leave_realm"),
                        "log-out",
                        move || {
                            selected.revise(|value| *value = None);
                            pending.revise(|value| *value = Some((id.clone(), name.clone())));
                        },
                    ));
                }
                block("realm-row-actions-list", actions)
            };
            let menu_context = context.clone();
            let popover = glory::ui::widget(move |scope| {
                use glory::render::{
                    AnchorAlign, AnchorPlacement, AnchorSide, FocusMode, Layer, LayerFocus,
                    LayerPlacement, PopupKind,
                };
                let trigger_id = SemanticId::new(format!("{hint_key}-actions-trigger"))?;
                let panel_id = SemanticId::new(format!("{hint_key}-actions-panel"))?;
                let trigger_meta = trigger_id.clone();
                let panel_meta = panel_id.clone();
                let toggle = change_open.clone();
                let dismiss = change_open.clone();
                let label = menu_context.translated(scope, "app.sidebar.realm_actions");
                let trigger = glory::ui::button()
                    .class("realm-row-actions-trigger")
                    .name(label)
                    .semantics(scope.bond(move || {
                        Some(Box::new(Semantics {
                            id: Some(trigger_meta.clone()),
                            popup: Some(PopupKind::Dialog),
                            expanded: Some(open.get()),
                            controls: Some(panel_meta.clone()),
                            ..Default::default()
                        }))
                    }))
                    .fill(crate::components::ui_icon("more-horizontal"))
                    .on(EventKind::Activate, move |_| toggle(!open.get_untracked()));
                let menu = build_menu.clone();
                let panel = glory::ui::view()
                    .class("realm-row-actions-panel")
                    .name(label)
                    .role(Role::Dialog)
                    .focus(FocusMode::Programmatic)
                    .semantics(scope.bond(move || {
                        let visible = open.get();
                        Some(Box::new(Semantics {
                            id: Some(panel_id.clone()),
                            hidden: !visible,
                            // Retain the panel and trigger identities, but allocate
                            // host Layer resources only for the one open row menu.
                            layer: visible.then(|| Layer {
                                modal: false,
                                escape: true,
                                outside: true,
                                focus: LayerFocus::Manage,
                                placement: LayerPlacement::Anchor(
                                    AnchorPlacement::new(AnchorSide::Bottom, AnchorAlign::End)
                                        .gap(4.0),
                                ),
                                anchor: Some(trigger_id.clone()),
                                initial_focus: Some(panel_id.clone()),
                                return_focus: Some(trigger_id.clone()),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }))
                    }))
                    .on(EventKind::Dismiss, move |_| dismiss(false))
                    .fill(reactive_distinct(open, move |scope, visible| {
                        if visible { menu(scope) } else { empty() }
                    }));
                trigger.show_in(scope)?;
                panel.show_in(scope)
            });
            let realm_id = node.id.clone();
            let expanded = scope.bond(move || expanded_realms.get().contains(&realm_id));
            let mut row_controls = Vec::new();
            if node.kind == crate::models::RealmTreeNodeKind::Realm {
                let realm = node.id.clone();
                let folder_name = scope.bond({
                    let context = context.clone();
                    let label = folder_label.clone();
                    move || {
                        context.locale.get();
                        format!(
                            "{}: {label}",
                            context.tr(if expanded.get() {
                                "app.sidebar.collapse_realm"
                            } else {
                                "app.sidebar.expand_realm"
                            })
                        )
                    }
                });
                let generation = context.session_generation.get_untracked();
                let account = context.active_account.get_untracked();
                let toggle = context.clone();
                row_controls.push(Box::new(
                    glory::ui::button()
                        .class("realm-folder-toggle")
                        .name(folder_name)
                        .semantics(scope.bond(move || {
                            Some(Box::new(glory::render::Semantics {
                                expanded: Some(expanded.get()),
                                ..Default::default()
                            }))
                        }))
                        .fill(vec![
                            crate::components::icons::ui_icon_with_class(
                                "chevron-right",
                                "ui-icon realm-folder-chevron",
                            ),
                            reactive_distinct(expanded, move |_, open| {
                                crate::components::icons::ui_icon_with_class(
                                    if open { "folder-open" } else { "folder" },
                                    "ui-icon realm-folder-icon",
                                )
                            }),
                        ])
                        .on(EventKind::Activate, move |_| {
                            if !toggle.session_matches(generation, &account) {
                                return;
                            }
                            expanded_realms.revise(|expanded| {
                                if !expanded.remove(&realm) {
                                    expanded.insert(realm.clone());
                                }
                            });
                            realm_expansion::save(&toggle, &expanded_realms.get_untracked());
                        }),
                ) as View);
            }
            row_controls.push(main);
            row_controls.push(block("realm-row-actions", vec![Box::new(popover)]));
            let mut realm_rows = vec![Box::new(
                glory::ui::view()
                    .class(format!(
                        "sidebar-row realm-action-row realm-folder-depth-{}{}",
                        item.depth.min(6),
                        if node.kind == crate::models::RealmTreeNodeKind::Realm {
                            " realm-has-folder"
                        } else {
                            ""
                        }
                    ))
                    .fill(row_controls),
            ) as View];
            if !notices.is_empty() {
                realm_rows.push(notifications::activities(
                    scope,
                    context.clone(),
                    ui.expanded_notices,
                    node.id.clone(),
                    notices,
                    false,
                ));
            }
            if node.kind == crate::models::RealmTreeNodeKind::Realm {
                let context = context.clone();
                realm_rows.push(reactive_distinct(expanded, move |scope, open| {
                    if open {
                        realm_contents::contents(scope, context.clone(), node.id.clone())
                    } else {
                        empty()
                    }
                }));
            }
            rows.push(block("sidebar-realm-group", realm_rows));
        }
        for (realm, notices) in unlisted {
            rows.push(stack(
                "sidebar-realm-group",
                vec![
                    paragraph("notice-title", short_protocol_id(&realm)),
                    notifications::activities(
                        scope,
                        context.clone(),
                        ui.expanded_notices,
                        realm,
                        notices,
                        false,
                    ),
                ],
            ));
        }
        if rows.is_empty() {
            rows.push(block(
                "collection-list-empty",
                vec![
                    crate::components::ui_icon(if tree_empty { "folder" } else { "search" }),
                    plain(context.translated(
                        scope,
                        if tree_empty {
                            "sidebar.realms_empty"
                        } else {
                            "sidebar.realms_no_results"
                        },
                    )),
                ],
            ));
        }
        block("realm-tree-list", rows)
    })
}

pub(super) fn realm_menu_button(
    class: &'static str,
    label: glory::Bond<String>,
    icon: &str,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(class)
            .name(label)
            .fill((crate::components::ui_icon(icon), plain(label)))
            .on_press(handler),
    )
}
