use super::*;

pub(super) fn direct_button(
    scope: &Scope,
    context: Rc<InksonContext>,
    ui: Rc<ShellState>,
    label: String,
    seed: String,
    blob: Option<String>,
    key: String,
    target: super::super::direct_open::DirectConversationTarget,
    destination: Option<Route>,
    enabled: bool,
    class: &str,
) -> View {
    let opening = ui.opening;
    let available = scope.bond(move || opening.get().is_none());
    let own_key = key.clone();
    let busy = scope.bond(move || opening.get().as_deref() == Some(own_key.as_str()));
    let is_agent = !matches!(
        &target,
        super::super::direct_open::DirectConversationTarget::Peer { .. }
    );
    let identity = match &target {
        super::super::direct_open::DirectConversationTarget::Peer { peer_id } => {
            match serde_json::from_str::<arkret_sdk::ActorId>(peer_id) {
                Ok(actor) => match actor.as_account_id() {
                    Some(account) => format!(
                        "Principal: {} · Station: {}",
                        account.principal_id, account.station_id
                    ),
                    None => peer_id.clone(),
                },
                Err(_) => peer_id.clone(),
            }
        }
        super::super::direct_open::DirectConversationTarget::OwnedAgent {
            agent_id,
            controller_principal_id,
        } => format!("Agent: {agent_id} · Controller: {controller_principal_id}"),
        super::super::direct_open::DirectConversationTarget::ContactAgent {
            agent_id,
            controller,
        } => format!("Agent: {agent_id} · Controller: {controller}"),
    };
    use sha2::Digest;
    let identity_id = match SemanticId::new(format!(
        "direct-recipient-{}",
        hex::encode(sha2::Sha256::digest(key.as_bytes()))
    )) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    let described_by = identity_id.clone();
    let semantics = scope.bond(move || {
        Some(Box::new(Semantics {
            busy: Some(busy.get()),
            described_by: Some(described_by.clone()),
            ..Default::default()
        }))
    });
    let name = scope.bond({
        let label = label.clone();
        let context = context.clone();
        move || {
            if busy.get() {
                format!("Opening chat with {label}")
            } else if enabled {
                format!("Chat with {label}")
            } else {
                context.tr("direct.unavailable")
            }
        }
    });
    let weak = scope.downgrade();
    let avatar = crate::components::generated_avatar::identity_avatar_inline(
        scope,
        context.clone(),
        crate::components::IdentityAvatarProps {
            seed,
            alt_text: label.clone(),
            blob_ref: blob,
            class: if is_agent {
                "sidebar-nav-icon contact-sidebar-agent-avatar avatar-img"
            } else {
                "sidebar-nav-icon contact-sidebar-user-avatar avatar-img"
            }
            .into(),
            test_id: None,
        },
    );
    let mut children: Vec<View> = vec![
        avatar,
        Box::new(text().class("grow truncate").content(label)),
    ];
    if is_agent {
        let context = context.clone();
        children.push(Box::new(
            text()
                .class("pill muted xs contact-sidebar-agent-badge")
                .content(scope.bond(move || {
                    context.tr(if busy.get() {
                        "app.sidebar.opening"
                    } else {
                        "app.sidebar.agent_badge"
                    })
                })),
        ));
    } else if let super::super::direct_open::DirectConversationTarget::Peer { peer_id } = &target
        && let Some(contact) = context
            .contact_rows
            .get_untracked()
            .iter()
            .find(|contact| contact.peer.contact_actor_id().to_string() == *peer_id)
    {
        let state = crate::models::contact_state_wire(contact.state).to_owned();
        let state_context = context.clone();
        children.push(Box::new(
            text()
                .class("pill muted xs contact-sidebar-state")
                .content(scope.bond(move || {
                    if busy.get() {
                        state_context.tr("app.sidebar.opening")
                    } else {
                        state.clone()
                    }
                })),
        ));
        if contact
            .bidirectional_scopes
            .contains(&arkret_sdk::contact_operations::ContactScope::DirectMessage)
        {
            children.push(Box::new(
                text()
                    .class("pill muted xs contact-sidebar-direct-badge")
                    .content(context.translated(scope, "app.sidebar.direct_badge")),
            ));
        }
        let principal = crate::models::contact_peer_id(contact).to_string();
        if let Some(remark) = context
            .state_store
            .read(|store| store.contact_remark(&principal))
        {
            if !remark.petname.trim().is_empty() {
                children.push(Box::new(
                    text()
                        .class("pill muted xs contact-sidebar-remark-badge")
                        .content(context.translated(scope, "app.sidebar.remark")),
                ));
            }
            if remark.pinned.unwrap_or_default() {
                children.push(Box::new(
                    text()
                        .class("pill muted xs realm-pin-badge contact-sidebar-pinned-badge")
                        .content(context.translated(scope, "contact.pinned")),
                ));
            }
        }
    }
    // The visible label remains short; assistive technology retains the complete recipient
    // identity.
    children.push(Box::new(
        text()
            .class("sr-only direct-recipient-identity")
            .content(identity)
            .semantics(Some(Box::new(Semantics {
                id: Some(identity_id),
                ..Default::default()
            }))),
    ));
    Box::new(
        glory::ui::button()
            .class(class.to_owned())
            .name(name)
            .semantics(semantics)
            .enabled(available)
            .fill(children)
            .on(EventKind::Activate, move |_| {
                if opening.get_untracked().is_some() {
                    return;
                }
                if !enabled {
                    crate::components::feedback::toast_info("direct.unavailable", vec![]);
                    return;
                }
                if let Some(route) = &destination {
                    context.navigate(route.clone());
                    return;
                }
                if weak.upgrade().is_some() {
                    opening.revise(|value| *value = Some(key.clone()));
                    super::super::direct_open::open_direct_conversation(
                        context.clone(),
                        context.base_url.get(),
                        context.token.get(),
                        context.state_store.clone(),
                        opening,
                        target.clone(),
                    );
                }
            }),
    )
}

pub(super) fn contacts(scope: &Scope, context: Rc<InksonContext>, ui: Rc<ShellState>) -> View {
    let source = scope.bond({
        let context = context.clone();
        let ui = ui.clone();
        move || {
            (
                context.contact_rows.get(),
                ui.agents.get(),
                ui.contact_query.get(),
                ui.expanded_contacts.get(),
                context.principal_id.get(),
                context.account_primary_handle.get(),
                context.token.get(),
                context.account_avatar_display(),
                context.state_revision.get(),
                context.locale.get(),
            )
        }
    });
    reactive(
        source,
        move |scope, (contacts, agents, query, expanded, ..)| {
            let own_expanded = ui.own_agents_expanded;
            let query = query.trim().to_ascii_lowercase();
            let mut groups = Vec::new();
            let actor = super::super::principal_id_owned(context.principal_id.get());
            let own_label = if context.account_primary_handle.get().trim().is_empty() {
                context
                    .state_store
                    .read(|store| crate::views::helpers::actor_display_label(store, &actor))
            } else {
                context.account_primary_handle.get()
            };
            let show_own = !context.token.get().is_empty()
                && (sidebar_text_matches_query(&query, &[&actor, &own_label])
                    || agents.iter().any(|agent| {
                        sidebar_text_matches_query(
                            &query,
                            &[
                                agent.agent_id.as_str(),
                                agent.display_name.as_deref().unwrap_or_default(),
                                &agent.slug,
                            ],
                        )
                    }));
            let own_avatar = crate::components::generated_avatar::identity_avatar_inline(
                scope,
                context.clone(),
                crate::components::IdentityAvatarProps {
                    seed: actor.clone(),
                    alt_text: own_label.clone(),
                    blob_ref: Some(context.account_avatar_display())
                        .filter(|value| !value.is_empty()),
                    class: "sidebar-nav-icon contact-sidebar-user-avatar avatar-img".into(),
                    test_id: None,
                },
            );
            let mut own = vec![Box::new(
                sapid::button()
                    .unstyled()
                    .class("sidebar-nav-item contact-sidebar-row contact-sidebar-user-row contact-sidebar-self-row")
                    .name(scope.bond({
                        let context = context.clone();
                        move || {
                            context.tr(if own_expanded.get() {
                                "app.sidebar.hide_own_agents"
                            } else {
                                "app.sidebar.show_own_agents"
                            })
                        }
                    }))
                    .fill(vec![
                        own_avatar,
                        Box::new(text().class("sr-only contact-sidebar-self-identity").content(
                            context.active_account.get().map(|account| format!(
                                "Principal: {} · Station: {}",
                                account.authority.principal_id, account.authority.station_id
                            )).unwrap_or_default()
                        )),
                        Box::new(text().class("grow truncate").content(own_label)),
                        crate::components::self_attribution::self_attribution_badge_inline(
                            scope,
                            context.clone(),
                            crate::components::SelfAttributionBadgeProps {
                                test_id: Some("contact-sidebar-self-badge".into()),
                                ..Default::default()
                            },
                        ),
                        Box::new(
                            glory::ui::when(own_expanded, || {
                                crate::components::icons::ui_icon_with_class(
                                    "chevron-down",
                                    "ui-icon contact-agent-chevron contact-sidebar-self-agent-toggle",
                                )
                            })
                            .otherwise(|| {
                                crate::components::icons::ui_icon_with_class(
                                    "chevron-right",
                                    "ui-icon contact-agent-chevron",
                                )
                            }),
                        ),
                    ])
                    .on_press({
                        let expanded = ui.own_agents_expanded;
                        move || expanded.revise(|value| *value = !*value)
                    }),
            ) as View];
            own.push(reactive_distinct(own_expanded, {
                let context = context.clone();
                let ui = ui.clone();
                let agents = agents.clone();
                let query = query.clone();
                let actor = actor.clone();
                move |scope, expanded| {
                    if !expanded {
                        return empty();
                    }
                    let mut own_agents = Vec::new();
                    for agent in agents.iter().filter(|agent| {
                        sidebar_text_matches_query(
                            &query,
                            &[
                                agent.agent_id.as_str(),
                                agent.display_name.as_deref().unwrap_or_default(),
                                &agent.slug,
                            ],
                        )
                    }) {
                        let id = agent.agent_id.to_string();
                        let label = agent
                            .display_name
                            .clone()
                            .unwrap_or_else(|| agent.slug.clone());
                        own_agents.push(direct_button(
                            scope,
                            context.clone(),
                            ui.clone(),
                            label,
                            id.clone(),
                            agent.avatar_blob_ref.as_ref().map(ToString::to_string),
                            format!("owned-agent:{id}"),
                            super::super::direct_open::DirectConversationTarget::OwnedAgent {
                                agent_id: id,
                                controller_principal_id: actor.clone(),
                            },
                            None,
                            true,
                            "sidebar-nav-item contact-sidebar-agent-row",
                        ));
                    }
                    block("contact-agent-list contact-sidebar-self-agents", own_agents)
                }
            }));
            if show_own {
                groups.push(block(
                    "contact-sidebar-group is-self contact-sidebar-self-group",
                    own,
                ));
            }
            let contacts = context.state_store.read(|store| {
                super::super::shell_model::filter_and_sort_direct_contacts(
                    &contacts,
                    &query,
                    store,
                    &store.contact_remarks(),
                )
            });
            for contact in contacts {
                let peer = contact.peer.contact_actor_id().to_string();
                let principal = crate::models::contact_peer_id(&contact).to_string();
                let label = context
                    .state_store
                    .read(|store| crate::views::helpers::contact_peer_label(store, &contact));
                let can_resolve = contact.state == arkret_sdk::ContactState::Accepted
                    && (contact.bidirectional_scopes.iter().any(|scope| {
                        *scope == arkret_sdk::contact_operations::ContactScope::DirectMessage
                    }) || contact.direct_conversation.as_ref().is_some_and(|direct| {
                        direct.state == arkret_sdk::DirectConversationSummaryState::Found
                    }));
                let mut children = vec![direct_button(
                    scope,
                    context.clone(),
                    ui.clone(),
                    label.clone(),
                    peer.clone(),
                    None,
                    format!("contact:{peer}"),
                    super::super::direct_open::DirectConversationTarget::Peer {
                        peer_id: peer.clone(),
                    },
                    private_chats::summary_route(contact.direct_conversation.as_ref()),
                    can_resolve,
                    if can_resolve {
                        "sidebar-nav-item contact-sidebar-row sidebar-row-main direct-conversation-row"
                    } else {
                        "sidebar-nav-item contact-sidebar-row sidebar-row-main is-dim direct-conversation-row"
                    },
                )];
                let key = peer.clone();
                let selected = ui.expanded_contacts;
                if !contact.contact_agents.is_empty() {
                    let count = contact.contact_agents.len();
                    children.push(Box::new(
                        sapid::button()
                            .unstyled()
                            .class("pill muted xs contact-agent-count contact-sidebar-agent-toggle")
                            .label(crate::i18n::tr_args(
                                "app.sidebar.agent_count",
                                &[("count", count.to_string())],
                            ))
                            .on_press(move || {
                                selected.revise(|value| {
                                    if !value.remove(&key) {
                                        value.insert(key.clone());
                                    }
                                });
                            }),
                    ));
                }
                let source = ui.row_menu;
                let menu_key = format!("contact:{peer}");
                let menu_id = menu_key.clone();
                let contact_menu_button = icon_action(
                    "sidebar-row-menu-button",
                    "Contact actions",
                    "more-horizontal",
                    move || {
                        source.revise(|value| {
                            *value = if value.as_ref() == Some(&menu_id) {
                                None
                            } else {
                                Some(menu_id.clone())
                            }
                        })
                    },
                );
                let menu_context = context.clone();
                let menu_ui = ui.clone();
                let contact_label = label.clone();
                let contact_peer = peer.clone();
                let menu_contact = contact.clone();
                let contact_menu = reactive(ui.row_menu, move |scope, open| {
                    if open.as_deref() != Some(&menu_key) {
                        return empty();
                    }
                    let mut actions = Vec::new();
                    if menu_contact.state == arkret_sdk::ContactState::Accepted
                        && matches!(
                            &menu_contact.peer,
                            arkret_sdk::contact_operations::ContactPeer::Human { .. }
                        )
                    {
                        let context = menu_context.clone();
                        let id = principal.clone();
                        let existing = context.state_store.read(|store| store.contact_remark(&id));
                        let next = !existing
                            .as_ref()
                            .is_some_and(|remark| remark.pinned.unwrap_or_default());
                        actions.push(action(
                            "sidebar-row-menu-item",
                            context.translated(
                                scope,
                                if next { "contact.pin" } else { "contact.unpin" },
                            ),
                            move || {
                                toggle_sidebar_contact_pin(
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
                    let pending = menu_ui.pending_delete;
                    let peer = contact_peer.clone();
                    let label = contact_label.clone();
                    actions.push(action(
                        "sidebar-row-menu-item danger",
                        menu_context.translated(scope, "common.delete"),
                        move || {
                            pending.revise(|value| *value = Some((peer.clone(), label.clone())))
                        },
                    ));
                    block("sidebar-row-menu-panel", actions)
                });
                let row_menu = ui.row_menu;
                let host_key = format!("contact:{peer}");
                let host_class = scope.bond(move || {
                    if row_menu.get().as_deref() == Some(host_key.as_str()) {
                        "sidebar-row-menu-host is-open".to_owned()
                    } else {
                        "sidebar-row-menu-host".to_owned()
                    }
                });
                children.push(Box::new(
                    view()
                        .class(host_class)
                        .fill(vec![contact_menu_button, contact_menu]),
                ));
                let mut group = vec![block(
                    if contact.contact_agents.is_empty() {
                        "sidebar-row contact-sidebar-action-row"
                    } else {
                        "sidebar-row contact-sidebar-action-row has-contact-agents"
                    },
                    children,
                )];
                if expanded.contains(&peer) || !query.is_empty() {
                    let controller = match &contact.peer {
                        arkret_sdk::contact_operations::ContactPeer::Human { account_id } => {
                            serde_json::to_string(account_id)
                        }
                        arkret_sdk::contact_operations::ContactPeer::Agent {
                            controller_account_id,
                            ..
                        } => serde_json::to_string(controller_account_id),
                    }
                    .unwrap_or_default();
                    let agents = contact
                        .contact_agents
                        .iter()
                        .map(|agent| {
                            let id = agent.actor_id.to_string();
                            let label = agent
                                .display_name
                                .clone()
                                .or_else(|| agent.agent_slug.clone())
                                .unwrap_or_else(|| short_protocol_id(&id));
                            direct_button(
                                scope,
                                context.clone(),
                                ui.clone(),
                                label,
                                id.clone(),
                                agent.avatar_blob_ref.as_ref().map(ToString::to_string),
                                format!("contact-agent:{id}"),
                                super::super::direct_open::DirectConversationTarget::ContactAgent {
                                    agent_id: id,
                                    controller: controller.clone(),
                                },
                                private_chats::summary_route(agent.direct_conversation.as_ref()),
                                true,
                                "sidebar-nav-item contact-sidebar-agent-row",
                            )
                        })
                        .collect();
                    group.push(block(
                        "contact-agent-list contact-sidebar-contact-agents",
                        agents,
                    ));
                }
                groups.push(block("contact-sidebar-group", group));
            }
            block("contact-sidebar-list", groups)
        },
    )
}
