use super::*;

pub(super) fn contact_list_rows(
    scope: &Scope,
    list_context: Rc<InksonContext>,
    list_rows: &[ContactView],
    list_agents: &[ContactListAgent],
    current: &str,
    query: &str,
    selected: Cage<String>,
) -> Vec<View> {
    let query = query.trim().to_lowercase();
    let mut items = Vec::new();
    for row in list_rows {
        let id = row.peer.contact_actor_id().to_string();
        let label = list_context
            .state_store
            .read(|store| crate::views::helpers::contact_peer_label(store, row));
        if !query.is_empty()
            && !label.to_lowercase().contains(&query)
            && !id.to_lowercase().contains(&query)
        {
            continue;
        }
        let pending = row.state == arkret_sdk::ContactState::PendingIncoming;
        let name = if pending {
            format!(
                "{} · {label}",
                list_context.tr("contacts.state.pending_incoming")
            )
        } else {
            label.clone()
        };
        items.push(Box::new(
            sapid::button()
                .unstyled()
                .class(if current == id {
                    "contact-list-item is-active"
                } else {
                    "contact-list-item"
                })
                .name(name)
                .pressed(current == id)
                .fill(vec![
                    contact_list_text(
                        "contact-list-avatar",
                        label
                            .chars()
                            .next()
                            .unwrap_or('?')
                            .to_uppercase()
                            .to_string(),
                    ),
                    contact_list_text("contact-list-name", label),
                    if pending {
                        crate::components::ui_icon("user-plus")
                    } else {
                        empty()
                    },
                ])
                .on_press({
                    let navigation = list_context.workspace_navigation.clone();
                    move || {
                        selected.revise(|value| *value = id.clone());
                        navigation.open_detail();
                    }
                }),
        ) as View);
    }
    for agent in list_agents {
        if !query.is_empty()
            && !agent.label.to_lowercase().contains(&query)
            && !agent.identity.to_lowercase().contains(&query)
        {
            continue;
        }
        let id = agent.key.clone();
        items.push(Box::new(
            sapid::button()
                .unstyled()
                .class(if current == id {
                    "contact-list-item contact-agent-list-item is-active"
                } else {
                    "contact-list-item contact-agent-list-item"
                })
                .name(agent.label.clone())
                .pressed(current == id)
                .fill(vec![
                    crate::components::ui_icon("bot"),
                    contact_list_text("contact-list-name", agent.label.clone()),
                    contact_list_text(
                        "pill muted xs",
                        list_context.translated(
                            scope,
                            if agent.own {
                                "contacts.my_agent"
                            } else {
                                "app.sidebar.agent_badge"
                            },
                        ),
                    ),
                ])
                .on_press({
                    let navigation = list_context.workspace_navigation.clone();
                    move || {
                        selected.revise(|value| *value = id.clone());
                        navigation.open_detail();
                    }
                }),
        ) as View);
    }
    items
}

pub(super) fn filtered_contacts(
    scope: &Scope,
    list_context: Rc<InksonContext>,
    filter: Cage<String>,
) -> View {
    stack(
        "contacts-filtered-state",
        vec![
            crate::components::empty_state::symbol("search"),
            contact_list_text("muted", list_context.translated(scope, "search.no_results")),
            action(
                scope,
                list_context,
                "contacts-clear-filter",
                "contacts.clear_filter",
                "secondary",
                true,
                move || filter.revise(String::clear),
            ),
        ],
    )
}

pub fn page(scope: &Scope, context: Rc<InksonContext>, route: Route) -> View {
    page_with_header(scope, context, route, Rc::new(|_| empty()))
}

pub(crate) fn page_with_header(
    scope: &Scope,
    context: Rc<InksonContext>,
    route: Route,
    header: crate::presentation::widgets::WorkspaceHeader,
) -> View {
    let advanced = matches!(route, Route::SettingsSection { .. });
    contacts_panel_with_header(scope, context, advanced, header)
}

pub fn contacts_panel(scope: &Scope, context: Rc<InksonContext>, advanced: bool) -> View {
    contacts_panel_with_header(scope, context, advanced, Rc::new(|_| empty()))
}

pub(super) fn live_contact_view(
    load: Cage<ContactPanelLoad>,
    contacts: Cage<Vec<ContactView>>,
    render: impl Fn(&Scope, ContactPanelLoad, Vec<ContactView>) -> View + 'static,
) -> View {
    let render = Rc::new(render);
    reactive(load, move |_, result| {
        let render = render.clone();
        // The authenticated inbox refresh owns the live projection. Equal
        // refreshes must not remount the Contact form or discard its draft.
        crate::presentation::widgets::reactive_distinct(contacts, move |scope, rows| {
            render(scope, result.clone(), rows)
        })
    })
}

pub(super) fn contact_status(
    scope: &Scope,
    context: &InksonContext,
    in_detail: bool,
    content: View,
) -> View {
    if !in_detail {
        return content;
    }
    let navigation = context.workspace_navigation.clone();
    let hidden = scope.bond(move || navigation.pane_visible(false));
    Box::new(
        glory::ui::view()
            .class(scope.bond(move || {
                if hidden.get() {
                    "contact-status-hidden"
                } else {
                    "contact-status"
                }
                .to_owned()
            }))
            .semantics(scope.bond(move || {
                Some(Box::new(glory::render::Semantics {
                    hidden: hidden.get(),
                    ..Default::default()
                }))
            }))
            .fill(content),
    )
}
