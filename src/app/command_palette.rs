use super::*;

// Keep routine navigation here; setup, recovery and moderation stay in their
// owning flows. Settings shortcuts form a separate group below the workspaces.
pub(super) fn palette_destinations() -> Vec<(&'static str, &'static str, &'static str, Route)> {
    vec![
        (
            "destinations",
            "route.dashboard",
            "home overview recent activity",
            Route::Dashboard,
        ),
        (
            "destinations",
            "nav.realms",
            "realms workspaces projects",
            Route::RealmsManage,
        ),
        (
            "destinations",
            "nav.private_chats",
            "private chats direct messages conversations",
            Route::PrivateChats,
        ),
        (
            "destinations",
            "route.contacts",
            "contacts people",
            Route::Contacts,
        ),
        (
            "destinations",
            "settings.section.agents",
            "agents bots",
            Route::SettingsSection {
                section: "agents".into(),
                filter: String::new(),
            },
        ),
        (
            "destinations",
            "search.title",
            "search messages across realms",
            Route::Search,
        ),
        (
            "settings",
            "route.settings",
            "settings account encryption push server",
            Route::Settings,
        ),
        (
            "settings",
            "route.settings.theme",
            "appearance theme light dark system locale language",
            Route::SettingsSection {
                section: "theme".into(),
                filter: String::new(),
            },
        ),
    ]
}

pub(super) fn palette_filter(query: &str, haystack: &str) -> bool {
    let haystack = haystack.to_lowercase();
    query
        .trim()
        .to_lowercase()
        .split_whitespace()
        .all(|token| haystack.contains(token))
}

pub(super) fn close_palette(ui: &super::shell_state::ShellState) {
    ui.search_open.revise(|value| *value = false);
    ui.search_query.revise(String::clear);
}

pub(super) fn search_trigger(
    scope: &glory::Scope,
    context: &crate::presentation::InksonContext,
    ui: std::rc::Rc<super::shell_state::ShellState>,
) -> crate::presentation::View {
    let label = context.translated(scope, "sidebar.search");
    Box::new(
        sapid::button()
            .unstyled()
            .class("rail-link command-palette-trigger")
            .name(label)
            .fill((
                crate::components::icons::rail_icon("search"),
                glory::ui::text().class("rail-label").content(label),
            ))
            .on_press(move || {
                if ui.search_open.get_untracked() {
                    close_palette(&ui);
                } else {
                    ui.search_open.revise(|value| *value = true);
                }
            }),
    )
}

pub(super) fn command_palette(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    ui: std::rc::Rc<super::shell_state::ShellState>,
) -> crate::presentation::View {
    let snapshot = scope.bond({
        let context = context.clone();
        let ui = ui.clone();
        move || {
            if !ui.search_open.get() {
                let results = sapid::CommandResults {
                    actions: Vec::new(),
                    groups: Vec::new(),
                };
                return (
                    sapid::CommandResponse {
                        query: String::new(),
                        results,
                    },
                    std::collections::BTreeMap::new(),
                );
            }
            let query = ui.search_query.get();
            let _ = context.locale.get();
            let _ = context.state_revision.get();
            let mut actions = Vec::new();
            let mut targets = std::collections::BTreeMap::new();
            let navigation = super::sidebar::navigation_model(&context, &context.route.get(), "");
            for (index, row) in navigation
                .manage_realm_rows
                .into_iter()
                .enumerate()
                .filter(|(_, row)| {
                    palette_filter(
                        &query,
                        &format!("{} {} {}", row.display_name, row.title, row.realm_id),
                    )
                })
                .take(10)
            {
                let key = format!("realm-{index}");
                actions.push(
                    sapid::command_action(
                        key.clone(),
                        row.display_name.chars().take(64).collect::<String>(),
                    )
                    .group("realms"),
                );
                targets.insert(
                    key,
                    Route::Realm {
                        realm_id: row.realm_id,
                    },
                );
            }
            for (index, (group, key, keywords, route)) in
                palette_destinations().into_iter().enumerate()
            {
                let label = context.tr(key);
                if !palette_filter(&query, &format!("{label} {keywords}")) {
                    continue;
                }
                let key = format!("destination-{index}");
                actions.push(sapid::command_action(key.clone(), label).group(group));
                targets.insert(key, route);
            }
            let results = sapid::CommandResults {
                actions,
                groups: vec![
                    sapid::command_group("destinations", context.tr("command_palette.jump_to")),
                    sapid::command_group("realms", context.tr("command_palette.realms")),
                    sapid::command_group("settings", context.tr("nav.settings")),
                ],
            };
            (sapid::CommandResponse { query, results }, targets)
        }
    });
    let results = scope.bond(move || snapshot.get().0);
    let opened = ui.clone();
    let searched = ui.clone();
    Box::new(
        sapid::command("global-command-palette")
            .unstyled()
            .class("command-palette")
            .label(context.translated(scope, "command_palette.title"))
            .open(ui.search_open)
            .search(ui.search_query)
            .results(results)
            .on_open_change(move |open| {
                if open {
                    opened.search_open.revise(|value| *value = true);
                } else {
                    close_palette(&opened);
                }
            })
            .on_search_change(move |query| searched.search_query.revise(|value| *value = query))
            .on_action(move |key| {
                if let Some(route) = snapshot.get_untracked().1.get(&key).cloned() {
                    if let Route::Realm { realm_id } = &route {
                        context
                            .selected_realm_id
                            .revise(|value| *value = realm_id.clone());
                    }
                    close_palette(&ui);
                    context.navigate(route);
                }
            }),
    )
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod keyboard_tests;
