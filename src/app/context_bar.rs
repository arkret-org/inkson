use std::rc::Rc;

use glory::prelude::*;

use crate::presentation::realm_navigation::{RealmContents, displayed_contents};
use crate::presentation::widgets::*;
use crate::presentation::{InksonContext, View};
use crate::routes::Route;

#[derive(Clone, PartialEq, Eq)]
struct Destination {
    id: String,
    title: String,
    icon: &'static str,
    route: Route,
}

fn destinations(realm: &str, contents: RealmContents) -> Vec<Destination> {
    contents
        .boards
        .into_iter()
        .map(|entry| Destination {
            route: Route::KanbanBoard {
                realm_id: realm.into(),
                board_id: entry.id.clone(),
            },
            id: entry.id,
            title: entry.title,
            icon: "board",
        })
        .chain(contents.chats.into_iter().map(|entry| Destination {
            route: Route::ChatThread {
                realm_id: realm.into(),
                strand_id: entry.id.clone(),
            },
            id: entry.id,
            title: entry.title,
            icon: "message",
        }))
        .collect()
}

pub(super) fn context_bar(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
    _route: Route,
    _board_ready: bool,
    menu: Cage<bool>,
) -> View {
    let identity = scope.bond({
        let context = context.clone();
        move || {
            (
                context.session_generation.get(),
                context
                    .active_account
                    .get()
                    .map(|account| (account.authority, account.device_id, account.profile_id)),
                context.base_url.get(),
            )
        }
    });
    reactive_distinct(identity, move |scope, _| {
        menu.revise(|open| *open = false);
        if !context
            .state_store
            .read(|store| store.realm_allows_spaces(&realm_id))
        {
            return empty();
        }
        let inventory = context
            .realm_navigation
            .contents(context.clone(), realm_id.clone());
        let app = context.clone();
        let realm = realm_id.clone();
        let model = scope.bond(move || {
            app.state_revision.get();
            app.locale.get();
            let result = inventory.and_then(|state| state.data.try_get().ok().flatten());
            let failed = result.as_ref().is_some_and(|result| result.is_err());
            let loading = result.is_none() && app.active_account.get().is_some();
            let contents = result
                .and_then(|result| result.ok())
                .map(|contents| displayed_contents(&app, &realm, contents))
                .unwrap_or_default();
            let choices = destinations(&realm, contents);
            let route = app.route.get();
            let board_route = matches!(
                route,
                Route::Realm { .. }
                    | Route::Kanban
                    | Route::KanbanRealm { .. }
                    | Route::KanbanBoard { .. }
                    | Route::KanbanTask { .. }
                    | Route::KanbanBoardTask { .. }
            );
            let root_board = matches!(
                route,
                Route::Realm { .. } | Route::Kanban | Route::KanbanRealm { .. }
            );
            let pending = root_board
                .then(|| {
                    app.state_store
                        .read(|store| crate::views::kanban::pending_board_title(store, &realm))
                })
                .flatten();
            let selected = match &route {
                Route::KanbanBoard { board_id, .. } | Route::KanbanBoardTask { board_id, .. } => {
                    Some(board_id.clone())
                }
                Route::ChatThread { strand_id, .. } => Some(strand_id.clone()),
                Route::Chat { .. } => app.state_store.read(|store| {
                    store
                        .load()
                        .realm_tree_projections
                        .get(&realm)
                        .and_then(|value| value.get("default_strand_id"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                }),
                _ if board_route && pending.is_none() => choices
                    .iter()
                    .find(|item| item.icon == "board")
                    .map(|item| item.id.clone()),
                _ => None,
            };
            let current = selected
                .as_ref()
                .and_then(|id| choices.iter().find(|item| item.id == *id));
            let title = pending
                .or_else(|| current.map(|item| item.title.clone()))
                .unwrap_or_else(|| {
                    app.tr(if loading {
                        "common.loading"
                    } else {
                        "realm.navigation.choose_content"
                    })
                });
            let icon = current.map(|item| item.icon).or_else(|| {
                if board_route {
                    Some("board")
                } else if matches!(route, Route::Chat { .. } | Route::ChatThread { .. }) {
                    Some("message")
                } else {
                    None
                }
            });
            (choices, selected, title, icon, failed, loading)
        });
        let app = context.clone();
        let realm = realm_id.clone();
        // Sapid allows 256 entries per menu level. Reserve two for paging so
        // large Realm catalogs remain complete without nested menus.
        const PAGE_SIZE: usize = 254;
        let page = scope.cage(0usize);
        reactive_distinct(
            scope.bond(move || (model.get(), page.get())),
            move |scope, ((choices, selected, title, icon, failed, loading), requested_page)| {
                let mut trigger = Vec::new();
                if let Some(icon) = icon {
                    trigger.push(crate::components::ui_icon(icon));
                }
                trigger.push(Box::new(
                    glory::ui::text()
                        .class("realm-content-selected-name")
                        .content(title),
                ) as View);
                trigger.push(crate::components::icons::ui_icon_with_class(
                    "chevron-down",
                    "ui-icon realm-content-chevron",
                ));
                if choices.is_empty() && !failed {
                    return stack(
                        "realm-context-bar realm-content-switcher",
                        vec![Box::new(
                            sapid::button()
                                .unstyled()
                                .class("realm-content-placeholder")
                                .name(app.translated(scope, "realm.navigation.switch_content"))
                                .enabled(false)
                                .fill(trigger),
                        )],
                    );
                }
                let mut placement =
                    sapid::AnchorPlacement::new(sapid::AnchorSide::Bottom, sapid::AnchorAlign::End)
                        .gap(4.0);
                placement.match_width = true;
                let last_page = choices.len().saturating_sub(1) / PAGE_SIZE;
                let page_index = requested_page.min(last_page);
                let selected_page = choices
                    .iter()
                    .position(|item| Some(&item.id) == selected.as_ref())
                    .unwrap_or(0)
                    / PAGE_SIZE;
                let mut switcher =
                    sapid::dropdown_menu(format!("realm-content-{}", scope.id().slot()))
                        .unstyled()
                        .class("realm-content-menu")
                        .label(app.translated(scope, "realm.navigation.switch_content"))
                        .width(260.0)
                        .position(placement)
                        .enabled(!loading && (!choices.is_empty() || failed))
                        .open(menu)
                        .on_open_change(move |open| {
                            if open {
                                page.revise(|value| *value = selected_page);
                            }
                            menu.revise(|value| *value = open);
                        })
                        .trigger_content(glory::ui::group().fill(trigger));
                let generation = app.session_generation.get_untracked();
                let account = app.active_account.get_untracked();
                for (index, choice) in choices
                    .into_iter()
                    .skip(page_index * PAGE_SIZE)
                    .take(PAGE_SIZE)
                    .enumerate()
                {
                    let active = selected.as_ref() == Some(&choice.id);
                    let mut item =
                        sapid::menu_item(format!("content-{}", page_index * PAGE_SIZE + index))
                            .class(if active {
                                "realm-content-option is-active"
                            } else {
                                "realm-content-option"
                            })
                            .label(choice.title)
                            .left_section(crate::components::ui_icon(choice.icon));
                    if active {
                        item = item.right_section(crate::components::ui_icon("check"));
                    }
                    let nav = app.clone();
                    let realm = realm.clone();
                    let account = account.clone();
                    switcher = switcher.item(item.on_activate(move || {
                        if !nav.session_matches(generation, &account)
                            || nav
                                .state_store
                                .read(|store| store.account_scope_read_denied(&realm))
                        {
                            return;
                        }
                        menu.revise(|open| *open = false);
                        nav.selected_realm_id
                            .revise(|selected| *selected = realm.clone());
                        nav.navigate(choice.route.clone());
                    }));
                }
                if page_index > 0 {
                    switcher = switcher.item(
                        sapid::menu_item("previous-page")
                            .class("realm-content-option")
                            .label(app.translated(scope, "realm.navigation.previous_page"))
                            .close_on_select(false)
                            .on_activate(move || page.revise(|value| *value = page_index - 1)),
                    );
                }
                if page_index < last_page {
                    switcher = switcher.item(
                        sapid::menu_item("next-page")
                            .class("realm-content-option")
                            .label(app.translated(scope, "realm.navigation.next_page"))
                            .close_on_select(false)
                            .on_activate(move || page.revise(|value| *value = page_index + 1)),
                    );
                }
                if failed && let Some(state) = inventory {
                    switcher = switcher.item(
                        sapid::menu_item("retry")
                            .class("realm-content-option")
                            .label(app.translated(scope, "common.retry"))
                            .on_activate(move || {
                                state.refresh.revise(|value| *value = value.wrapping_add(1))
                            }),
                    );
                }
                stack(
                    "realm-context-bar realm-content-switcher",
                    vec![Box::new(switcher)],
                )
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presentation::realm_navigation::NavigationEntry;

    #[test]
    fn destinations_keep_boards_before_chats_with_distinct_routes_and_icons() {
        let rows = destinations(
            "realm",
            RealmContents {
                chat_current: Default::default(),
                boards: vec![NavigationEntry {
                    id: "board".into(),
                    title: "Board one".into(),
                }],
                chats: vec![NavigationEntry {
                    id: "chat".into(),
                    title: "Discussion".into(),
                }],
            },
        );
        assert_eq!(
            rows.iter().map(|item| item.icon).collect::<Vec<_>>(),
            ["board", "message"]
        );
        assert!(
            matches!(&rows[0].route, Route::KanbanBoard { realm_id, board_id } if realm_id == "realm" && board_id == "board")
        );
        assert!(
            matches!(&rows[1].route, Route::ChatThread { realm_id, strand_id } if realm_id == "realm" && strand_id == "chat")
        );
    }
}
