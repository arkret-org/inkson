use super::*;
use crate::account_data::NavigationKind;
use crate::presentation::NavigationPanel;
use crate::presentation::realm_navigation::{NavigationEntry, displayed_contents, move_navigation};

pub(super) fn contents(scope: &Scope, app: Rc<InksonContext>, realm: String) -> View {
    let Some(state) = app.realm_navigation.contents(app.clone(), realm.clone()) else {
        return empty();
    };
    let source = scope.bond({
        let app = app.clone();
        let realm = realm.clone();
        move || {
            app.state_revision.get();
            let value =
                state.data.try_get().ok().flatten().map(|result| {
                    result.map(|contents| displayed_contents(&app, &realm, contents))
                });
            let route = app.route.get();
            let active = match &route {
                Route::Chat { realm_id, .. } if *realm_id == realm => app
                    .state_store
                    .read(|store| store.realm_default_strand_id(&realm))
                    .map(|id| (NavigationKind::Chats, id.to_string())),
                Route::ChatThread {
                    realm_id,
                    strand_id,
                } if *realm_id == realm => Some((NavigationKind::Chats, strand_id.clone())),
                Route::KanbanBoard { realm_id, board_id }
                | Route::KanbanBoardTask {
                    realm_id, board_id, ..
                } if *realm_id == realm => Some((NavigationKind::Boards, board_id.clone())),
                _ => None,
            };
            (value, active)
        }
    });
    reactive_distinct(source, move |scope, (value, selected)| {
        let Some(value) = value else { return empty() };
        let contents = match value {
            Ok(contents) => contents,
            Err(_) => {
                return Box::new(
                    sapid::button()
                        .unstyled()
                        .class("sidebar-realm-retry")
                        .label(app.translated(scope, "common.retry"))
                        .on_press(move || {
                            state
                                .refresh
                                .revise(|revision| *revision = revision.wrapping_add(1))
                        }),
                );
            }
        };
        let mut links = Vec::new();
        for (kind, entries) in [
            (NavigationKind::Boards, contents.boards),
            (NavigationKind::Chats, contents.chats),
        ] {
            let entries = Rc::new(entries);
            let board = kind == NavigationKind::Boards;
            for (index, entry) in entries.iter().enumerate() {
                let target = if board {
                    Route::KanbanBoard {
                        realm_id: realm.clone(),
                        board_id: entry.id.clone(),
                    }
                } else {
                    Route::ChatThread {
                        realm_id: realm.clone(),
                        strand_id: entry.id.clone(),
                    }
                };
                let active = selected
                    .as_ref()
                    .is_some_and(|(selected_kind, id)| *selected_kind == kind && *id == entry.id);
                let nav = app.clone();
                let selected_realm = realm.clone();
                let menu = content_menu(
                    scope,
                    app.clone(),
                    target.clone(),
                    realm.clone(),
                    kind,
                    entries.clone(),
                    index,
                );
                let link = Box::new(
                    internal_link()
                        .class(format!(
                            "sidebar-realm-content {}{}",
                            if board {
                                "sidebar-board-link"
                            } else {
                                "sidebar-chat-link"
                            },
                            if active { " is-active" } else { "" }
                        ))
                        .target(target.to_string())
                        .name(entry.title.clone())
                        .fill(vec![
                            crate::components::ui_icon(if board { "board" } else { "message" }),
                            Box::new(
                                glory::ui::text()
                                    .class("sidebar-realm-content-name")
                                    .content(entry.title.clone()),
                            ),
                        ])
                        .on(glory::render::EventKind::Activate, move |_| {
                            nav.selected_realm_id
                                .revise(|selected| *selected = selected_realm.clone());
                            nav.navigate(target.clone());
                        }),
                ) as View;
                links.push(block("sidebar-content-row", vec![link, menu]));
            }
        }
        block("sidebar-realm-contents", links)
    })
}

fn content_menu(
    scope: &Scope,
    app: Rc<InksonContext>,
    target: Route,
    realm: String,
    kind: NavigationKind,
    entries: Rc<Vec<NavigationEntry>>,
    index: usize,
) -> View {
    let entry = &entries[index];
    let title = entry.title.clone();
    let (action, panel) = match kind {
        NavigationKind::Boards => ("kanban.archive.open", NavigationPanel::BoardArchive),
        NavigationKind::Chats => ("chat.settings_header", NavigationPanel::ChatSettings),
    };
    let nav = app.clone();
    let mut menu = sapid::dropdown_menu(format!("content-{}-{kind:?}-{index}", scope.id().slot()))
        .unstyled()
        .class("board-action-menu sidebar-content-menu")
        .label(
            app.translated_args(scope, "realm.content_actions", move || {
                vec![("title", title.clone())]
            }),
        )
        .trigger_content(crate::components::ui_icon("more-horizontal"))
        .width(208.0)
        .position(
            sapid::AnchorPlacement::new(sapid::AnchorSide::Bottom, sapid::AnchorAlign::End)
                .gap(4.0),
        )
        .item(
            sapid::menu_item("details")
                .class("board-menu-item")
                .label(app.translated(scope, action))
                .on_activate(move || nav.navigate_to_panel(target.clone(), panel)),
        );
    for (key, neighbor, after) in [
        ("realm.move_up_personal", index.checked_sub(1), false),
        (
            "realm.move_down_personal",
            (index + 1 < entries.len()).then_some(index + 1),
            true,
        ),
    ] {
        let Some(neighbor) = neighbor else { continue };
        let app = app.clone();
        let entries = entries.clone();
        let realm = realm.clone();
        menu = menu.item(
            sapid::menu_item(if after { "down" } else { "up" })
                .class("board-menu-item")
                .label(app.translated(scope, key))
                .on_activate(move || {
                    move_navigation(
                        app.clone(),
                        &realm,
                        kind,
                        entries.as_ref().clone(),
                        &entries[index].id,
                        &entries[neighbor].id,
                        after,
                    )
                }),
        );
    }
    Box::new(menu)
}
