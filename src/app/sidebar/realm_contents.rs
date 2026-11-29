use super::*;
use crate::presentation::realm_navigation::displayed_contents;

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
            (value, app.route.get())
        }
    });
    reactive_distinct(source, move |scope, (value, route)| {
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
        for (board, entry) in contents
            .boards
            .into_iter()
            .map(|entry| (true, entry))
            .chain(contents.chats.into_iter().map(|entry| (false, entry)))
        {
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
            let active = match &route {
                Route::KanbanBoard { board_id, .. } | Route::KanbanBoardTask { board_id, .. } => {
                    board && *board_id == entry.id
                }
                Route::ChatThread { strand_id, .. } => !board && *strand_id == entry.id,
                _ => false,
            };
            let nav = app.clone();
            let selected_realm = realm.clone();
            links.push(Box::new(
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
                                .content(entry.title),
                        ),
                    ])
                    .on(glory::render::EventKind::Activate, move |_| {
                        nav.selected_realm_id
                            .revise(|selected| *selected = selected_realm.clone());
                        nav.navigate(target.clone());
                    }),
            ) as View);
        }
        block("sidebar-realm-contents", links)
    })
}
