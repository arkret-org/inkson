//! Realm landing page, driven by the same account-scoped inventory as the sidebar.
use std::rc::Rc;

use glory::prelude::*;

use super::{RealmSurface, session_shell};
use crate::components::icons::ui_icon_with_class;
use crate::presentation::realm_navigation::{NavigationEntry, displayed_contents};
use crate::presentation::widgets::{empty, heading, paragraph, reactive_distinct, stack};
use crate::presentation::{InksonContext, View};
use crate::routes::Route;

#[derive(Clone, PartialEq)]
enum Home {
    Loading,
    Failed,
    Start,
    Chats(Vec<NavigationEntry>),
    Board,
}

pub(super) fn page(
    scope: &Scope,
    app: Rc<InksonContext>,
    realm: String,
    surface: RealmSurface,
    invite: Cage<Option<String>>,
) -> View {
    let Some(inventory) = app.realm_navigation.contents(app.clone(), realm.clone()) else {
        return empty();
    };
    let state = scope.bond({
        let app = app.clone();
        let realm = realm.clone();
        move || {
            app.state_revision.get();
            if app
                .state_store
                .read(|store| crate::views::kanban::pending_board_title(store, &realm).is_some())
            {
                return Home::Board;
            }
            inventory.data.with(|result| match result {
                None => Home::Loading,
                Some(Err(_)) => Home::Failed,
                Some(Ok(contents)) if !contents.boards.is_empty() => Home::Board,
                Some(Ok(contents)) if contents.chats.is_empty() => Home::Start,
                Some(Ok(contents)) => {
                    Home::Chats(displayed_contents(&app, &realm, contents.clone()).chats)
                }
            })
        }
    });
    reactive_distinct(state, move |scope, state| {
        let history = || {
            let Ok(realm_id) = arkret_sdk::RealmId::new(&realm) else {
                return empty();
            };
            crate::views::call::capture_history(
                scope,
                app.clone(),
                arkret_sdk::ScopeRef::Realm { realm_id },
            )
        };
        match state {
            Home::Loading => paragraph(
                "muted realm-home-loading",
                app.translated(scope, "common.loading"),
            ),
            Home::Failed => stack(
                "realm-home-failed",
                vec![
                    paragraph("muted", app.translated(scope, "realm.start.load_failed")),
                    session_shell::action(
                        "btn secondary",
                        app.translated(scope, "common.retry"),
                        move || {
                            inventory.refresh.revise(|n| *n = n.wrapping_add(1));
                        },
                    ),
                ],
            ),
            Home::Start => stack(
                "realm-home",
                vec![
                    guide(scope, app.clone(), &realm, invite),
                    stack("realm-home-history", vec![history()]),
                ],
            ),
            Home::Chats(chats) => {
                let mut rows = vec![heading(
                    1,
                    "realm-home-title",
                    app.translated(scope, "chat.chats"),
                )];
                for chat in chats {
                    rows.push(session_shell::nav(
                        app.clone(),
                        Route::ChatThread {
                            realm_id: realm.clone(),
                            strand_id: chat.id,
                        },
                        "realm-home-chat",
                        chat.title,
                        "message",
                    ));
                }
                stack(
                    "realm-home",
                    vec![
                        stack("realm-home-chats", rows),
                        stack("realm-home-history", vec![history()]),
                    ],
                )
            }
            Home::Board => stack(
                "realm-with-history",
                vec![
                    history(),
                    crate::views::kanban::page(scope, app.clone(), surface.route(realm.clone())),
                ],
            ),
        }
    })
}

fn guide(scope: &Scope, app: Rc<InksonContext>, realm: &str, invite: Cage<Option<String>>) -> View {
    let action = |key: &str, icon: &str, handler: Box<dyn FnMut()>| {
        let title = app.translated(scope, format!("realm.start.{key}"));
        let hint = app.translated(scope, format!("realm.start.{key}_hint"));
        Box::new(
            sapid::button()
                .unstyled()
                .class(format!("realm-start-action realm-start-{key}"))
                .label("")
                .name(title)
                .fill(vec![
                    ui_icon_with_class(icon, "ui-icon realm-start-icon"),
                    Box::new(text().class("realm-start-label").content(title)),
                    Box::new(text().class("realm-start-hint").content(hint)),
                    ui_icon_with_class("chevron-right", "ui-icon realm-start-next"),
                ])
                .on_press(handler),
        ) as View
    };
    let chat = app.clone();
    let board = app.clone();
    let realm_id = realm.to_owned();
    let chat_route = Route::Chat {
        realm_id: realm_id.clone(),
        message: String::new(),
    };
    let board_route = Route::KanbanRealm {
        realm_id: realm_id.clone(),
    };
    stack(
        "realm-start",
        vec![
            heading(
                1,
                "realm-home-title",
                app.translated(scope, "realm.start.title"),
            ),
            stack(
                "realm-start-actions",
                vec![
                    action(
                        "chat",
                        "message",
                        Box::new(move || chat.navigate_to_create(chat_route.clone())),
                    ),
                    action(
                        "board",
                        "board",
                        Box::new(move || board.navigate_to_create(board_route.clone())),
                    ),
                    action(
                        "invite",
                        "user-plus",
                        Box::new(move || invite.revise(|target| *target = Some(realm_id.clone()))),
                    ),
                ],
            ),
        ],
    )
}
