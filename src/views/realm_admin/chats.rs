use crate::presentation::realm_navigation::{displayed_contents, move_chat};
use crate::presentation::widgets::{empty, paragraph, reactive_distinct, stack};
use crate::presentation::{InksonContext, View};
use glory::prelude::*;
use std::rc::Rc;

pub(super) fn page(scope: &Scope, app: Rc<InksonContext>, realm: String) -> View {
    let Some(state) = app.realm_navigation.contents(app.clone(), realm.clone()) else {
        return empty();
    };
    let data = state.data;
    reactive_distinct(
        scope.bond(move || data.try_get().ok().flatten()),
        move |scope, value| {
            let Some(value) = value else {
                return paragraph("muted", app.translated(scope, "common.loading"));
            };
            let contents = match value {
                Ok(contents) => contents,
                Err(error) => {
                    let retry = state.refresh;
                    return stack(
                        "callout",
                        vec![
                            paragraph("", error),
                            Box::new(
                                sapid::button()
                                    .unstyled()
                                    .class("secondary")
                                    .label(app.translated(scope, "common.retry"))
                                    .on_press(move || {
                                        retry.revise(|value| *value = value.wrapping_add(1))
                                    }),
                            ),
                        ],
                    );
                }
            };
            if contents.chats.is_empty() {
                return paragraph("muted", app.translated(scope, "chat.no_chats"));
            }
            let entries = scope.bond({
                let app = app.clone();
                let realm = realm.clone();
                move || {
                    app.state_revision.get();
                    displayed_contents(&app, &realm, contents.clone()).chats
                }
            });
            let writer = app.clone();
            let account = app.active_account.get_untracked();
            let generation = app.session_generation.get_untracked();
            let realm = realm.clone();
            stack(
                "realm-chat-management",
                vec![
                    paragraph("muted", app.translated(scope, "chat.personal_order")),
                    crate::presentation::reorder_list::reorder_list(
                        scope,
                        entries,
                        move |moved, target, after| {
                            if !writer.session_matches(generation, &account) {
                                return;
                            }
                            move_chat(
                                &writer,
                                &realm,
                                entries.get_untracked(),
                                moved,
                                target,
                                after,
                            );
                        },
                    ),
                ],
            )
        },
    )
}
