use std::rc::Rc;

use glory::prelude::*;
use glory::render::EventKind;

use super::session_shell::{block, icon_action};
use crate::presentation::widgets::*;
use crate::presentation::{InksonContext, View};
use crate::routes::Route;

pub(crate) fn notifications_drawer(
    _scope: &Scope,
    context: Rc<InksonContext>,
    open: Cage<bool>,
) -> View {
    #[cfg(target_arch = "wasm32")]
    dismiss_on_outside_click(_scope, open);
    reactive(open, move |scope, visible| {
        if !visible {
            return empty();
        }
        let settings_context = context.clone();
        let settings_route = Route::SettingsSection {
            section: "notifications".into(),
            filter: String::new(),
        };
        let settings = Box::new(
            internal_link()
                .target(settings_route.to_string())
                .class("btn icon sm ghost")
                .name(context.translated(scope, "notifications.tooltip.settings"))
                .fill(crate::components::ui_icon("settings"))
                .on(EventKind::Activate, move |_| {
                    open.revise(|value| *value = false);
                    settings_context.navigate(settings_route.clone());
                }),
        ) as View;
        let header = block(
            "notifications-drawer-header",
            vec![
                block(
                    "notifications-drawer-title",
                    vec![
                        crate::components::ui_icon("bell"),
                        plain(context.translated(scope, "nav.notifications")),
                    ],
                ),
                block(
                    "notifications-drawer-actions",
                    vec![
                        settings,
                        icon_action(
                            "btn icon",
                            context.translated(scope, "common.close"),
                            "x",
                            move || open.revise(|value| *value = false),
                        ),
                    ],
                ),
            ],
        );
        let panel = Box::new(
            view()
                .role(glory::render::Role::Section)
                .class("notifications-drawer-panel")
                .name(context.translated(scope, "nav.notifications"))
                .on(EventKind::Keyboard, move |event| {
                    if matches!(
                        event,
                        glory::render::Event::Keyboard {
                            command: glory::render::KeyboardCommand::Dismiss,
                            ..
                        }
                    ) {
                        open.revise(|value| *value = false);
                    }
                })
                .fill(vec![
                    header,
                    crate::views::notifications::page(scope, context.clone(), Route::Notifications),
                ]),
        ) as View;
        block("notifications-drawer-layer", vec![panel])
    })
}

#[cfg(target_arch = "wasm32")]
fn dismiss_on_outside_click(scope: &Scope, open: Cage<bool>) {
    use wasm_bindgen::JsCast;
    use wasm_bindgen::closure::Closure;

    let Some(window) = web_sys::window() else {
        return;
    };
    let click = Closure::<dyn FnMut(web_sys::Event)>::new(move |event: web_sys::Event| {
        if !open.get_untracked() {
            return;
        }
        let inside = event.composed_path().iter().any(|target| {
            target.dyn_ref::<web_sys::Element>().is_some_and(|element| {
                element
                    .matches(".notifications-drawer-panel, .rail-notifications")
                    .unwrap_or(false)
            })
        });
        if !inside {
            open.revise(|value| *value = false);
        }
    });
    if let Err(error) = window.add_event_listener_with_callback_and_bool(
        "click",
        click.as_ref().unchecked_ref(),
        true,
    ) {
        tracing::warn!(
            ?error,
            "could not observe clicks outside the notifications drawer"
        );
        return;
    }
    if let Err(error) = scope.on_cleanup(move || {
        let _ = window.remove_event_listener_with_callback_and_bool(
            "click",
            click.as_ref().unchecked_ref(),
            true,
        );
    }) {
        scope.report_error(error);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
