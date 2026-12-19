//! Realm-wide membership presentation, independent of the selected Board or Chat.
use std::rc::Rc;

use glory::prelude::*;

use crate::presentation::widgets::{empty, reactive_distinct};
use crate::presentation::{InksonContext, View};
use crate::routes::Route;

fn target(scope: &Scope, context: Rc<InksonContext>) -> Bond<Option<String>> {
    scope.bond(move || {
        context.state_revision.get();
        let route = context.route.get();
        if !super::route_uses_realm_context(&route)
            || matches!(route, Route::DirectConversation { .. })
        {
            return None;
        }
        let realm =
            super::sidebar::navigation_model(&context, &route, "").active_projection_realm_id;
        (!realm.is_empty()).then_some(realm)
    })
}

pub(super) fn header_button(scope: &Scope, context: Rc<InksonContext>, open: Cage<bool>) -> View {
    reactive_distinct(target(scope, context.clone()), move |scope, realm| {
        if realm.is_none() {
            return empty();
        }
        Box::new(
            sapid::button()
                .unstyled()
                .class("btn secondary icon-button realm-members-toggle")
                .name(context.translated(scope, "realm_admin.members"))
                .label("")
                .pressed(open)
                .fill(crate::components::ui_icon("users"))
                .on_press(move || open.revise(|value| *value = !*value)),
        ) as View
    })
}

pub(super) fn drawer(scope: &Scope, context: Rc<InksonContext>, open: Cage<bool>) -> View {
    let realm = target(scope, context.clone());
    let identity = scope.bond({
        let context = context.clone();
        move || {
            (
                realm.get(),
                context.session_generation.get(),
                context
                    .active_account
                    .get()
                    .map(|account| (account.authority, account.device_id, account.profile_id)),
            )
        }
    });
    reactive_distinct(identity, move |scope, (realm, ..)| {
        open.revise(|value| *value = false);
        let Some(realm) = realm else { return empty() };
        let app = context.clone();
        let id = format!("realm-members-{}", scope.id().slot());
        #[cfg(target_arch = "wasm32")]
        let panel = sapid::drawer(id).side(sapid::DrawerSide::Right);
        // Apace supports centered dialogs but rejects side placement even while hidden.
        #[cfg(not(target_arch = "wasm32"))]
        let panel = sapid::dialog(id);
        Box::new(
            panel
                .unstyled()
                .class("realm-members-drawer")
                .show_trigger(false)
                .title(context.translated(scope, "realm_admin.members"))
                .close_label(context.translated(scope, "common.close"))
                .close_content(|| crate::components::ui_icon("x"))
                .open(open)
                .on_open_change(move |value| open.revise(|open| *open = value))
                .content(move || {
                    let context = app.clone();
                    let realm = realm.clone();
                    glory::ui::widget(move |scope| {
                        crate::views::realm_admin::compact_roster(
                            scope,
                            context.clone(),
                            realm.clone(),
                        )
                        .build(scope)
                    })
                }),
        ) as View
    })
}
