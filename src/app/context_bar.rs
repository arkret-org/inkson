use std::rc::Rc;

use glory::prelude::*;
use glory::render::EventKind;

use super::session_shell::block;
use super::*;
use crate::presentation::widgets::*;
use crate::presentation::{InksonContext, View};

pub(super) fn context_bar(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
    route: Route,
    board_ready: bool,
    menu: Cage<bool>,
) -> View {
    let account = principal_id_owned(context.principal_id.get());
    let (allows, current) = context.state_store.read(|store| {
        (
            store.realm_allows_spaces(&realm_id),
            resolve_realm_surface(&route, store, &account, Some(&realm_id)),
        )
    });
    let members = matches!(route, Route::RealmMembers { .. });
    let links = {
        let context = context.clone();
        let realm_id = realm_id.clone();
        let account = account.clone();
        move || {
            let mut children = Vec::<View>::new();
            let class = |active: bool| if active { "primary" } else { "secondary" };
            let make_link = |target: Route,
                             label: String,
                             icon: &str,
                             active: bool,
                             surface: Option<RealmSurface>|
             -> View {
                let context = context.clone();
                let realm_id = realm_id.clone();
                let account = account.clone();
                Box::new(
                    internal_link()
                        .target(target.to_string())
                        .class(class(active))
                        .name(label.clone())
                        .fill(vec![crate::components::ui_icon(icon), plain(label)])
                        .on(EventKind::Activate, move |_| {
                            if let Some(surface) = surface {
                                context.state_store.write(|store| {
                                    persist_realm_surface_preference(
                                        store, &account, &realm_id, surface,
                                    )
                                });
                            }
                            menu.revise(|value| *value = false);
                            context.navigate(target.clone());
                        }),
                )
            };
            for surface in RealmSurface::top_nav().into_iter().filter(|_| allows) {
                if surface.is_available(board_ready) {
                    children.push(make_link(
                        surface.route(realm_id.clone()),
                        context.tr(surface.short_label_key()),
                        surface.icon_name(),
                        current == Some(surface),
                        Some(surface),
                    ));
                } else {
                    children.push(Box::new(
                        sapid::button()
                            .unstyled()
                            .class(class(false))
                            .enabled(false)
                            .label(context.tr(surface.short_label_key()))
                            .left_section(crate::components::ui_icon(surface.icon_name())),
                    ));
                }
            }
            children.push(make_link(
                Route::RealmMembers {
                    realm_id: realm_id.clone(),
                },
                context.tr("realm_admin.members"),
                "users",
                members,
                None,
            ));
            children.push(make_link(
                Route::RealmAdmin {
                    realm_id: realm_id.clone(),
                },
                context.tr("nav.settings"),
                "settings",
                current.is_none() && !members,
                None,
            ));
            children
        }
    };
    let normal = block("actions realm-nav-inline", links());
    let mut choices = RealmSurface::top_nav()
        .into_iter()
        .filter(|_| allows)
        .map(|surface| {
            (
                surface.route(realm_id.clone()),
                context.tr(surface.short_label_key()),
                surface.is_available(board_ready),
                Some(surface),
            )
        })
        .collect::<Vec<_>>();
    choices.push((
        Route::RealmMembers {
            realm_id: realm_id.clone(),
        },
        context.tr("realm_admin.members"),
        true,
        None,
    ));
    choices.push((
        Route::RealmAdmin {
            realm_id: realm_id.clone(),
        },
        context.tr("nav.settings"),
        true,
        None,
    ));
    let selected = match current {
        Some(surface) => surface.route(realm_id.clone()),
        None if members => Route::RealmMembers {
            realm_id: realm_id.clone(),
        },
        None => Route::RealmAdmin {
            realm_id: realm_id.clone(),
        },
    };
    let compact = sapid::select(format!("realm-view-{}", scope.id().slot()))
        .unstyled()
        .class("select")
        .class("realm-view-select")
        .name(context.translated(scope, "app.switch_view"))
        .placeholder(context.tr("app.switch_view"))
        .value(
            choices
                .iter()
                .position(|(route, ..)| *route == selected)
                .map(|index| format!("view-{index}")),
        )
        .open(menu)
        .on_open_change(move |open| menu.revise(|value| *value = open))
        .options(
            choices
                .iter()
                .enumerate()
                .map(|(index, (_, label, enabled, _))| {
                    sapid::select_option(format!("view-{index}"), label.clone()).disabled(!enabled)
                }),
        )
        .on_value_change(move |next| {
            if let Some((target, _, _, surface)) = next
                .and_then(|key| {
                    key.strip_prefix("view-")
                        .and_then(|index| index.parse::<usize>().ok())
                })
                .and_then(|index| choices.get(index))
                .filter(|(_, _, enabled, _)| *enabled)
            {
                if let Some(surface) = surface {
                    context.state_store.write(|store| {
                        persist_realm_surface_preference(store, &account, &realm_id, *surface)
                    });
                }
                menu.revise(|value| *value = false);
                context.navigate(target.clone());
            }
        });
    block(
        "realm-context-bar",
        vec![
            normal,
            block("realm-view-select-host", vec![Box::new(compact)]),
        ],
    )
}
