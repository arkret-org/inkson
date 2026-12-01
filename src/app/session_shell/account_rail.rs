use glory::render::{
    AnchorAlign, AnchorPlacement, AnchorSide, Current, FocusMode, Layer, LayerPlacement, PopupKind,
    SemanticId, Semantics,
};

use super::*;

pub(in crate::app) fn account_rail_link(
    context: Rc<InksonContext>,
    ui: Rc<ShellState>,
    inbox: Bond<crate::navigation_notifications::NavigationNotifications>,
) -> View {
    Box::new(glory::ui::widget(move |scope| {
        let context = context.clone();
        let ui = ui.clone();
        let avatar_source = scope.bond({
            let context = context.clone();
            move || {
                (
                    crate::app::principal_id_owned(context.principal_id.get()),
                    context.account_avatar_display(),
                )
            }
        });
        let avatar = reactive_distinct(avatar_source, {
            let context = context.clone();
            move |scope, (principal, blob)| {
                account_page_avatar(
                    scope,
                    context.clone(),
                    principal,
                    blob,
                    context.tr("route.account"),
                    "avatar-img rail-account-avatar",
                )
            }
        });
        let online = scope.bond({
            let context = context.clone();
            move || !context.token.get().is_empty()
        });
        let badge = scope.bond({
            let context = context.clone();
            move || {
                inbox.get().badge(
                    "settings",
                    crate::navigation_notifications::settings_actions(&context).len(),
                )
            }
        });
        let route = context.route;
        let active = scope.bond(move || {
            let route = route.get();
            matches!(
                route,
                Route::Account | Route::AccountInviteLocator | Route::Settings
            ) || (route.settings_section().is_some()
                && !super::super::sidebar::is_agents_route(&route))
        });
        let open = scope.cage(false);
        let mobile = context.workspace_navigation.layout.mobile();
        scope.effect(move || {
            route.get();
            open.revise(|value| *value = false);
        });
        let return_to = context.workspace_navigation.account_return;
        let resize_context = context.clone();
        scope.effect(move || {
            if mobile.get() && open.get_untracked() {
                open.revise(|value| *value = false);
                resize_context.navigate(Route::Account);
            }
        });
        let label = context.translated(scope, "route.account");
        let name = scope.bond({
            let context = context.clone();
            move || match badge.get().as_str() {
                "" => label.get(),
                "•" => format!("{} · {}", label.get(), context.tr("attention.unread")),
                count => format!(
                    "{} · {} {}",
                    label.get(),
                    count,
                    context.tr("attention.actions")
                ),
            }
        });
        let class = scope.bond(move || {
            if active.get() || open.get() {
                "rail-link rail-account is-active".to_owned()
            } else {
                "rail-link rail-account".to_owned()
            }
        });
        let children = group().fill((
            avatar,
            crate::components::icons::ui_icon_with_class(
                "user",
                "ui-icon rail-account-mobile-icon",
            ),
            text().class("rail-label").content(label),
            reactive(online, |_, online| {
                if online {
                    Box::new(text().class("dot-online").content("")) as View
                } else {
                    empty()
                }
            }),
            reactive_distinct(badge, |_, value| {
                if value.is_empty() {
                    empty()
                } else {
                    Box::new(text().class("rail-notification-badge").content(value)) as View
                }
            }),
        ));
        let remember = move || {
            let current = route.get_untracked();
            if !matches!(current, Route::Account | Route::AccountInviteLocator) {
                return_to.revise(|value| *value = current);
            }
        };
        let trigger_id = SemanticId::new("account-menu-trigger")?;
        let panel_id = SemanticId::new("account-menu")?;
        let trigger_meta = trigger_id.clone();
        let panel_meta = panel_id.clone();
        let nav = context.clone();
        let trigger = glory::ui::button()
            .class(class)
            .name(name)
            .fill(children)
            .semantics(scope.bond(move || {
                Some(Box::new(Semantics {
                    id: Some(trigger_meta.clone()),
                    popup: (!mobile.get()).then_some(PopupKind::Dialog),
                    expanded: (!mobile.get()).then(|| open.get()),
                    controls: (!mobile.get()).then(|| panel_meta.clone()),
                    current: (route.get() == Route::Account).then_some(Current::Page),
                    ..Default::default()
                }))
            }))
            .on(EventKind::Activate, move |_| {
                remember();
                if mobile.get_untracked() {
                    if route.get_untracked() != Route::Account {
                        nav.navigate(Route::Account);
                    }
                } else if route.get_untracked() == Route::Account {
                    nav.replace_route(return_to.get_untracked());
                } else {
                    open.revise(|value| *value = !*value);
                }
            });
        let panel = view()
            .class("account-menu")
            .name(label)
            .role(Role::Dialog)
            .focus(FocusMode::Programmatic)
            .semantics(scope.bond(move || {
                Some(Box::new(Semantics {
                    id: Some(panel_id.clone()),
                    hidden: !open.get(),
                    layer: Some(Layer {
                        modal: false,
                        placement: LayerPlacement::Anchor(
                            AnchorPlacement::new(AnchorSide::Right, AnchorAlign::End).gap(8.0),
                        ),
                        anchor: Some(trigger_id.clone()),
                        initial_focus: Some(panel_id.clone()),
                        return_focus: Some(trigger_id.clone()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }))
            }))
            .on(EventKind::Dismiss, move |_| {
                open.revise(|value| *value = false)
            })
            .fill(reactive_distinct(open, move |scope, visible| {
                if visible {
                    account_page(scope, context.clone(), ui.clone())
                } else {
                    empty()
                }
            }));
        trigger.show_in(scope)?;
        panel.show_in(scope)
    }))
}

pub(super) fn mobile_back(scope: &Scope, context: Rc<InksonContext>) -> View {
    let mobile = context.workspace_navigation.layout.mobile();
    let route = context.route;
    reactive_distinct(
        scope.bond(move || {
            if mobile.get() {
                match route.get() {
                    Route::Account => Some(false),
                    Route::AccountInviteLocator => Some(true),
                    _ => None,
                }
            } else {
                None
            }
        }),
        move |scope, child| {
            let Some(child) = child else { return empty() };
            let context = context.clone();
            icon_action(
                "btn icon account-page-back",
                context.translated(
                    scope,
                    if child {
                        "workspace.back_to_account"
                    } else {
                        "workspace.back"
                    },
                ),
                "chevron-left",
                move || {
                    context.replace_route(if child {
                        Route::Account
                    } else {
                        context.workspace_navigation.account_return.get_untracked()
                    });
                },
            )
        },
    )
}
