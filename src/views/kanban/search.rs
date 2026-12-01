//! Realm search uses the same admitted inventory and card presentation as the board.
use glory::render::{
    AnchorAlign, AnchorPlacement, AnchorSide, Event, EventKind, KeyboardCommand, Layer, LayerFocus,
    LayerPlacement, Role, SemanticId, Semantics,
};

use super::*;
use crate::components::ui_icon;
use crate::presentation::widgets::{internal_link, reactive_distinct};

#[derive(Clone, PartialEq)]
struct Hit {
    title: String,
    location: String,
    searchable: String,
    route: Route,
}

impl Hit {
    fn new(title: String, location: String, extra: &str, route: Route) -> Self {
        let searchable = format!("{title} {location} {extra}").to_lowercase();
        Self {
            title,
            location,
            searchable,
            route,
        }
    }
}

fn catalog(scope: &Scope, app: Rc<InksonContext>, realm: String) -> glory::Bond<Rc<Vec<Hit>>> {
    let contents = app.realm_navigation.contents(app.clone(), realm.clone());
    scope.bond(move || {
        app.state_revision.get();
        app.realm_live_epoch.get();
        app.locale.get();
        let mut hits = Vec::new();
        let Some(account) = app.active_account.get() else {
            return Rc::new(hits);
        };
        let nav = contents
            .and_then(|state| state.data.try_get().ok().flatten())
            .and_then(Result::ok)
            .map(|data| {
                crate::presentation::realm_navigation::displayed_contents(&app, &realm, data)
            })
            .unwrap_or_default();
        app.state_store.read(|store| {
            if store.active_authority().as_ref() != Some(&account.authority)
                || store.current_reset_required()
                || store.account_scope_read_denied(&realm)
            {
                return;
            }
            for chat in nav.chats {
                hits.push(Hit::new(
                    chat.title,
                    app.tr("realm_search.chat"),
                    "",
                    Route::ChatThread {
                        realm_id: realm.clone(),
                        strand_id: chat.id,
                    },
                ));
            }
            let view = store
                .current_product_view_stamp(&realm)
                .and_then(|_| store.current_product_view());
            let controller = app.kanban_state.realm_controller(&account, &realm);
            let (containers, strands) = if view.is_none() {
                controller
                    .map(|c| {
                        (
                            c.lifecycle_container_projection.get(),
                            c.lifecycle_strand_projection.get(),
                        )
                    })
                    .unwrap_or_default()
            } else {
                Default::default()
            };
            let fallback_entries;
            let entries = match &view {
                Some(current) => current.entries.as_slice(),
                None => {
                    fallback_entries = store.realm_current_state_entries(&realm);
                    &fallback_entries
                }
            };
            let ops = store.load().raw_operations;
            let current = space_container_views_from_current(entries, &realm);
            let options = overlay_local_board_space_options(
                board_space_options_from_projection(if view.is_some() {
                    &current
                } else {
                    &containers
                }),
                &ops,
                &realm,
                entries,
            );
            let device = account.device_id.to_string();
            let decrypt = mls_decrypt_ctx_if_ready(store, &realm, &account.authority, &device);
            let mut boards = nav
                .boards
                .into_iter()
                .map(|b| (b.id, b.title))
                .collect::<BTreeMap<_, _>>();
            let mut projected_boards = BTreeSet::new();
            for option in options {
                if option.state != SpaceContainerLifecycleState::Active {
                    boards.remove(option.id.as_str());
                    continue;
                }
                projected_boards.insert(option.id.to_string());
                boards.entry(option.id.to_string()).or_insert(option.title);
            }
            for (id, title) in boards {
                let board_title = kanban_title_label(&title, &id, &BTreeSet::new());
                hits.push(Hit::new(
                    board_title.clone(),
                    app.tr("realm_search.board"),
                    "",
                    kanban_board_route(&realm, &id),
                ));
                // The board page can fall back to its first board while navigation catches up.
                // A search result must always name the board that actually contains the card.
                if !projected_boards.contains(&id) {
                    continue;
                }
                let Ok(typed) = arkret_sdk::SpaceId::new(id.clone()) else {
                    continue;
                };
                let inventory = match view
                    .as_ref()
                    .map(|v| kanban_inventory_from_current(v, Some(&typed)))
                    .transpose()
                {
                    Ok(value) => value.flatten(),
                    Err(_) => continue,
                };
                let (columns, _) = presented_columns(
                    &ops,
                    &containers,
                    &strands,
                    &id,
                    &realm,
                    decrypt.as_ref(),
                    account.principal_id().as_str(),
                    entries,
                    inventory.as_ref(),
                );
                let hidden_titles = inventory
                    .as_ref()
                    .map(|i| i.pre_join_titles.clone())
                    .unwrap_or_default();
                for column in columns
                    .into_iter()
                    .filter(|c| c.state == SpaceContainerLifecycleState::Active)
                {
                    let location = format!(
                        "{} / {}",
                        board_title,
                        kanban_title_label(&column.title, &column.id, &hidden_titles)
                    );
                    for card in column
                        .cards
                        .into_iter()
                        .filter(|c| c.lifecycle == StrandLifecycleState::Active)
                    {
                        hits.push(Hit::new(
                            kanban_title_label(&card.title, &card.id, &hidden_titles),
                            location.clone(),
                            &format!("{} {}", card.description, card.labels.join(" ")),
                            kanban_card_task_route(&realm, &id, &card.id),
                        ));
                    }
                }
            }
        });
        Rc::new(hits)
    })
}

pub(crate) fn header(scope: &Scope, app: Rc<InksonContext>, realm: String) -> View {
    let query = scope.cage(String::new());
    let open = scope.cage(false);
    let global = scope.cage(false);
    let first = scope.cage(None::<Route>);
    let key = format!("realm-search-{}", scope.id().slot());
    let (Ok(anchor), Ok(panel)) = (
        SemanticId::new(key.clone()),
        SemanticId::new(format!("{key}-results")),
    ) else {
        return empty();
    };
    let submit = app.clone();
    let field = sapid::text_field()
        .unstyled()
        .class("realm-search-input")
        .name(app.translated(scope, "realm_search.title"))
        .placeholder(scope.bond({
            let app = app.clone();
            move || {
                app.locale.get();
                app.tr(if global.get() {
                    "realm_search.all_messages"
                } else {
                    "realm_search.title"
                })
            }
        }))
        .purpose(glory::render::Purpose::Search)
        .value(query)
        .on_value_change(move |q| {
            // Enter commits the field and can deliver its existing value before Submit.
            if query.get_untracked() == q {
                return;
            }
            let visible = !q.trim().is_empty();
            first.revise(|r| *r = None);
            query.revise(|v| *v = q);
            open.revise(|v| *v = visible);
        })
        .on(EventKind::FocusChanged, move |e| {
            if matches!(e, Event::FocusChanged(true)) && !query.get_untracked().trim().is_empty() {
                open.revise(|v| *v = true);
            }
        })
        .on(EventKind::Activate, move |_| {
            if !open.get_untracked() && !query.get_untracked().trim().is_empty() {
                open.revise(|v| *v = true);
            }
        })
        .on(EventKind::Keyboard, move |e| {
            if let Event::Keyboard {
                command: KeyboardCommand::Submit,
                ..
            } = e
                && open.get_untracked()
                && let Some(route) = first.get_untracked()
            {
                open.revise(|v| *v = false);
                submit.navigate(route);
            }
        });
    let field = Box::new(
        glory::ui::view()
            .class("realm-search-field")
            .semantics(Some(Box::new(Semantics {
                id: Some(anchor.clone()),
                controls: Some(panel.clone()),
                ..Default::default()
            })))
            .fill((ui_icon("search"), field)),
    );
    let results = reactive_distinct(open, {
        let app = app.clone();
        move |scope, visible| {
            if !visible {
                return empty();
            }
            let entries = catalog(scope, app.clone(), realm.clone());
            let scope_choice = scope.bond(move || (query.get(), global.get()));
            let app = app.clone();
            let realm = realm.clone();
            reactive_distinct(scope_choice, move |scope, (q, across)| {
                let words = q.to_lowercase();
                let tokens = words
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if tokens.is_empty() {
                    return empty();
                }
                let realms = if across {
                    Vec::new()
                } else {
                    vec![realm.clone()]
                };
                let messages =
                    crate::views::global_search::message_suggestions(scope, app.clone(), q, realms);
                let limit = scope.cage(30usize);
                let matches = scope.bond({
                    let app = app.clone();
                    move || {
                        let mut rows = if across {
                            Vec::new()
                        } else {
                            entries.with(|all| {
                                all.iter()
                                    .filter(|h| tokens.iter().all(|w| h.searchable.contains(w)))
                                    .cloned()
                                    .collect()
                            })
                        };
                        let (msgs, status) = messages.get();
                        rows.extend(msgs.into_iter().map(|(title, route)| {
                            Hit::new(title, app.tr("search.kind.message"), "", route)
                        }));
                        (rows, status)
                    }
                });
                scope.effect(move || {
                    let next = matches.with(|(rows, _)| rows.first().map(|h| h.route.clone()));
                    if first.get_untracked() != next {
                        first.revise(|r| *r = next);
                    }
                });
                let rows = reactive_distinct(
                    scope.bond(move || {
                        matches.with(|(hits, status)| {
                            (
                                hits.iter().take(limit.get()).cloned().collect::<Vec<_>>(),
                                hits.len(),
                                *status,
                            )
                        })
                    }),
                    {
                        let app = app.clone();
                        move |scope, (hits, total, status)| {
                            let mut rows = Vec::new();
                            for hit in hits {
                                let go = app.clone();
                                let route = hit.route;
                                rows.push(Box::new(
                                    internal_link()
                                        .class("realm-search-result")
                                        .target(route.to_string())
                                        .name(format!("{} · {}", hit.title, hit.location))
                                        .fill((
                                            card_detail_surface::inline_label(
                                                "realm-search-result-title",
                                                hit.title,
                                            ),
                                            card_detail_surface::inline_label(
                                                "realm-search-result-location",
                                                hit.location,
                                            ),
                                        ))
                                        .on(EventKind::Activate, move |_| {
                                            open.revise(|v| *v = false);
                                            go.navigate(route.clone())
                                        }),
                                ) as View);
                            }
                            if total > rows.len() {
                                rows.push(action(
                                    scope,
                                    app.clone(),
                                    "realm-search-more",
                                    "realm_search.more",
                                    "btn secondary",
                                    true,
                                    move || limit.revise(|n| *n += 30),
                                ));
                            }
                            if let Some(key) = status
                                .filter(|key| total == 0 || *key != "search.results.loading")
                                .or((total == 0).then_some("search.no_results"))
                            {
                                rows.push(paragraph(
                                    "realm-search-status muted",
                                    app.translated(scope, key),
                                ));
                            }
                            stack("realm-search-rows", rows)
                        }
                    },
                );
                stack(
                    "realm-search-body",
                    vec![
                        rows,
                        action(
                            scope,
                            app.clone(),
                            "realm-search-switch",
                            if across {
                                "realm_search.back"
                            } else {
                                "realm_search.all_messages"
                            },
                            "btn secondary",
                            true,
                            move || global.revise(|v| *v = !*v),
                        ),
                    ],
                )
            })
        }
    });
    let popup = Box::new(
        glory::ui::view()
            .class("realm-search-popup")
            .role(Role::Dialog)
            .focus(glory::render::FocusMode::Programmatic)
            .name(app.translated(scope, "realm_search.results"))
            .semantics(scope.bond(move || {
                Some(Box::new(Semantics {
                    id: Some(panel.clone()),
                    hidden: !open.get(),
                    layer: Some(Layer {
                        modal: false,
                        focus: LayerFocus::Preserve,
                        anchor: Some(anchor.clone()),
                        placement: LayerPlacement::Anchor(
                            AnchorPlacement::new(AnchorSide::Bottom, AnchorAlign::Center).gap(4.0),
                        ),
                        ..Default::default()
                    }),
                    ..Default::default()
                }))
            }))
            .on(EventKind::Dismiss, move |_| open.revise(|v| *v = false))
            .fill(results),
    );
    stack("realm-search", vec![field, popup])
}
