use std::cell::RefCell;
use std::collections::BTreeMap;

use super::native::{block, button};
use super::*;
use crate::presentation::widgets::{empty, line, paragraph, reactive_distinct};

#[derive(Default)]
pub(super) struct PollLookup {
    by_message: std::collections::HashMap<String, usize>,
    by_protocol: std::collections::HashMap<String, usize>,
}

impl PollLookup {
    pub(super) fn new(cards: &[crate::messaging::polls::PollCard]) -> Self {
        let mut index = Self::default();
        for (i, card) in cards.iter().enumerate() {
            index.by_message.entry(card.message_id.clone()).or_insert(i);
            if let Some(id) = &card.poll_ref {
                index.by_protocol.entry(id.as_str().to_owned()).or_insert(i);
            }
        }
        index
    }

    pub(super) fn position(&self, row: &ChatMessage) -> Option<usize> {
        // Preserve the first matching card when both aliases resolve.
        self.by_message
            .get(&row.id)
            .into_iter()
            .chain(
                row.protocol_message_id
                    .as_ref()
                    .and_then(|id| self.by_protocol.get(id)),
            )
            .copied()
            .min()
    }
}

#[derive(Clone)]
pub(super) struct ChatTimelineContext {
    pub embedded: bool,
    pub available: Cage<bool>,
    pub visible_messages: Bond<Vec<ChatMessage>>,
    pub reply_lookup: Bond<Rc<std::collections::HashMap<String, usize>>>,
    pub poll_lookup: Bond<Rc<PollLookup>>,
    pub receipt_policy: Bond<(bool, Option<arkret_sdk::ReadReceiptPolicy>)>,
    pub private_sidecar_event_ids: std::collections::BTreeSet<String>,
    pub authority: arkret_sdk::AccountId,
    pub principal_id: arkret_sdk::DidCoreId,
    pub account_display_label: String,
    pub participants: Vec<SpaceParticipant>,
    pub selected_realm_id: String,
    pub selected_channel_id: String,
    pub sidecar_active: bool,
    pub direct_mode: bool,
    pub device_id: arkret_sdk::DeviceId,
    pub base_url: String,
    pub focus_message_id: String,
    pub blocked_actor_ids: std::collections::BTreeSet<String>,
    pub selected_channel_security_encrypted: bool,
    pub channels_empty: bool,
    pub visible_message_count: usize,
    pub loading: bool,
    pub token: Cage<String>,
    pub frontier_state: Cage<String>,
}

#[derive(Clone, Copy)]
struct ScrollPosition {
    top: f64,
    follows_latest: bool,
}
impl Default for ScrollPosition {
    fn default() -> Self {
        Self {
            top: 0.0,
            follows_latest: true,
        }
    }
}
thread_local! {
 static POSITIONS:RefCell<BTreeMap<String,ScrollPosition>>=const{RefCell::new(BTreeMap::new())};
}
fn position(key: &str) -> ScrollPosition {
    POSITIONS.with(|values| values.borrow().get(key).copied().unwrap_or_default())
}
fn store_position(key: &str, top: f64, follows_latest: bool) {
    if top.is_finite() {
        POSITIONS.with(|values| {
            values.borrow_mut().insert(
                key.to_owned(),
                ScrollPosition {
                    top: top.max(0.0),
                    follows_latest,
                },
            )
        });
    }
}
pub(super) fn chat_timeline(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    context: Bond<ChatTimelineContext>,
) -> View {
    let target = scope.bond(move || {
        let value = context.get();
        (
            value.authority,
            value.device_id,
            value.selected_realm_id,
            value.selected_channel_id,
        )
    });
    reactive_distinct(target, move |scope, (account, device, realm, strand)| {
        let key = format!("{account:?}\u{1f}{device}\u{1f}{realm}\u{1f}{strand}");
        let saved = position(&key);
        let rows = context.get_untracked().visible_messages;
        let node = scope.cage(None);
        let boundary = MessageMenuBoundary {
            node,
            revision: scope.cage(0),
        };
        #[cfg(target_arch = "wasm32")]
        let saved_key = key.clone();
        #[cfg(target_arch = "wasm32")]
        let saved_context = Rc::downgrade(&app);
        #[cfg(target_arch = "wasm32")]
        let saved_generation = app.session_generation.get_untracked();
        #[cfg(target_arch = "wasm32")]
        let saved_account = app.active_account.get_untracked();
        #[cfg(target_arch = "wasm32")]
        let (feed_id, window) = timeline_window::virtual_timeline(
            scope,
            rows,
            context.get_untracked().focus_message_id,
            saved.follows_latest,
            saved.top,
            Rc::new(move |top, follows| {
                if let Some(context) = saved_context.upgrade()
                    && context.session_generation.try_get().ok() == Some(saved_generation)
                    && context.active_account.try_get().is_ok()
                    && context.session_matches(saved_generation, &saved_account)
                {
                    store_position(&saved_key, top, follows);
                }
            }),
        );
        #[cfg(target_arch = "wasm32")]
        scope.effect(move || {
            let end = window.visible.get().map(|(_, end)| end);
            let id = end.and_then(|end| rows.with(|rows| rows.get(end.saturating_sub(1)).cloned()));
            if controller.viewport_message.get_untracked() != id {
                controller.viewport_message.revise(|v| *v = id);
            }
        });
        let _ = scope.on_cleanup(move || {
            let _ = controller.viewport_message.try_revise(|row| *row = None);
        });
        #[cfg(not(target_arch = "wasm32"))]
        let feed_id = format!("chat-feed-{}", uuid_v7());
        #[cfg(not(target_arch = "wasm32"))]
        let logical = scope.cage(saved.top);
        let stream_app = app.clone();
        let stream = reactive_distinct(
            scope.bond(move || {
                let current = context.get();
                stream_app
                    .message_stream_hub
                    .visible_for(&current.selected_realm_id, &current.selected_channel_id)
            }),
            move |_, cards| {
                if cards.is_empty() {
                    return empty();
                };
                block(
                    "message-stream-previews",
                    cards
                        .into_iter()
                        .map(|card| {
                            let mut body = vec![paragraph(
                                "msg-body",
                                if card.text.is_empty() {
                                    "…".into()
                                } else {
                                    card.text
                                },
                            )];
                            if card.truncated {
                                body.push(paragraph(
                                    "message-stream-truncated",
                                    crate::i18n::tr("chat.stream.truncated"),
                                ));
                            }
                            if card.stalled {
                                body.push(paragraph(
                                    "message-stream-stalled",
                                    crate::i18n::tr("chat.stream.stalled"),
                                ));
                            }
                            block(
                                if card.stalled {
                                    "chat-message message-stream-preview is-stalled"
                                } else {
                                    "chat-message message-stream-preview"
                                },
                                vec![
                                    line(
                                        "message-meta",
                                        vec![
                                            paragraph("message-sender", card.sender_actor_id),
                                            paragraph(
                                                "message-stream-badge",
                                                crate::i18n::tr("chat.stream.generating"),
                                            ),
                                        ],
                                    ),
                                    block("msg-body", body),
                                ],
                            )
                        })
                        .collect(),
                )
            },
        );
        #[cfg(target_arch = "wasm32")]
        let messages: View = {
            let selected = scope.bond(move || {
                let (start, end) = window.mounted.get();
                rows.with(|rows| rows[start.min(rows.len())..end.min(rows.len())].to_vec())
            });
            // Keep explicit file demand across virtual row eviction, scoped
            // to this account, device, Realm and Strand.
            let file_requests = super::attachment_renderer::FileRequests::default();
            let row_app = app.clone();
            let items = each(selected)
                .key(|row| row.id.clone())
                .children(move |each_row| {
                    let row = each_row.value;
                    let index = each_row.index;
                    let app = row_app.clone();
                    let requests = file_requests.clone();
                    widget(move |scope| {
                        message_row::message_row(
                            scope,
                            requests.clone(),
                            app.clone(),
                            controller,
                            row,
                            context,
                            scope.bond(move || {
                                let index = window.mounted.get().0 + index.get();
                                window
                                    .visible
                                    .get()
                                    .is_some_and(|(start, end)| (start..end).contains(&index))
                            }),
                            boundary,
                        )
                        .build(scope)
                    })
                });
            Box::new(
                view()
                    .class("chat-virtual-rows virtual-timeline")
                    .style(scope.bond(move || {
                        glory::style::Style::new()
                            .height(glory::style::Length::Px(window.layout.get().1))
                    }))
                    .fill(
                        view()
                            .class("chat-virtual-slice")
                            .style(scope.bond(move || {
                                glory::style::Style::new()
                                    .position(glory::style::Position::Absolute)
                                    .top(glory::style::Length::Px(window.layout.get().0))
                            }))
                            .fill(items),
                    ),
            )
        };
        #[cfg(not(target_arch = "wasm32"))]
        let messages: View = {
            let count = scope.bond(move || rows.get().len());
            // Keep explicit file demand across virtual row eviction, scoped
            // to this account, device, Realm and Strand.
            let file_requests = super::attachment_renderer::FileRequests::default();
            let row_app = app.clone();
            let saved_key = key.clone();
            let inspect_key = key.clone();
            let following = scope.cage(saved.follows_latest);
            let total = scope.cage(0.0);
            let viewport_height = scope.cage(600.0);
            let visible_rows = scope.cage(0..0);
            let native = glory::ui::list(
                count,
                move |index| rows.get_untracked()[index].id.clone(),
                move |index, id| {
                    let app = row_app.clone();
                    let requests = file_requests.clone();
                    widget(move |scope| {
                        let row = scope.cage(rows.get_untracked()[index.get_untracked()].clone());
                        let expected = id.clone();
                        scope.effect(move || {
                            let all = rows.get();
                            let index = index.get();
                            if let Some(next) = all.get(index).filter(|row| row.id == expected) {
                                row.revise(|row| *row = next.clone());
                            }
                        });
                        message_row::message_row(
                            scope,
                            requests.clone(),
                            app.clone(),
                            controller,
                            row,
                            context,
                            scope.bond(move || visible_rows.get().contains(&index.get())),
                            boundary,
                        )
                        .build(scope)
                    })
                },
            )
            .measure(132.0)
            .overscan(0)
            .row_limit(120)
            .position(logical)
            .locate(move |id| rows.get_untracked().iter().position(|row| &row.id == id))
            .on_scroll(move |top| {
                if logical.get_untracked() != top {
                    logical.revise(|value| *value = top);
                    boundary
                        .revision
                        .revise(|value| *value = value.wrapping_add(1));
                }
                store_position(&saved_key, top, following.get_untracked());
            })
            .inspect(move |stats| {
                let visible = if stats.viewport.height > 0.0 {
                    stats.range.clone()
                } else {
                    0..0
                };
                if visible_rows.get_untracked() != visible {
                    visible_rows.revise(|rows| *rows = visible);
                }
                let id = stats
                    .range
                    .clone()
                    .next_back()
                    .filter(|_| stats.viewport.height > 0.0)
                    .and_then(|index| rows.get_untracked().get(index).cloned());
                if controller.viewport_message.get_untracked() != id {
                    controller.viewport_message.revise(|v| *v = id);
                }
                if total.get_untracked() != stats.total {
                    total.revise(|value| *value = stats.total);
                }
                if stats.viewport.height > 0.0
                    && viewport_height.get_untracked() != stats.viewport.height
                {
                    viewport_height.revise(|value| *value = stats.viewport.height);
                }
                if stats.user_moved {
                    let follow = stats.total - stats.viewport.height - stats.logical <= 32.0;
                    if following.get_untracked() != follow {
                        following.revise(|value| *value = follow);
                    }
                    store_position(&inspect_key, stats.logical, follow);
                }
            });
            let focus = context.get_untracked().focus_message_id;
            scope.effect(move || {
                let current = rows.get();
                if !focus.is_empty() {
                    if let Some(index) = current
                        .iter()
                        .position(|row| row.matches_id_or_protocol(&focus))
                    {
                        let target = index as f64 * 132.0;
                        if logical.get_untracked() != target {
                            logical.revise(|value| *value = target);
                        }
                    }
                } else if following.get_untracked() {
                    let target = (total.get() - viewport_height.get()).max(0.0);
                    if logical.get_untracked() != target {
                        logical.revise(|value| *value = target);
                    }
                }
            });
            Box::new(native)
        };
        let empty_app = app.clone();
        let empty_state = reactive_distinct(
            scope.bond(move || {
                let value = context.get();
                (
                    value.channels_empty,
                    value.visible_message_count == 0,
                    value.loading,
                    value.embedded,
                )
            }),
            move |scope, (no_channels, no_messages, loading, embedded)| {
                if no_channels {
                    let mut parts = vec![
                        crate::components::empty_state::symbol("message"),
                        paragraph("t", empty_app.translated(scope, "chat.empty.title")),
                        paragraph("s", empty_app.translated(scope, "chat.empty.description")),
                    ];
                    if !embedded {
                        parts.push(button(
                            empty_app.translated(scope, "chat.empty.create_button"),
                            "primary discussion-empty-create-button",
                            true,
                            move || controller.open_create_dialog(),
                        ));
                    }
                    block(
                        "empty-state discussion-empty-main discussion-main-empty",
                        parts,
                    )
                } else if no_messages {
                    if loading {
                        block(
                            "discussion-empty discussion-loading",
                            vec![
                                Box::new(text().class("discussion-loading-spinner").content("")),
                                Box::new(
                                    text().content(
                                        empty_app.translated(scope, "chat.loading_messages"),
                                    ),
                                ),
                            ],
                        )
                    } else {
                        block(
                            "empty-state discussion-empty discussion-first-message",
                            vec![
                                crate::components::empty_state::symbol("message"),
                                paragraph("t", empty_app.translated(scope, "chat.empty_messages")),
                                paragraph(
                                    "s",
                                    empty_app.translated(scope, "chat.empty_messages_hint"),
                                ),
                            ],
                        )
                    }
                } else {
                    empty()
                }
            },
        );
        let Ok(identity) = glory::render::SemanticId::new(feed_id) else {
            return paragraph(
                "message-error",
                "The timeline presentation identity is unavailable.",
            );
        };
        Box::new(
            view()
                .class("discussion-chat-feed message-list")
                .node_ref(node)
                .on(glory::render::EventKind::Scroll, move |_| {
                    boundary
                        .revision
                        .revise(|value| *value = value.wrapping_add(1));
                })
                .on(glory::render::EventKind::Resize, move |_| {
                    boundary
                        .revision
                        .revise(|value| *value = value.wrapping_add(1));
                })
                .semantics(Some(Box::new(glory::render::Semantics {
                    id: Some(identity),
                    ..Default::default()
                })))
                .fill(vec![stream, messages, empty_state]),
        )
    })
}

#[cfg(test)]
mod row_lifetime_tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    #[test]
    fn overlapping_virtual_rows_keep_their_component_instances_when_window_slides() {
        let app = glory::ui::App::memory();
        let scope = app.scope();
        let start = scope.cage(0usize);
        let mounts = Rc::new(RefCell::new(BTreeMap::<String, usize>::new()));
        let observed = mounts.clone();
        let rows = scope.bond(move || {
            ["a", "b", "c", "d", "e"]
                .into_iter()
                .skip(start.get())
                .take(3)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        });
        app.mount(each(rows).key(Clone::clone).children(move |each_row| {
            let row = each_row.value;
            let observed = observed.clone();
            widget(move |scope| {
                let id = row.get_untracked();
                *observed.borrow_mut().entry(id.clone()).or_default() += 1;
                text().content(id).build(scope)
            })
        }))
        .unwrap();
        app.flush().unwrap();
        let mut previous = 0;
        for next in [1, 2, 1] {
            let before = mounts.borrow().clone();
            start.revise(|value| *value = next);
            app.flush().unwrap();
            for id in &["a", "b", "c", "d", "e"][next.max(previous)..(next + 3).min(previous + 3)] {
                assert_eq!(mounts.borrow().get(*id), before.get(*id));
            }
            previous = next;
        }
    }
}
