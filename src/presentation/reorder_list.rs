//! Pointer sorting for a retained list of navigation entries.
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use glory::prelude::Widget;
use glory::render::{DragPhase, Event, EventKind, NodeId, Query, QueryValue, Rect};
use glory::style::{Length, Position, Style};
use glory::{Cage, Scope};

use super::View;
use super::realm_navigation::NavigationEntry;

#[derive(Clone, PartialEq)]
struct Drag {
    id: String,
    origin: f64,
    pointer: f64,
}
type MoveRow = dyn Fn(&str, &str, bool);

struct SortRows {
    drag: Cage<Option<Drag>>,
    rects: Cage<BTreeMap<String, Rect>>,
    nodes: RefCell<BTreeMap<String, Cage<Option<NodeId>>>>,
    pending: Cell<bool>,
    ticket: Cell<u64>,
    remaining: Cell<usize>,
    on_move: Rc<MoveRow>,
}
impl SortRows {
    fn landing(&self, drag: &Drag, rects: &BTreeMap<String, Rect>) -> Option<(String, bool)> {
        rects
            .iter()
            .filter(|(id, _)| **id != drag.id)
            .min_by(|(_, a), (_, b)| {
                let distance = |rect: &Rect| {
                    (rect.y - drag.pointer)
                        .max(drag.pointer - rect.y - rect.height)
                        .max(0.0)
                };
                distance(a).total_cmp(&distance(b))
            })
            .map(|(id, rect)| (id.clone(), drag.pointer > rect.y + rect.height / 2.))
    }
    fn finish(&self, cancel: bool) {
        self.ticket.set(self.ticket.get().wrapping_add(1));
        if !cancel
            && let Some(drag) = self.drag.get_untracked()
            && let Some((target, after)) = self.landing(&drag, &self.rects.get_untracked())
        {
            (self.on_move)(&drag.id, &target, after);
        }
        self.drag.revise(|drag| *drag = None);
        self.pending.set(false);
    }
    fn style(&self, id: &str) -> Style {
        let Some(drag) = self.drag.get() else {
            return Style::new();
        };
        let rects = self.rects.get();
        let Some(source) = rects.get(&drag.id) else {
            return Style::new();
        };
        let offset = if drag.id == id {
            drag.pointer - drag.origin
        } else {
            let Some((target, after)) = self.landing(&drag, &rects) else {
                return Style::new();
            };
            let (Some(target), Some(row)) = (rects.get(&target), rects.get(id)) else {
                return Style::new();
            };
            let cut = if after {
                target.y + target.height
            } else {
                target.y
            };
            let gap = rects
                .values()
                .filter_map(|rect| {
                    if rect.y > source.y {
                        Some(rect.y - source.y - source.height)
                    } else if rect.y < source.y {
                        Some(source.y - rect.y - rect.height)
                    } else {
                        None
                    }
                })
                .min_by(f64::total_cmp)
                .unwrap_or(0.);
            if row.y < source.y && row.y >= cut {
                source.height + gap
            } else if row.y > source.y && row.y < cut {
                -(source.height + gap)
            } else {
                0.
            }
        };
        Style::new()
            .position(Position::Relative)
            .top(Length::Px(offset))
    }
    fn event(self: &Rc<Self>, scope: &Scope, id: &str, event: Event) {
        let Event::Drag { phase, y, .. } = event else {
            return;
        };
        match phase {
            DragPhase::Start => {
                let ticket = self.ticket.get().wrapping_add(1);
                self.ticket.set(ticket);
                self.pending.set(false);
                self.rects.revise(BTreeMap::clear);
                self.drag.revise(|drag| {
                    *drag = Some(Drag {
                        id: id.to_owned(),
                        origin: y,
                        pointer: y,
                    })
                });
                let nodes: Vec<_> = self
                    .nodes
                    .borrow()
                    .iter()
                    .filter_map(|(id, node)| node.get_untracked().map(|node| (id.clone(), node)))
                    .collect();
                self.remaining.set(nodes.len());
                for (id, node) in nodes {
                    let rows = self.clone();
                    let _ = scope.request(Query::Bounds(node), move |result| {
                        if rows.ticket.get() != ticket {
                            return;
                        }
                        if let Ok(QueryValue::Bounds(rect)) = result {
                            rows.rects.revise(|rects| {
                                rects.insert(id.clone(), rect);
                            });
                        }
                        rows.remaining.set(rows.remaining.get().saturating_sub(1));
                        if rows.remaining.get() == 0 && rows.pending.get() {
                            rows.finish(false);
                        }
                    });
                }
            }
            DragPhase::Move => self.drag.revise(|drag| {
                if let Some(drag) = drag {
                    drag.pointer = y;
                }
            }),
            DragPhase::Drop => {
                self.drag.revise(|drag| {
                    if let Some(drag) = drag {
                        drag.pointer = y;
                    }
                });
                if self.remaining.get() == 0 {
                    self.finish(false);
                } else {
                    self.pending.set(true);
                }
            }
            DragPhase::Cancel => self.finish(true),
        }
    }
}
pub(crate) fn reorder_list(
    scope: &Scope,
    entries: glory::Bond<Vec<NavigationEntry>>,
    enabled: glory::Bond<std::collections::BTreeSet<String>>,
    on_move: impl Fn(&str, &str, bool) + 'static,
) -> View {
    let rows = Rc::new(SortRows {
        drag: scope.cage(None),
        rects: scope.cage(BTreeMap::new()),
        nodes: RefCell::new(BTreeMap::new()),
        pending: Cell::new(false),
        ticket: Cell::new(0),
        remaining: Cell::new(0),
        on_move: Rc::new(on_move),
    });
    Box::new(
        glory::ui::view().class("realm-order-list").fill(
            glory::ui::each(entries)
                .key(|entry| entry.id.clone())
                .children(move |row| {
                    let rows = rows.clone();
                    glory::ui::widget(move |scope| {
                        let id = row.value.get_untracked().id;
                        let node = scope.cage(None);
                        rows.nodes.borrow_mut().insert(id.clone(), node);
                        let cleanup = rows.clone();
                        let cleanup_id = id.clone();
                        let _ = scope.on_cleanup(move || {
                            cleanup.nodes.borrow_mut().remove(&cleanup_id);
                        });
                        let layout = rows.clone();
                        let style_id = id.clone();
                        let moving = rows.drag;
                        let class_id = id.clone();
                        let weak = scope.downgrade();
                        let drag = rows.clone();
                        let label = row.value;
                        let enabled_id = id.clone();
                        let enabled_class_id = id.clone();
                        glory::ui::view()
                            .class(scope.bond(move || {
                                if moving.get().is_some_and(|drag| drag.id == class_id) {
                                    "realm-order-row dragging".to_owned()
                                } else {
                                    "realm-order-row".to_owned()
                                }
                            }))
                            .node_ref(node)
                            .style(scope.bond(move || layout.style(&style_id)))
                            .fill(vec![
                                Box::new(
                                    glory::ui::view()
                                        .class(scope.bond(move || {
                                            if enabled.get().contains(&enabled_class_id) {
                                                "realm-order-grip"
                                            } else {
                                                "realm-order-grip is-disabled"
                                            }
                                            .to_owned()
                                        }))
                                        .name(scope.bond(move || {
                                            format!(
                                                "{} {}",
                                                crate::i18n::tr("chat.move"),
                                                label.get().title
                                            )
                                        }))
                                        .semantics(Some(Box::new(glory::render::Semantics {
                                            drag_capture: Some(
                                                glory::render::DragCapture::Threshold,
                                            ),
                                            ..Default::default()
                                        })))
                                        .fill(crate::components::ui_icon("grip-vertical"))
                                        .on(EventKind::Drag, move |event| {
                                            if (enabled.get_untracked().contains(&enabled_id)
                                                || matches!(
                                                    event,
                                                    Event::Drag {
                                                        phase: DragPhase::Drop | DragPhase::Cancel,
                                                        ..
                                                    }
                                                ))
                                                && let Some(scope) = weak.upgrade()
                                            {
                                                drag.event(&scope, &id, event);
                                            }
                                        }),
                                ) as View,
                                Box::new(
                                    glory::ui::text()
                                        .class("realm-order-name")
                                        .content(scope.bond(move || label.get().title)),
                                ),
                            ])
                            .build(scope)
                    })
                }),
        ),
    )
}
