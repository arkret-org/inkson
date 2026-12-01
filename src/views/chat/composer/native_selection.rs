use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use glory::prelude::*;
use glory::render::{Event, EventKind, NodeId, Query, QueryValue, TextSelection};

/// Apace exposes the multiline editor's UTF-16 selection as a query. Keyboard
/// selection and mouse dragging can both change it without changing the value.
pub(super) fn query(
    scope: &Scope,
    field: NodeId,
    reply: impl FnOnce(Option<TextSelection>) + 'static,
) {
    let _ = scope.request(Query::Selection(field), move |result| {
        let selection = match result {
            Ok(QueryValue::Selection { start, end }) if start < end => Some(TextSelection {
                start,
                end,
                ..Default::default()
            }),
            _ => None,
        };
        reply(selection);
    });
}

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) struct Placement {
    pub left: f64,
    pub top: f64,
    pub headroom: f64,
}

// Parley paints selection rectangles in device pixels inside the content box.
// Use the same text layout that handles wrapping, bidi, fallback fonts and IME.
#[cfg(feature = "desktop")]
pub(super) fn placement(
    renderer: &glory::apace::Renderer,
    field: NodeId,
    tools: Option<NodeId>,
) -> Option<Placement> {
    use glory::html::Part;
    let field = renderer
        .engine_id(field, Part::Control)
        .or_else(|_| renderer.engine_id(field, Part::Main))
        .ok()?;
    let tools = tools.and_then(|id| renderer.engine_id(id, Part::Main).ok());
    renderer.inspect(|document| {
        let field = document.get_node(field)?;
        let input = field.element_data()?.text_input_data()?;
        let layout = field.final_layout();
        let scale = f64::from(document.viewport().scale());
        let width = f64::from(layout.content_box_width());
        let height = f64::from(layout.content_box_height());
        let (mut left, mut right) = (width, 0.0_f64);
        let mut first = None;
        let mut top = 0.0;
        for (rect, line) in input.display_editor().selection_geometry() {
            let y = rect.y0 / scale - f64::from(input.scroll_offset);
            if rect.y1 / scale <= f64::from(input.scroll_offset) || y >= height {
                continue;
            }
            if first.is_some_and(|previous| previous != line) {
                break;
            }
            if first.is_none() {
                first = Some(line);
                top = y.max(0.0);
            }
            left = left.min((rect.x0 / scale).clamp(0.0, width));
            right = right.max((rect.x1 / scale).clamp(0.0, width));
        }
        first?;
        let toolbar = tools
            .and_then(|id| document.get_node(id))
            .map(|n| n.final_layout().size);
        let (w, h) = toolbar
            .filter(|s| s.width > 0.0 && s.height > 0.0)
            .map(|s| (f64::from(s.width), f64::from(s.height)))
            .unwrap_or((112.0, 40.0));
        let x = f64::from(layout.padding.left + layout.border.left) + (left + right) / 2.0;
        let y = f64::from(layout.padding.top + layout.border.top) + top - h - 4.0;
        Some(Placement {
            left: (x - w / 2.0).clamp(0.0, (f64::from(layout.size.width) - w).max(0.0)),
            top: y.max(0.0),
            headroom: (-y).max(0.0),
        })
    })
}

pub(super) fn input_host(
    scope: &Scope,
    node: Cage<Option<NodeId>>,
    eligible: Bond<bool>,
    selection: Cage<Option<TextSelection>>,
    position: Cage<Option<Placement>>,
    measure: impl Fn(NodeId) -> Option<Placement> + Clone + 'static,
    children: Vec<Box<dyn Widget>>,
) -> Box<dyn Widget> {
    let focus = scope.cage(None);
    let observing = Rc::new(Cell::new(false));
    let owner = scope.downgrade();
    let active = scope.bond(move || focus.get().is_some() && eligible.get());
    scope.effect(move || {
        if !active.get() || observing.replace(true) {
            return;
        }
        let Some(scope) = owner.upgrade() else {
            return;
        };
        let owner = owner.clone();
        let running = observing.clone();
        let measure = measure.clone();
        let task = scope.spawn(async move {
            while active.get_untracked() {
                let (Some(scope), Some(field)) = (owner.upgrade(), node.get_untracked()) else {
                    break;
                };
                let (tx, rx) = tokio::sync::oneshot::channel();
                query(&scope, field, move |range| {
                    let _ = tx.send(range);
                });
                drop(scope);
                let Ok(range) = rx.await else {
                    break;
                };
                let geometry = range.and_then(|_| measure(field));
                if position.get_untracked() != geometry {
                    position.revise(|p| *p = geometry);
                }
                if active.get_untracked() && selection.get_untracked() != range {
                    selection.revise(|current| *current = range);
                }
                tokio::time::sleep(Duration::from_millis(65)).await;
            }
            running.set(false);
            position.revise(|p| *p = None);
            selection.revise(|current| *current = None);
        });
        if let Err(error) = task {
            observing.set(false);
            scope.report_error(error);
        }
    });
    Box::new(
        view()
            .class("chat-input-host")
            .style_fn(move || {
                let mut padding = glory::style::Edges::all(0.0);
                if eligible.get() {
                    padding.top = position.get().unwrap_or_default().headroom;
                }
                glory::style::Style::new().padding(padding)
            })
            .fill(children)
            .on(EventKind::FocusWithin, move |event| {
                if let Event::FocusWithin { node, focused } = event {
                    focus.revise(|current| {
                        if focused {
                            *current = Some(node);
                        } else if *current == Some(node) {
                            *current = None;
                        }
                    });
                }
            }),
    )
}
