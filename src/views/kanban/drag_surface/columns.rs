use glory::style::{Length, Position, Style};

use super::*;

#[derive(Clone)]
struct ListLayout {
    source: String,
    before: Option<String>,
    bounds: Rect,
    offsets: BTreeMap<String, f64>,
}

pub(in crate::views::kanban) struct ListDrag {
    pub(in crate::views::kanban) grid: Cell<Option<Cage<Option<NodeId>>>>,
    viewport: Cell<Option<Rect>>,
    initial_scroll: Cell<Option<f64>>,
    scroll_delta: Cell<f64>,
    pub(in crate::views::kanban) preview: Cage<Option<(String, Rect)>>,
    layout: Cage<Option<ListLayout>>,
}

impl ListDrag {
    pub(super) fn new(scope: &Scope) -> Self {
        Self {
            grid: Cell::new(None),
            viewport: Cell::new(None),
            initial_scroll: Cell::new(None),
            scroll_delta: Cell::new(0.0),
            preview: scope.cage(None),
            layout: scope.cage(None),
        }
    }
    pub(super) fn clear(&self) {
        self.viewport.set(None);
        self.initial_scroll.set(None);
        self.scroll_delta.set(0.);
        if self.preview.get_untracked().is_some() {
            self.preview.revise(|v| *v = None);
        }
        if self.layout.get_untracked().is_some() {
            self.layout.revise(|v| *v = None);
        }
    }
    pub(in crate::views::kanban) fn placeholder(&self, scope: &Scope, id: String) -> View {
        let layout = self.layout;
        let size = scope.bond(move || {
            layout
                .get()
                .filter(|l| l.source == id)
                .map(|l| (l.bounds.width, l.bounds.height))
        });
        reactive_distinct(size, move |scope, size| match size {
            Some((w, h)) => Box::new(glory::ui::view().class("board-list-placeholder").style(
                scope.bond(move || {
                    let x = layout
                        .get()
                        .and_then(|l| l.offsets.get(&l.source).copied())
                        .unwrap_or_default();
                    Style::new()
                        .position(Position::Relative)
                        .left(Length::Px(x))
                        .width(Length::Px(w))
                        .height(Length::Px(h))
                }),
            )),
            None => empty(),
        })
    }

    pub(in crate::views::kanban) fn column_style(
        &self,
        scope: &Scope,
        id: String,
    ) -> glory::Bond<Style> {
        let preview = self.preview;
        let layout = self.layout;
        scope.bond(move || {
            if let Some((_, rect)) = preview.get().filter(|(source, _)| source == &id) {
                return floating_style(Some(rect));
            }
            match layout.get() {
                Some(l) => Style::new()
                    .position(Position::Relative)
                    .left(Length::Px(l.offsets.get(&id).copied().unwrap_or_default())),
                None => Style::new(),
            }
        })
    }
}

pub(in crate::views::kanban) fn floating_style(rect: Option<Rect>) -> Style {
    match rect {
        Some(r) => Style::new()
            .position(Position::Fixed)
            .top(Length::Px(r.y))
            .left(Length::Px(r.x))
            .width(Length::Px(r.width))
            .height(Length::Px(r.height)),
        None => Style::new(),
    }
}

impl BoardDrag {
    pub(super) fn list_slot(&self, id: &str, x: f64, y: f64) -> Option<Option<String>> {
        let r = self.lists.viewport.get()?;
        if x < r.x || x > r.x + r.width || y < r.y || y > r.y + r.height {
            return None;
        }
        let x = x + self.lists.scroll_delta.get();
        let rects = self.rects.borrow();
        let next = rects
            .iter()
            .filter_map(|(target, r)| match target {
                Landing::Column { column } if column != id && x < r.x + r.width / 2. => {
                    Some((r.x, column))
                }
                _ => None,
            })
            .min_by(|a, b| a.0.total_cmp(&b.0));
        Some(next.map(|(_, id)| id.clone()))
    }

    pub(super) fn show_preview(&self) {
        if let Some((DragSubject::Board(id), _)) = self.subject.borrow().clone() {
            self.show_board(id);
            return;
        }
        let Some((DragSubject::Column(column), _)) = self.subject.borrow().clone() else {
            self.show_card();
            return;
        };
        let (x, y) = self.pointer.get();
        let (ox, oy) = self.origin.get();
        if (x - ox).hypot(y - oy) < 5. && self.lists.preview.get_untracked().is_none() {
            return;
        }
        let Some(rect) = self.rects.borrow().iter().find_map(|(target, r)| {
            matches!(target,Landing::Column{column:id} if id==&column.column_id).then_some(*r)
        }) else {
            return;
        };
        if let Some(before) = self.list_slot(&column.column_id, x, y)
            && self
                .lists
                .layout
                .get_untracked()
                .is_none_or(|l| l.before != before)
        {
            // Keep the flex tracks at their original widths. Only the Lists
            // crossed by the pointer slide one track; the source track holds
            // a same-size placeholder whose visible position is the drop slot.
            let rects = self.rects.borrow();
            let mut tracks: Vec<_> = rects
                .iter()
                .filter_map(|(target, r)| match target {
                    Landing::Column { column } => Some((column.as_str(), r.x)),
                    _ => None,
                })
                .collect();
            tracks.sort_by(|a, b| a.1.total_cmp(&b.1));
            let mut order: Vec<_> = tracks
                .iter()
                .copied()
                .filter(|(id, _)| *id != column.column_id)
                .collect();
            let index = before
                .as_ref()
                .and_then(|b| order.iter().position(|(id, _)| *id == b))
                .unwrap_or(order.len());
            order.insert(index, (column.column_id.as_str(), rect.x));
            let offsets = order
                .iter()
                .zip(&tracks)
                .map(|((id, from), (_, to))| (id.to_string(), to - from))
                .collect();
            let layout = ListLayout {
                source: column.column_id.clone(),
                before,
                bounds: rect,
                offsets,
            };
            self.lists.layout.revise(|l| *l = Some(layout));
        }
        let next = Some((
            column.column_id,
            Rect {
                x: rect.x + x - ox,
                y: rect.y + y - oy,
                ..rect
            },
        ));
        if self.lists.preview.get_untracked() != next {
            self.lists.preview.revise(|v| *v = next);
        }
    }

    pub(super) fn track_list_viewport(self: &Rc<Self>, scope: &Scope, ticket: u64) {
        let Some(grid) = self.lists.grid.get().and_then(|node| node.get_untracked()) else {
            return;
        };
        let drag = self.clone();
        let _ = scope.request(Query::Bounds(grid), move |result| {
            if drag.ticket.get() == ticket
                && let Ok(QueryValue::Bounds(r)) = result
            {
                drag.lists.viewport.set(Some(r));
            }
        });
        self.read_list_scroll(scope, grid, ticket);
        let weak = Rc::downgrade(self);
        let _ = scope.spawn(async move {
            loop {
                crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(24)).await;
                let Some(drag) = weak.upgrade() else { break };
                let Some(scope) = drag.owner.upgrade() else {
                    break;
                };
                if drag.ticket.get() != ticket || drag.subject.borrow().is_none() {
                    break;
                }
                drag.read_list_scroll(&scope, grid, ticket);
            }
        });
    }

    fn read_list_scroll(self: &Rc<Self>, scope: &Scope, grid: NodeId, ticket: u64) {
        let drag = self.clone();
        let _ = scope.request(Query::ScrollMetrics(grid), move |result| {
            if drag.ticket.get() != ticket || drag.subject.borrow().is_none() {
                return;
            }
            let Ok(QueryValue::ScrollMetrics(m)) = result else {
                return;
            };
            let start = drag.lists.initial_scroll.get().unwrap_or(m.x);
            drag.lists.initial_scroll.set(Some(start));
            if drag.lists.scroll_delta.replace(m.x - start) != m.x - start
                && drag.remaining.get() == 0
            {
                drag.show_preview();
            }
            let Some(r) = drag.lists.viewport.get() else {
                return;
            };
            let (x, y) = drag.pointer.get();
            if drag.lists.preview.get_untracked().is_none()
                || x < r.x
                || x > r.x + r.width
                || y < r.y
                || y > r.y + r.height
            {
                return;
            }
            let edge = 44_f64.min(r.width / 4.);
            if edge <= 0. {
                return;
            }
            let delta = ((edge - (r.x + r.width - x)).max(0.) - (edge - (x - r.x)).max(0.)) * 0.45;
            let next = (m.x + delta).clamp(0., (m.content_width - m.viewport_width).max(0.));
            if (next - m.x).abs() >= 1.
                && let Some(scope) = drag.owner.upgrade()
            {
                let _ = scope.action(glory::render::Action::ScrollTo {
                    node: grid,
                    x: next,
                    y: m.y,
                });
            }
        });
    }
}
