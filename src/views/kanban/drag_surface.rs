mod columns;
use std::cell::{Cell, RefCell};

pub(super) use columns::floating_style;
use glory::render::{DragPhase, Event, NodeId, Query, QueryValue, Rect};

use super::*;
use crate::presentation::widgets::reactive_distinct;
#[derive(Clone)]
pub(super) enum DragSubject {
    Board(arkret_sdk::SpaceId),
    Card(DraggedCard),
    Column(DraggedColumn),
}
#[derive(Clone)]
enum Landing {
    Board {
        id: arkret_sdk::SpaceId,
        after: bool,
    },
    Column {
        column: String,
    },
    Card {
        column: String,
        id: String,
    },
}
#[derive(Clone)]
struct Target {
    node: Cage<Option<NodeId>>,
    landing: Landing,
}
#[derive(Clone, PartialEq)]
struct Slot {
    column: String,
    before: Option<String>,
}
pub(super) struct BoardDrag {
    board: Board,
    pub(super) shared_order: Cell<bool>,
    pub(super) lists: columns::ListDrag,
    owner: glory::ui::WeakScope,
    targets: RefCell<Vec<std::rc::Weak<Target>>>,
    rects: RefCell<Vec<(Landing, Rect)>>,
    subject: RefCell<Option<(DragSubject, Option<arkret_sdk::SpaceId>)>>,
    pub(super) board_motion: Cage<Option<(arkret_sdk::SpaceId, f64)>>,
    pub(super) board_target: Cage<Option<(arkret_sdk::SpaceId, bool)>>,
    origin: Cell<(f64, f64)>,
    pointer: Cell<(f64, f64)>,
    pub(super) preview: Cage<Option<(String, Rect)>>,
    slot: Cage<Option<(Slot, f64)>>,
    remaining: Cell<usize>,
    ticket: Cell<u64>,
    pending_drop: Cell<Option<(f64, f64)>>,
}
impl BoardDrag {
    pub(super) fn new(scope: &Scope, board: Board) -> Rc<Self> {
        Rc::new(Self {
            board,
            shared_order: Cell::new(false),
            lists: columns::ListDrag::new(scope),
            owner: scope.downgrade(),
            targets: RefCell::new(vec![]),
            rects: RefCell::new(vec![]),
            subject: RefCell::new(None),
            board_motion: scope.cage(None),
            board_target: scope.cage(None),
            origin: Cell::new((0., 0.)),
            pointer: Cell::new((0., 0.)),
            preview: scope.cage(None),
            slot: scope.cage(None),
            remaining: Cell::new(0),
            ticket: Cell::new(0),
            pending_drop: Cell::new(None),
        })
    }
    fn register(self: &Rc<Self>, scope: &Scope, target: Target) {
        let target = Rc::new(target);
        self.targets
            .borrow_mut()
            .retain(|value| value.strong_count() > 0);
        self.targets.borrow_mut().push(Rc::downgrade(&target));
        let owner = Rc::downgrade(self);
        let _ = scope.on_cleanup(move || {
            drop(target);
            if let Some(owner) = owner.upgrade() {
                owner
                    .targets
                    .borrow_mut()
                    .retain(|value| value.strong_count() > 0);
            }
        });
    }
    pub(super) fn board_row(
        self: &Rc<Self>,
        scope: &Scope,
        node: Cage<Option<NodeId>>,
        id: arkret_sdk::SpaceId,
    ) {
        self.register(
            scope,
            Target {
                node,
                landing: Landing::Board { id, after: false },
            },
        );
    }
    pub(super) fn column(
        self: &Rc<Self>,
        scope: &Scope,
        node: Cage<Option<NodeId>>,
        column: &KanbanColumn,
    ) {
        self.register(
            scope,
            Target {
                node,
                landing: Landing::Column {
                    column: column.id.clone(),
                },
            },
        );
    }
    pub(super) fn card(
        self: &Rc<Self>,
        scope: &Scope,
        node: Cage<Option<NodeId>>,
        column: &str,
        card: &KanbanCard,
    ) {
        self.register(
            scope,
            Target {
                node,
                landing: Landing::Card {
                    column: column.into(),
                    id: card.id.clone(),
                },
            },
        );
    }
    fn hit(&self, x: f64, y: f64) -> Option<Landing> {
        let rects = self.rects.borrow();
        // The space between neighboring settings rows is a valid insertion point.
        if rects
            .first()
            .is_some_and(|(landing, _)| matches!(landing, Landing::Board { .. }))
        {
            let rows = || rects.iter().filter(|(_, r)| x >= r.x && x <= r.x + r.width);
            let top = rows().map(|(_, r)| r.y).min_by(f64::total_cmp)?;
            let bottom = rows().map(|(_, r)| r.y + r.height).max_by(f64::total_cmp)?;
            if y < top || y > bottom {
                return None;
            }
            let (landing, r) = rows().min_by(|(_, a), (_, b)| {
                let distance = |r: &Rect| (r.y - y).max(y - r.y - r.height).max(0.);
                distance(a).total_cmp(&distance(b))
            })?;
            if let Landing::Board { id, .. } = landing {
                return Some(Landing::Board {
                    id: id.clone(),
                    after: y >= r.y + r.height / 2.,
                });
            }
        }
        rects
            .iter()
            .filter(|(_, rect)| {
                x >= rect.x && x <= rect.x + rect.width && y >= rect.y && y <= rect.y + rect.height
            })
            .min_by_key(|(target, _)| match target {
                Landing::Board { .. } | Landing::Card { .. } => 0,
                Landing::Column { .. } => 1,
            })
            .map(|(target, rect)| match target {
                Landing::Board { id, .. } => Landing::Board {
                    id: id.clone(),
                    after: y >= rect.y + rect.height / 2.0,
                },
                other => other.clone(),
            })
    }
    // Use the undisturbed layout captured on pickup for both preview and drop.
    // The placeholder itself must never change which insertion point it selects.
    fn card_slot(&self, id: &str, x: f64, y: f64) -> Option<Slot> {
        let rects = self.rects.borrow();
        let shown = self.slot.get_untracked();
        let (column, bounds) = rects.iter().find_map(|(target, rect)| match target {
            Landing::Column { column }
                if x >= rect.x
                    && x <= rect.x + rect.width
                    && y >= rect.y
                    && y <= rect.y
                        + rect.height
                        + shown
                            .as_ref()
                            .filter(|(slot, _)| &slot.column == column)
                            .map_or(0., |(_, height)| *height) =>
            {
                Some((column, rect))
            }
            _ => None,
        })?;
        let before = rects
            .iter()
            .filter_map(|(target, r)| match target {
                Landing::Card {
                    column: c,
                    id: other,
                } if c == column
                    && other != id
                    && r.y + r.height > bounds.y
                    && y < r.y + r.height / 2. =>
                {
                    Some((r.y, other))
                }
                _ => None,
            })
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, id)| id.clone());
        Some(Slot {
            column: column.clone(),
            before,
        })
    }

    pub(super) fn board_row_style(&self, id: &arkret_sdk::SpaceId) -> glory::style::Style {
        use glory::style::{Length, Position, Style};
        let Some((source, pointer_offset)) = self.board_motion.get() else {
            return Style::new();
        };
        let offset = if source == *id {
            pointer_offset
        } else {
            let Some((target, after)) = self.board_target.get() else {
                return Style::new();
            };
            let rects = self.rects.borrow();
            let bounds = |key: &arkret_sdk::SpaceId| {
                rects.iter().find_map(|(landing, r)| {
                    matches!(landing, Landing::Board { id, .. } if id == key).then_some(*r)
                })
            };
            let (Some(from), Some(to), Some(row)) = (bounds(&source), bounds(&target), bounds(id))
            else {
                return Style::new();
            };
            let cut = if after { to.y + to.height } else { to.y };
            let gap = rects
                .iter()
                .filter_map(|(_, r)| {
                    if r.y > from.y {
                        Some(r.y - from.y - from.height)
                    } else if r.y < from.y {
                        Some(from.y - r.y - r.height)
                    } else {
                        None
                    }
                })
                .min_by(f64::total_cmp)
                .unwrap_or(0.0);
            if row.y < from.y && row.y >= cut {
                from.height + gap
            } else if row.y > from.y && row.y < cut {
                -(from.height + gap)
            } else {
                0.0
            }
        };
        Style::new()
            .position(Position::Relative)
            .top(Length::Px(offset))
    }
    fn show_board(&self, id: arkret_sdk::SpaceId) {
        let (x, y) = self.pointer.get();
        self.board_motion
            .revise(|v| *v = Some((id, y - self.origin.get().1)));
        let target = self.hit(x, y).and_then(|landing| match landing {
            Landing::Board { id, after } => Some((id, after)),
            _ => None,
        });
        if target != self.board_target.get_untracked() {
            self.board_target.revise(|v| *v = target);
        }
    }

    fn show_card(&self) {
        let Some((DragSubject::Card(card), _)) = self.subject.borrow().clone() else {
            return;
        };
        let source = self
            .rects
            .borrow()
            .iter()
            .find_map(|(target, r)| match target {
                Landing::Card { id, .. } if id == &card.card_id => Some(*r),
                _ => None,
            });
        let Some(mut rect) = source else { return };
        let (x, y) = self.pointer.get();
        let (ox, oy) = self.origin.get();
        rect.x += x - ox;
        rect.y += y - oy;
        let slot = self
            .card_slot(&card.card_id, x, y)
            .map(|s| (s, rect.height));
        if slot != self.slot.get_untracked() {
            self.slot.revise(|v| *v = slot);
        }
        self.preview.revise(|v| *v = Some((card.card_id, rect)));
    }

    pub(super) fn placeholder(
        &self,
        scope: &Scope,
        column: String,
        before: Option<String>,
    ) -> View {
        let slot = self.slot;
        let height = scope.bond(move || {
            slot.get()
                .and_then(|(s, h)| (s.column == column && s.before == before).then_some(h))
        });
        reactive_distinct(height, |_, height| match height {
            Some(h) => Box::new(
                glory::ui::view()
                    .class("board-card-placeholder")
                    .style(glory::style::Style::new().height(glory::style::Length::Px(h))),
            ),
            None => empty(),
        })
    }

    fn clear(&self) {
        self.subject.borrow_mut().take();
        self.lists.clear();
        if self.preview.get_untracked().is_some() {
            self.preview.revise(|v| *v = None);
        }
        if self.slot.get_untracked().is_some() {
            self.slot.revise(|v| *v = None);
        }
        if self.board_motion.is_alive() && self.board_motion.get_untracked().is_some() {
            self.board_motion.revise(|v| *v = None);
        }
        if self.board_target.is_alive() && self.board_target.get_untracked().is_some() {
            self.board_target.revise(|target| *target = None);
        }
        self.pending_drop.set(None);
        let c = self.board.controller;
        c.dragging_card.revise(|v| *v = None);
        c.dragging_column.revise(|v| *v = None);
        c.drop_target_column.revise(|v| *v = None);
    }
    fn finish(&self, x: f64, y: f64) {
        if self.owner.upgrade().is_none() {
            return;
        }
        let Some((subject, board_id)) = self.subject.borrow_mut().take() else {
            return;
        };
        // Board order belongs to the Realm. Its gesture remains valid when
        // navigation chooses a different Board while a receipt is applied.
        // Card/List moves still belong to their captured Board.
        if !matches!(&subject, DragSubject::Board(_))
            && self.board.controller.selected_board.get_untracked() != board_id
        {
            self.clear();
            return;
        }
        let target = self.hit(x, y);
        let slot = match &subject {
            DragSubject::Card(card) => self.card_slot(&card.card_id, x, y),
            _ => None,
        };
        let list_slot = match &subject {
            DragSubject::Column(column) if self.lists.preview.get_untracked().is_some() => {
                self.list_slot(&column.column_id, x, y)
            }
            _ => None,
        };
        self.clear();
        match subject {
            DragSubject::Board(id) => {
                if let Some(Landing::Board { id: target, after }) = target {
                    if self.shared_order.get() {
                        self.board.move_board_default(&id, &target, after);
                    } else {
                        self.board.move_board(&id, &target, after);
                    }
                }
            }
            DragSubject::Card(card) => {
                let Some(board_id) = board_id else {
                    return;
                };
                let Some(slot) = slot else {
                    return;
                };
                let columns = self.board.columns.get_untracked();
                let Some(destination) = columns.iter().find(|c| c.id == slot.column) else {
                    return;
                };
                let cards = destination
                    .cards
                    .iter()
                    .filter(|c| c.lifecycle == StrandLifecycleState::Active && c.id != card.card_id)
                    .collect::<Vec<_>>();
                let index = match slot.before {
                    Some(id) => {
                        let Some(index) = cards.iter().position(|c| c.id == id) else {
                            return;
                        };
                        index
                    }
                    None => cards.len(),
                };
                let neighbours = ColumnNeighbours {
                    prev_rank: index.checked_sub(1).map(|i| cards[i].rank.clone()),
                    next_rank: cards.get(index).map(|c| c.rank.clone()),
                };
                if slot.column == card.from_column_id
                    && neighbours
                        .prev_rank
                        .as_ref()
                        .is_none_or(|r| r < &card.from_rank)
                    && neighbours
                        .next_rank
                        .as_ref()
                        .is_none_or(|r| r > &card.from_rank)
                {
                    return;
                }
                let column = slot.column;
                dispatch_strand_position_move(
                    self.board.app.clone(),
                    self.board.app.base_url.get_untracked(),
                    self.board.app.token,
                    self.board.realm.clone(),
                    board_id.to_string(),
                    self.board.principal.to_string(),
                    card,
                    column,
                    neighbours,
                    self.board.app.state_store.clone(),
                    self.board.controller.board_status,
                );
            }
            DragSubject::Column(column) => {
                if let Some(before) = list_slot {
                    self.board.move_column(&column.column_id, before.as_deref());
                }
            }
        }
    }
    pub(super) fn event(self: &Rc<Self>, event: Event, subject: DragSubject) {
        let Event::Drag { phase, x, y, .. } = event else {
            return;
        };
        match phase {
            DragPhase::Start => {
                let Some(scope) = self.owner.upgrade() else {
                    return;
                };
                self.clear();
                self.origin.set((x, y));
                self.pointer.set((x, y));
                self.rects.borrow_mut().clear();
                self.ticket.set(self.ticket.get().wrapping_add(1));
                let ticket = self.ticket.get();
                *self.subject.borrow_mut() = Some((
                    subject.clone(),
                    self.board.controller.selected_board.get_untracked(),
                ));
                if matches!(&subject, DragSubject::Column(_)) {
                    self.track_list_viewport(&scope, ticket);
                }
                match subject {
                    DragSubject::Board(_) => {}
                    DragSubject::Card(card) => self
                        .board
                        .controller
                        .dragging_card
                        .revise(|value| *value = Some(card)),
                    DragSubject::Column(column) => self
                        .board
                        .controller
                        .dragging_column
                        .revise(|value| *value = Some(column)),
                };
                let targets = self
                    .targets
                    .borrow()
                    .iter()
                    .filter_map(std::rc::Weak::upgrade)
                    .filter_map(|target| {
                        target
                            .node
                            .get_untracked()
                            .map(|node| (node, target.landing.clone()))
                    })
                    .collect::<Vec<_>>();
                self.remaining.set(targets.len());
                for (node, landing) in targets {
                    let state = self.clone();
                    let result = scope.request(Query::Bounds(node), move |result| {
                        if state.ticket.get() != ticket || state.owner.upgrade().is_none() {
                            return;
                        }
                        if let Ok(QueryValue::Bounds(rect)) = result {
                            state.rects.borrow_mut().push((landing.clone(), rect));
                        }
                        state.remaining.set(state.remaining.get().saturating_sub(1));
                        if state.remaining.get() == 0 {
                            state.show_preview();
                        }
                        if state.remaining.get() == 0
                            && let Some((x, y)) = state.pending_drop.take()
                        {
                            state.finish(x, y);
                        }
                    });
                    if result.is_err() {
                        self.remaining.set(self.remaining.get().saturating_sub(1));
                    }
                }
            }
            DragPhase::Move => {
                self.pointer.set((x, y));
                if self.remaining.get() == 0 {
                    self.show_preview();
                }
                if matches!(
                    self.subject.borrow().as_ref(),
                    Some((DragSubject::Column(_), _))
                ) {
                    return;
                }
                if matches!(subject, DragSubject::Board(_)) {
                    return;
                }
                let landing = self.hit(x, y);
                let column = landing.and_then(|target| match target {
                    Landing::Board { .. } => None,
                    Landing::Card { column, .. } | Landing::Column { column, .. } => Some(column),
                });
                if self.board.controller.drop_target_column.get_untracked() != column {
                    self.board
                        .controller
                        .drop_target_column
                        .revise(|value| *value = column);
                }
            }
            DragPhase::Drop => {
                if self.remaining.get() > 0 {
                    self.pending_drop.set(Some((x, y)));
                } else {
                    self.finish(x, y);
                }
            }
            DragPhase::Cancel => {
                self.ticket.set(self.ticket.get().wrapping_add(1));
                self.clear();
            }
        }
    }
}
