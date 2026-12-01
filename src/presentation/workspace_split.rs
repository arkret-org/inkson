//! Shared size preference and interaction for the workspace navigation column.
use std::rc::Rc;

use glory::prelude::*;
use glory::render::{
    DragPhase, EventKind, FocusMode, Orientation, RangeCommand, RangeValue, SemanticId, Semantics,
};
use glory::style::{GridTrack, GridTracks, Length, Style};

use super::widgets::pane;
use super::{InksonContext, View};

const DEFAULT_WIDTH: f64 = 264.0;
const MIN_WIDTH: f64 = 200.0;
const MAX_WIDTH: f64 = 460.0;

#[cfg(not(target_arch = "wasm32"))]
fn preference_path(page: &str) -> std::path::PathBuf {
    crate::config::default_config_path().with_file_name(format!("workspace-{page}-width"))
}

fn saved_width(page: &str) -> f64 {
    #[cfg(target_arch = "wasm32")]
    let stored =
        crate::browser_storage::local_storage_get(&format!("inkson.workspace.{page}.width"));
    #[cfg(not(target_arch = "wasm32"))]
    let stored = std::fs::read_to_string(preference_path(page)).ok();
    stored
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|width| width.is_finite())
        .unwrap_or(DEFAULT_WIDTH)
        .clamp(MIN_WIDTH, MAX_WIDTH)
}

fn save_width(page: &str, width: f64) {
    #[cfg(target_arch = "wasm32")]
    crate::browser_storage::local_storage_set(
        &format!("inkson.workspace.{page}.width"),
        &width.to_string(),
    );
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Write;
        let path = preference_path(page);
        let directory = path.parent().unwrap_or(std::path::Path::new("."));
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(directory)?;
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            write!(file, "{width}")?;
            file.persist(&path)?;
            Ok(())
        };
        if let Err(error) = write() {
            tracing::warn!(%error, "could not save workspace sidebar width");
        }
    }
}

pub(crate) fn workspace_list_pane(
    scope: &Scope,
    context: &Rc<InksonContext>,
    page: &'static str,
    content: View,
) -> View {
    let width = scope.cage(saved_width(page));
    let drag_origin = scope.cage(None::<(f64, f64)>);
    let Ok(id) = SemanticId::new(format!("workspace-list-{page}")) else {
        return Box::new(pane(scope, context, false, None).fill(content));
    };
    let controls = id.clone();
    let locale = context.locale;
    let direction = move || {
        if locale.get_untracked().direction() == crate::i18n::TextDirection::Rtl {
            -1.0
        } else {
            1.0
        }
    };
    // Capture pointer presses on a dedicated surface so text selection and
    // native HTML dragging cannot cancel the resize. The separator owns keys.
    let pointer_surface = view()
        .class("workspace-divider-pointer")
        .semantics(Some(Box::new(Semantics {
            drag_capture: Some(glory::render::DragCapture::Press),
            ..Default::default()
        })))
        .on(EventKind::Drag, move |event| {
            let Event::Drag { phase, x, .. } = event else {
                return;
            };
            match phase {
                DragPhase::Start => drag_origin.revise(|v| *v = Some((x, width.get_untracked()))),
                DragPhase::Move | DragPhase::Drop => {
                    if let Some((start, initial)) = drag_origin.get_untracked() {
                        let next = (initial + direction() * (x - start))
                            .round()
                            .clamp(MIN_WIDTH, MAX_WIDTH);
                        width.revise(|v| *v = next);
                        if phase == DragPhase::Drop {
                            drag_origin.revise(|v| *v = None);
                            save_width(page, next);
                        }
                    }
                }
                DragPhase::Cancel => {
                    if let Some((_, initial)) = drag_origin.revise(Option::take) {
                        width.revise(|v| *v = initial);
                    }
                }
            }
        });
    let handle = view()
        .class("workspace-divider-keyboard")
        .role(Role::Separator)
        .focus(FocusMode::TabStop)
        .name(context.translated(scope, "app.sidebar.resize"))
        .semantics(scope.bond(move || {
            Some(Box::new(Semantics {
                controls: Some(controls.clone()),
                separator_axis: Some(Orientation::Vertical),
                splitter: Some(RangeValue {
                    min: MIN_WIDTH,
                    max: MAX_WIDTH,
                    value: width.get(),
                }),
                ..Default::default()
            }))
        }))
        .on(EventKind::Range, move |event| {
            let Event::Range { command, .. } = event else {
                return;
            };
            let current = width.get_untracked();
            let next = match command {
                RangeCommand::Minimum => MIN_WIDTH,
                RangeCommand::Maximum => MAX_WIDTH,
                RangeCommand::Decrease => current - 8.0 * direction(),
                RangeCommand::Increase => current + 8.0 * direction(),
                RangeCommand::PageDecrease => current - 40.0 * direction(),
                RangeCommand::PageIncrease => current + 40.0 * direction(),
                RangeCommand::Set(value) => value,
            }
            .round()
            .clamp(MIN_WIDTH, MAX_WIDTH);
            width.revise(|v| *v = next);
            save_width(page, next);
        });
    let divider = view()
        .class(scope.bond(move || {
            if drag_origin.get().is_some() {
                "workspace-divider is-dragging".to_owned()
            } else {
                "workspace-divider".to_owned()
            }
        }))
        .fill(vec![Box::new(handle) as View, Box::new(pointer_surface)]);
    let navigation = context.workspace_navigation.clone();
    Box::new(
        pane(scope, context, false, Some(id))
            .style(scope.bond(move || {
                if navigation.layout.mobile().get() {
                    Style::new()
                } else {
                    // Keep the list at its chosen width while the pane clips it.
                    let list_width = width.get();
                    Style::new()
                        .grid_columns(GridTracks::Tracks(vec![GridTrack::Px(list_width)]))
                        .width(Length::Px(if navigation.list_expanded.get() {
                            list_width
                        } else {
                            0.0
                        }))
                }
            }))
            .fill(vec![content, Box::new(divider)]),
    )
}
