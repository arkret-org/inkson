//! Original application icon geometry, rendered by both adapters.
use glory::prelude::*;
use glory::render::{
    GraphicPoint as Point, GraphicProps, GraphicStroke, PathCommand as Cmd, StrokeCap,
};
use glory::style::Color;

use crate::presentation::View;
fn point(value: kurbo::Point) -> Point {
    Point::new(value.x, value.y)
}
pub fn path_commands(path: &str) -> Vec<Cmd> {
    let Ok(path) = kurbo::BezPath::from_svg(path) else {
        return Vec::new();
    };
    let mut current = kurbo::Point::ZERO;
    let mut start = current;
    let mut commands = Vec::new();
    for element in path.elements() {
        match *element {
            kurbo::PathEl::MoveTo(p) => {
                commands.push(Cmd::Move(point(p)));
                current = p;
                start = p;
            }
            kurbo::PathEl::LineTo(p) => {
                commands.push(Cmd::Line(point(p)));
                current = p;
            }
            kurbo::PathEl::QuadTo(p, end) => {
                let first = current + (p - current) * (2.0 / 3.0);
                let second = end + (p - end) * (2.0 / 3.0);
                commands.push(Cmd::Cubic {
                    first: point(first),
                    second: point(second),
                    end: point(end),
                });
                current = end;
            }
            kurbo::PathEl::CurveTo(first, second, end) => {
                commands.push(Cmd::Cubic {
                    first: point(first),
                    second: point(second),
                    end: point(end),
                });
                current = end;
            }
            kurbo::PathEl::ClosePath => {
                commands.push(Cmd::Close);
                current = start;
            }
        }
    }
    commands
}
pub fn ui_icon(name: &str) -> View {
    icon(name, "ui-icon", true)
}
pub fn rail_icon(name: &str) -> View {
    ui_icon_with_class(name, "ui-icon rail-icon")
}
pub fn ui_icon_with_class(name: &str, class: &str) -> View {
    icon(name, class, false)
}
// Only static paths from the closed icon table enter this cache. Dynamic
// diagrams retain their normal lifetime and never expand the map.
fn icon_commands(path: &'static str) -> Vec<Cmd> {
    thread_local! {
        static GEOMETRY: std::cell::RefCell<std::collections::HashMap<&'static str, Vec<Cmd>>> = std::cell::RefCell::default();
    }
    GEOMETRY.with_borrow_mut(|paths| {
        paths
            .entry(path)
            .or_insert_with(|| path_commands(path))
            .clone()
    })
}

fn icon(name: &str, class: &str, fixed_size: bool) -> View {
    let path = match name {
        "archive" => "M21 8v13H3V8M1 3h22v5H1V3Zm9 9h4",
        "activity" => "M3 12h4l3 7 4-14 3 7h4",
        "at-sign" => "M16 8v5a3 3 0 0 0 6 0v-1a10 10 0 1 0-4 8M16 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z",
        "grip-vertical" => "M9 6h.01M15 6h.01M9 12h.01M15 12h.01M9 18h.01M15 18h.01",
        "help-circle" => {
            "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm-3 7a3 3 0 1 1 5 2.24C12 12.5 12 13 12 14m0 3h.01"
        }
        "alert" => {
            "M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0ZM12 9v4m0 4h.01"
        }
        "bell" => "M6 8a6 6 0 0 1 12 0c0 7 3 7 3 9H3c0-2 3-2 3-9m4 13a2 2 0 0 0 4 0",
        "bot" => {
            "M12 8V4m-4 0h8M5 8h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Zm4 5h.01M15 13h.01M9 17h6"
        }
        "board" => "M3 3h18v18H3V3Zm6 0v18m6-18v18M3 9h18",
        "calendar" => {
            "M8 2v4M16 2v4M3 10h18M5 4h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z"
        }
        "circle-plus" => "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM8 12h8m-4-4v8",
        "check" => "M20 6 9 17l-5-5",
        "chevron-down" => "m6 9 6 6 6-6",
        "chevron-left" => "m15 18-6-6 6-6",
        "chevron-right" => "m9 18 6-6-6-6",
        "chevron-up" => "m18 15-6-6-6 6",
        "copy" => "M8 4h8l4 4v8a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2V4Zm8 0v4h4M4 8v12a2 2 0 0 0 2 2h8",
        "download" => "M12 3v12m0 0 5-5m-5 5-5-5M5 21h14",
        "file" => "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Zm0 0v6h6",
        "folder" => "M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z",
        "folder-open" => {
            "M3 17V7a2 2 0 0 1 2-2h5l2 2h6a2 2 0 0 1 2 2v1M3 17l4-7h14l-3 9H5a2 2 0 0 1-2-2Z"
        }
        "grid-2x2" => {
            "M4 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm11 0h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1ZM4 14h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1Zm11 0h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1Z"
        }
        "globe" => {
            "M2 12h20M12 2a15.3 15.3 0 0 1 0 20M12 2a15.3 15.3 0 0 0 0 20M4.93 4.93A16.1 16.1 0 0 0 19.07 19.07M19.07 4.93A16.1 16.1 0 0 1 4.93 19.07"
        }
        "home" => {
            "M3 10.5 9.5 4a3 3 0 0 1 5 0L21 10.5M5 9.5V20a1 1 0 0 0 1 1h4v-6h4v6h4a1 1 0 0 0 1-1V9.5"
        }
        "image" => {
            "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5Zm3 13 5-6 4 5 2-3 3 4M8 8.5h.01"
        }
        "inbox" => "M22 12h-6l-2 3h-4l-2-3H2m20 0v7a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-7l3-8h14Z",
        "key" => "M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-2.8-2.8L20 2h2v2l-8.4 8.4ZM7 17h.01",
        "keyboard" => {
            "M10 8h.01M14 8h.01M18 8h.01M6 8h.01M8 12h.01M12 12h.01M16 12h.01M20 12h.01M7 16h10M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z"
        }
        "lock" => "M6 10V8a6 6 0 0 1 12 0v2M5 10h14v10H5V10Zm7 4v2",
        "log-out" => "M9 5H5a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h4M9 12h12m-4-4 4 4-4 4",
        "log-out-all" => {
            "M8 3H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h4M12 6H8a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4M12 12h10m-4-4 4 4-4 4"
        }
        "user-plus" => {
            "M15 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M12 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0Zm7 1v6m-3-3h6"
        }
        "menu" => "M4 6h16M4 12h16M4 18h16",
        "maximize" => "M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7",
        "minimize" => "M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7",
        "message" => "M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4Z",
        "more-horizontal" => "M5 12h.01M12 12h.01M19 12h.01",
        "moon" => "M21 12.8A8.5 8.5 0 1 1 11.2 3a6.5 6.5 0 0 0 9.8 9.8Z",
        "phone" => {
            "M22 16.92v3a2 2 0 0 1-2.18 2 19.8 19.8 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.12 4.18 2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.12.9.32 1.78.6 2.63a2 2 0 0 1-.45 2.11L8 9.71a16 16 0 0 0 6.29 6.29l1.25-1.25a2 2 0 0 1 2.11-.45c.85.28 1.73.48 2.63.6A2 2 0 0 1 22 16.92Z"
        }
        "pin" => {
            "M12 17v5M5 17h14v-2.76a2 2 0 0 0-1.11-1.79l-1.78-.89A2 2 0 0 1 15 9.76V5h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76a2 2 0 0 1-1.11 1.79l-1.78.89A2 2 0 0 0 5 14.24Z"
        }
        "plus" => "M12 5v14M5 12h14",
        "qr-code" => {
            "M3 3h6v6H3V3Zm12 0h6v6h-6V3ZM3 15h6v6H3v-6Zm12 0h2v2h-2v-2Zm4 0h2v2h-2v-2Zm-4 4h2v2h-2v-2Zm4 0h2v2h-2v-2Z"
        }
        "panel-left-close" => {
            "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5Zm6-2v18m6-6-3-3 3-3"
        }
        "panel-left-open" => {
            "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5Zm6-2v18m3 6 3-3-3-3"
        }
        "panel-right-close" => {
            "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5Zm12-2v18m-6-6 3-3-3-3"
        }
        "panel-right-open" => {
            "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5Zm12-2v18m-3 6-3-3 3-3"
        }
        "refresh" => "M21 12a9 9 0 0 1-15.5 6.3L3 16m0 0v5h5M3 12A9 9 0 0 1 18.5 5.7L21 8m0 0V3h-5",
        "search" => "m21 21-4.35-4.35M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16Z",
        "server" => {
            "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Zm0 0v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"
        }
        "share" => "M4 12v7a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-7M12 16V4m0 0 5 5m-5-5-5 5",
        "settings" => {
            "M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 1.55V21a2 2 0 1 1-4 0v-.09a1.7 1.7 0 0 0-1-1.55 1.7 1.7 0 0 0-1.88.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.55-1H3a2 2 0 1 1 0-4h.09a1.7 1.7 0 0 0 1.55-1 1.7 1.7 0 0 0-.34-1.88l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.55V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1 1.55 1.7 1.7 0 0 0 1.88-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.4 9c.25.6.82 1 1.55 1H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.55 1Z"
        }
        "shield-check" => {
            "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.68 0C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.5 3.8 17 5 19 5a1 1 0 0 1 1 1v7ZM9 12l2 2 4-4"
        }
        "shield-off" => {
            "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.68 0C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.5 3.8 17 5 19 5a1 1 0 0 1 1 1v7ZM3 3l18 18"
        }
        "shield-question" => {
            "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.68 0C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.5 3.8 17 5 19 5a1 1 0 0 1 1 1v7ZM10 9a2 2 0 0 1 4 0c0 2-2 2-2 4v1m0 3h.01"
        }
        "mic" => "M9 6a3 3 0 0 1 6 0v6a3 3 0 0 1-6 0ZM5 11v1a7 7 0 0 0 14 0v-1M12 19v3m-4 0h8",
        "mic-off" => {
            "m3 3 18 18M9 9v3a3 3 0 0 0 5 2M10 3.7a3 3 0 0 1 5 2.3v4M5 11v1a7 7 0 0 0 12 5m2-3v-3M12 19v3m-4 0h8"
        }
        "video-off" => {
            "M3 3l18 18M3 7v10a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2M9 5h4a2 2 0 0 1 2 2v3l6-3v9l-3-2"
        }
        "screen-share" => "M8 20h8m-4-4v4M3 4h18v12H3ZM12 13V7m-3 3 3-3 3 3",
        "record" => "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm0 5a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z",
        "captions" => {
            "M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Zm6 5a3 3 0 1 0 0 4m8-4a3 3 0 1 0 0 4"
        }
        "phone-down" => {
            "M2 13c4-7 16-7 20 0v3a1 1 0 0 1-1 1l-4-1v-3a13 13 0 0 0-10 0v3l-4 1a1 1 0 0 1-1-1Z"
        }
        "monitor" => "M3 4h18v12H3V4Zm7 16h4m-7 0h10",
        "sun" => {
            "M12 1v2m0 18v2M4.22 4.22l1.42 1.42m12.72 12.72 1.42 1.42M1 12h2m18 0h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10Z"
        }
        "unlock" => "M7 10V8a5 5 0 0 1 9.58-2M5 10h14v10H5V10Zm7 4v2",
        "user" => "M20 21a8 8 0 0 0-16 0M12 13a5 5 0 1 0 0-10 5 5 0 0 0 0 10Z",
        "users" => {
            "M16 21a6 6 0 0 0-12 0M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm12 10a5 5 0 0 0-5-5M17 3.3a4 4 0 0 1 0 7.4"
        }
        "video" => {
            "M15 10 21 7v10l-6-3M5 5h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z"
        }
        "x" => "M18 6 6 18M6 6l12 12",
        _ => "M12 5v14M5 12h14",
    };

    Box::new(
        glory::ui::graphic()
            .class(class.to_owned())
            .drawing(GraphicProps {
                width: 24.0,
                height: 24.0,
                commands: icon_commands(path),
                stroke: Some(GraphicStroke {
                    color: Color(100, 116, 139, 255),
                    width: 2.0,
                    cap: StrokeCap::Round,
                }),
                ..Default::default()
            })
            .style(if fixed_size {
                Style::new()
                    .width(Length::Px(16.0))
                    .height(Length::Px(16.0))
            } else {
                Style::new()
            }),
    )
}
