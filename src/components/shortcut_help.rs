//! Context-grouped reference for shortcuts implemented by the shell and controls.
use std::rc::Rc;

use glory::prelude::*;

use crate::presentation::widgets::{heading, line, paragraph, reactive, stack};
use crate::presentation::{InksonContext, View};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutEntry {
    pub bindings: &'static [&'static [&'static str]],
    pub description_key: &'static str,
    pub group: &'static str,
}

pub fn default_shortcuts() -> Vec<ShortcutEntry> {
    let mut entries = vec![
        ShortcutEntry {
            group: "general",
            bindings: &[&["?"], &["Mod", "/"]],
            description_key: "shortcuts.list.help",
        },
        ShortcutEntry {
            group: "general",
            bindings: &[&["Mod", "K"]],
            description_key: "shortcuts.list.palette",
        },
        ShortcutEntry {
            group: "general",
            bindings: &[&["Mod", "F"]],
            description_key: "shortcuts.list.search",
        },
        ShortcutEntry {
            group: "general",
            bindings: &[&["Esc"]],
            description_key: "shortcuts.list.dismiss",
        },
        ShortcutEntry {
            group: "navigation",
            bindings: &[&["Tab"]],
            description_key: "shortcuts.list.focus_next",
        },
        ShortcutEntry {
            group: "navigation",
            bindings: &[&["Shift", "Tab"]],
            description_key: "shortcuts.list.focus_previous",
        },
        ShortcutEntry {
            group: "navigation",
            bindings: &[&["Enter"]],
            description_key: "shortcuts.list.activate",
        },
        ShortcutEntry {
            group: "messages",
            bindings: &[&["Enter"]],
            description_key: "shortcuts.list.send",
        },
        ShortcutEntry {
            group: "messages",
            bindings: &[&["Shift", "Enter"]],
            description_key: "shortcuts.list.newline",
        },
        ShortcutEntry {
            group: "messages",
            bindings: &[&["Mod", "Enter"]],
            description_key: "shortcuts.list.send_alias",
        },
        ShortcutEntry {
            group: "menus",
            bindings: &[&["↑"], &["↓"]],
            description_key: "shortcuts.list.options",
        },
        ShortcutEntry {
            group: "menus",
            bindings: &[&["Enter"]],
            description_key: "shortcuts.list.choose",
        },
        ShortcutEntry {
            group: "menus",
            bindings: &[&["Esc"]],
            description_key: "shortcuts.list.cancel",
        },
    ];
    if cfg!(target_arch = "wasm32") {
        entries.push(ShortcutEntry {
            group: "general",
            bindings: &[&["Mod", "Shift", "F"]],
            description_key: "shortcuts.list.search_typing",
        });
        entries.extend([
            ShortcutEntry {
                group: "formatting",
                bindings: &[&["Mod", "B"]],
                description_key: "shortcuts.list.bold",
            },
            ShortcutEntry {
                group: "formatting",
                bindings: &[&["Mod", "I"]],
                description_key: "shortcuts.list.italic",
            },
            ShortcutEntry {
                group: "formatting",
                bindings: &[&["Mod", "E"]],
                description_key: "shortcuts.list.code",
            },
        ]);
    }
    entries
}

fn primary_modifier() -> &'static str {
    #[cfg(target_arch = "wasm32")]
    let apple = web_sys::window()
        .and_then(|window| window.navigator().platform().ok())
        .is_some_and(|platform| {
            ["Mac", "iPhone", "iPad"]
                .iter()
                .any(|name| platform.contains(name))
        });
    #[cfg(not(target_arch = "wasm32"))]
    let apple = cfg!(target_os = "macos");
    if apple { "Cmd" } else { "Ctrl" }
}

fn display_chord(keys: &[&str], modifier: &str) -> String {
    keys.iter()
        .map(|key| if *key == "Mod" { modifier } else { key })
        .collect::<Vec<_>>()
        .join(" + ")
}

pub fn key_event_is_help_trigger(key: &str) -> bool {
    key == "?"
}

pub fn target_is_text_input(tag: Option<&str>, contenteditable: bool) -> bool {
    contenteditable
        || matches!(
            tag.map(str::to_ascii_lowercase).as_deref(),
            Some("input") | Some("textarea") | Some("select")
        )
}

pub fn shortcut_help_overlay(
    scope: &Scope,
    context: Rc<InksonContext>,
    visible: Cage<bool>,
) -> View {
    let locale = context.locale;
    reactive(
        scope.bond(move || (visible.get(), locale.get())),
        move |scope, (is_visible, _)| {
            if !is_visible {
                return Box::new(widget(|_| Ok(())));
            }
            let dismiss = Box::new(
                sapid::button()
                    .unstyled()
                    .class("btn icon shortcut-help-close")
                    .name(context.translated(scope, "common.close"))
                    .fill(crate::components::ui_icon("x"))
                    .on_press(move || visible.revise(|value| *value = false)),
            ) as View;
            let entries = default_shortcuts();
            let modifier = primary_modifier();
            let groups = ["general", "navigation", "messages", "menus", "formatting"]
                .into_iter()
                .filter_map(|group| {
                    let rows: Vec<_> = entries
                        .iter()
                        .filter(|entry| entry.group == group)
                        .map(|entry| {
                            let mut keys = vec![];
                            for (index, binding) in entry.bindings.iter().enumerate() {
                                if index > 0 {
                                    keys.push(paragraph(
                                        "shortcut-help-or muted",
                                        context.translated(scope, "shortcuts.or"),
                                    ));
                                }
                                keys.push(Box::new(
                                    sapid::kbd()
                                        .unstyled()
                                        .class("shortcut-help-chord")
                                        .content(display_chord(binding, modifier)),
                                ) as View);
                            }
                            line(
                                "shortcut-help-row",
                                vec![
                                    line("shortcut-help-keys", keys),
                                    paragraph(
                                        "shortcut-help-description",
                                        context.translated(scope, entry.description_key),
                                    ),
                                ],
                            )
                        })
                        .collect();
                    (!rows.is_empty()).then(|| {
                        stack(
                            format!("shortcut-help-section shortcut-help-section-{group}"),
                            vec![
                                heading(
                                    3,
                                    "shortcut-help-section-title",
                                    context.translated(scope, format!("shortcuts.group.{group}")),
                                ),
                                stack("shortcut-help-section-rows", rows),
                            ],
                        )
                    })
                })
                .collect();
            let content = stack(
                "shortcut-help-content",
                vec![
                    line(
                        "shortcut-help-card-head",
                        vec![
                            heading(2, "", context.translated(scope, "shortcuts.title")),
                            dismiss,
                        ],
                    ),
                    stack(
                        "shortcut-help-scroll",
                        vec![
                            paragraph(
                                "muted shortcut-help-note",
                                context.translated(scope, "shortcuts.context_note"),
                            ),
                            stack("shortcut-help-list", groups),
                        ],
                    ),
                ],
            );
            let mut content = Some(content);
            Box::new(
                sapid::dialog("shortcut-help")
                    .unstyled()
                    .class("shortcut-help-card")
                    .name(context.translated(scope, "shortcuts.title"))
                    .show_trigger(false)
                    .show_close(false)
                    .open(true)
                    .on_dismiss(move |_| visible.revise(|value| *value = false))
                    .content(move || {
                        content
                            .take()
                            .unwrap_or_else(|| Box::new(widget(|_| Ok(()))))
                    }),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn question_mark_triggers_help() {
        assert!(key_event_is_help_trigger("?"));
        for key in ["/", "Slash", "Escape"] {
            assert!(!key_event_is_help_trigger(key));
        }
    }
    #[test]
    fn text_input_targets_suppress_overlay() {
        for tag in ["input", "TEXTAREA", "select"] {
            assert!(target_is_text_input(Some(tag), false));
        }
        assert!(target_is_text_input(Some("div"), true));
        assert!(!target_is_text_input(Some("body"), false));
        assert!(!target_is_text_input(None, false));
    }
    #[test]
    fn modifier_is_resolved_once_per_platform_without_duplicate_actions() {
        assert_eq!(
            display_chord(&["Mod", "Shift", "F"], "Ctrl"),
            "Ctrl + Shift + F"
        );
        assert_eq!(display_chord(&["Mod", "K"], "Cmd"), "Cmd + K");
        let entries = default_shortcuts();
        let help: Vec<_> = entries
            .iter()
            .filter(|entry| entry.description_key == "shortcuts.list.help")
            .collect();
        assert_eq!(help.len(), 1);
        assert_eq!(help[0].bindings, &[&["?"][..], &["Mod", "/"][..]]);
        assert!(
            entries
                .iter()
                .any(|entry| entry.bindings == &[&["Shift", "Enter"][..]])
        );
    }
}
