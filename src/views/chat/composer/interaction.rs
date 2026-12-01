use std::sync::atomic::{AtomicU32, Ordering};

use glory::render::{Action, TextSelection};

use super::*;
use crate::messaging::mentions::MentionCandidate;

static NEXT_EDITOR: AtomicU32 = AtomicU32::new(1);

fn formatted(
    controller: ChatController,
    value: &str,
    mut selection: TextSelection,
    kind: &str,
) -> Option<glory::ui::markdown::Edit> {
    use glory::ui::markdown::{Command, edit};
    let selected = value.get(selection.byte_range(value).ok()?)?;
    if selected.trim().is_empty() || controller.draft.get_untracked() != value {
        return None;
    }
    let command = match kind {
        "bold" | "italic" => {
            selection.start += selected[..selected.len() - selected.trim_start().len()]
                .encode_utf16()
                .count();
            selection.end -= selected[selected.trim_end().len()..].encode_utf16().count();
            if kind == "bold" {
                Command::Bold
            } else {
                Command::Italic
            }
        }
        "code" if selected.contains('\n') => Command::CodeBlock,
        "code" => Command::InlineCode,
        _ => return None,
    };
    let result = edit(value, selection, &command).ok()?;
    let mut picker = controller.mention_picker_state.get_untracked();
    let recipients = picker.bound_candidates(value);
    picker.edit(value, &result.value);
    (recipients == picker.bound_candidates(&result.value)).then_some(result)
}

#[derive(Clone, Copy)]
pub(super) struct Editor {
    pub id: u32,
    restore: Cage<Option<(String, TextSelection)>>,
    #[cfg(not(target_arch = "wasm32"))]
    pub composing: Cage<bool>,
}

impl Editor {
    #[cfg(target_arch = "wasm32")]
    pub fn formatting_tools(self, scope: &Scope, app: &crate::presentation::InksonContext) -> View {
        Box::new(format_tools(
            scope,
            app,
            "composer-format-tools",
            |_| true.into(),
            move |kind| browser::format_selection(self.id, kind),
        ))
    }

    pub fn new(
        scope: &Scope,
        controller: ChatController,
        node: Cage<Option<glory::render::NodeId>>,
        context: Bond<ChatComposerContext>,
    ) -> Self {
        let editor = Self {
            id: NEXT_EDITOR.fetch_add(1, Ordering::Relaxed),
            restore: scope.cage(None),
            #[cfg(not(target_arch = "wasm32"))]
            composing: scope.cage(false),
        };
        let owner = scope.downgrade();
        scope.effect(move || {
            let Some((value, selection)) = editor.restore.get() else {
                return;
            };
            editor.restore.revise(|v| *v = None);
            if let (Some(owner), Some(node)) = (owner.upgrade(), node.get_untracked()) {
                let _ = owner.set_input_value(node, value);
                let _ = owner.action(Action::Focus(node));
                let _ = owner.set_input_selection(node, selection);
            }
        });
        #[cfg(target_arch = "wasm32")]
        browser::install(scope, editor, controller, context);
        #[cfg(not(target_arch = "wasm32"))]
        let _ = (controller, context);
        editor
    }

    fn selection(self, value: &str) -> Option<std::ops::Range<usize>> {
        #[cfg(target_arch = "wasm32")]
        {
            let positions = browser::selection(self.id, value);
            let [start, end] = positions.as_slice() else {
                return None;
            };
            TextSelection {
                start: *start as usize,
                end: *end as usize,
                direction: Default::default(),
            }
            .byte_range(value)
            .ok()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = value;
            None
        }
    }

    pub fn update_token(
        self,
        controller: ChatController,
        enabled: bool,
        previous: &str,
        value: &str,
    ) {
        let caret = self.selection(value).map(|r| r.end).unwrap_or_else(|| {
            // Hosts without selection observations still report the changed value.
            let suffix: usize = previous
                .chars()
                .rev()
                .zip(value.chars().rev())
                .take_while(|(old, new)| old == new)
                .map(|(_, ch)| ch.len_utf8())
                .sum();
            value.len() - suffix
        });
        sync_token(controller, enabled, value, caret);
    }

    pub fn start_mention(self, controller: ChatController) {
        let value = controller.draft.get_untracked();
        let range = self.selection(&value).unwrap_or(value.len()..value.len());
        let mut updated = value.clone();
        let separator = value[..range.start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let marker = if separator { " @" } else { "@" };
        updated.replace_range(range.clone(), marker);
        let caret = range.start + marker.len();
        controller.mention_picker_state.revise(|picker| {
            picker.edit(&value, &updated);
            picker.set_active_token(String::new(), caret - 1, caret);
        });
        self.apply(controller, updated, caret);
    }

    pub fn select(self, controller: ChatController, candidate: MentionCandidate) {
        let value = controller.draft.get_untracked();
        let picker = controller.mention_picker_state.get_untracked();
        let Some((start, end)) = picker.active_range.filter(|_| picker.open) else {
            return;
        };
        if value.get(start..end).and_then(|s| s.strip_prefix('@')) != Some(picker.query.as_str()) {
            return;
        }
        let updated = controller.mention_picker_state.revise(|picker| {
            let updated = picker.select(candidate, &value, Some((start, end)));
            picker.close();
            updated
        });
        let mut caret = updated.len() - (value.len() - end);
        if let Some(space) = updated[caret..]
            .chars()
            .next()
            .filter(|ch| matches!(ch, ' ' | '\t'))
        {
            caret += space.len_utf8();
        }
        self.apply(controller, updated, caret);
    }

    fn apply(self, controller: ChatController, value: String, caret: usize) {
        let offset = value[..caret].encode_utf16().count();
        controller.update_draft(value.clone());
        let selection = TextSelection {
            start: offset,
            end: offset,
            ..Default::default()
        };
        self.restore.revise(|v| *v = Some((value, selection)));
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn native_input_host(
        self,
        scope: &Scope,
        app: Rc<crate::presentation::InksonContext>,
        controller: ChatController,
        context: Bond<ChatComposerContext>,
        node: Cage<Option<glory::render::NodeId>>,
        available: Cage<bool>,
        mut children: Vec<View>,
    ) -> View {
        let target = controller.draft_strand_id.get_untracked();
        let valid = arkret_sdk::StrandId::new(target.clone()).is_ok();
        let eligible = scope.bond(move || {
            valid
                && available.get()
                && controller.selected_channel.get() == target
                && !controller.attachment_menu_open.get()
                && !self.composing.get()
                && controller.draft.with(|draft| !draft.is_empty())
        });
        let selection = scope.cage(None::<TextSelection>);
        let position = scope.cage(None::<native_selection::Placement>);
        let toolbar_node = scope.cage(None);
        scope.effect(move || {
            if selection.get().is_some()
                && controller.mention_picker_state.with_untracked(|p| p.open)
            {
                controller
                    .mention_picker_state
                    .revise(|picker| picker.close());
            }
        });
        let class = scope.bond(move || {
            if eligible.get() && position.get().is_some() && selection.get().is_some() {
                "composer-format-tools has-selection"
            } else {
                "composer-format-tools"
            }
            .to_owned()
        });
        let owner = scope.downgrade();
        let edit_app = app.clone();
        let tools = format_tools(
            scope,
            &app,
            class,
            |kind| {
                scope
                    .bond(move || {
                        eligible.get()
                            && selection.get().is_some_and(|range| {
                                controller.draft.with(|value| {
                                    formatted(controller, value, range, kind).is_some()
                                })
                            })
                    })
                    .into()
            },
            move |kind| {
                let (Some(owner), Some(field)) = (owner.upgrade(), node.get_untracked()) else {
                    return;
                };
                if !eligible.get_untracked() {
                    return;
                }
                let value = controller.draft.get_untracked();
                let app = edit_app.clone();
                // Read again on activation: a keyboard or pointer selection can move
                // between the last visibility update and the button press.
                native_selection::query(&owner, field, move |range| {
                    if !eligible.get_untracked() {
                        return;
                    }
                    if let Some(edit) =
                        range.and_then(|range| formatted(controller, &value, range, kind))
                    {
                        edit_draft(
                            app,
                            controller,
                            &context.get_untracked(),
                            edit.value.clone(),
                            self,
                        );
                        self.restore
                            .revise(|v| *v = Some((edit.value, edit.selection)));
                    }
                });
            },
        );
        children.push(Box::new(tools.node_ref(toolbar_node).style_fn(move || {
            use glory::style::{Length, Style};
            let p = position.get().unwrap_or_default();
            Style::new().left(Length::Px(p.left)).top(Length::Px(p.top))
        })));
        #[cfg(feature = "desktop")]
        let measure = move |field| {
            native_selection::placement(
                app.native_renderer.borrow().as_ref()?,
                field,
                toolbar_node.get_untracked(),
            )
        };
        #[cfg(not(feature = "desktop"))]
        let measure = |_| None;
        native_selection::input_host(
            scope, node, eligible, selection, position, measure, children,
        )
    }
}

fn format_tools(
    scope: &Scope,
    app: &crate::presentation::InksonContext,
    class: impl Into<Vary<String>>,
    enabled: impl Fn(&'static str) -> Vary<bool>,
    on_format: impl Fn(&'static str) + Clone + 'static,
) -> glory::ui::View {
    let buttons: Vec<View> = [("bold", "B"), ("italic", "I"), ("code", "</>")]
        .into_iter()
        .map(|(kind, glyph)| {
            let on_format = on_format.clone();
            Box::new(
                sapid::button()
                    .unstyled()
                    .name(app.translated(scope, format!("chat.composer.format_{kind}")))
                    .class(format!("composer-format-button format-{kind}"))
                    .enabled(enabled(kind))
                    .fill(text().content(glyph))
                    .on_press(move || on_format(kind)),
            ) as View
        })
        .collect();
    view().class(class).fill(buttons)
}

fn sync_token(controller: ChatController, enabled: bool, value: &str, caret: usize) {
    let token = active_composer_mention_token(enabled, &value[..caret]);
    controller.mention_picker_state.revise(|picker| {
        if let Some((query, start, end)) = token {
            picker.set_active_token(query, start, end);
        } else {
            picker.close();
        }
    });
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use wasm_bindgen::prelude::*;

    use super::*;
    #[wasm_bindgen(module = "/src/views/chat/composer/interaction.js")]
    extern "C" {
        pub fn selection(id: u32, expected: &str) -> Vec<u32>;
        pub fn format_selection(id: u32, kind: &str);
        fn watch(id: u32, callback: &js_sys::Function, edit: &js_sys::Function)
        -> js_sys::Function;
    }

    pub(super) fn install(
        scope: &Scope,
        editor: Editor,
        controller: ChatController,
        context: Bond<ChatComposerContext>,
    ) {
        let callback = Closure::wrap(Box::new(move |dismiss: bool| {
            if dismiss {
                controller.mention_picker_state.revise(|p| p.close());
                controller.attachment_menu_open.revise(|open| *open = false);
            } else {
                let value = controller.draft.get_untracked();
                if let Some(range) = editor.selection(&value) {
                    sync_token(
                        controller,
                        context.get_untracked().mentions_enabled && range.is_empty(),
                        &value,
                        range.end,
                    );
                }
            }
        }) as Box<dyn FnMut(bool)>);
        let edit = Closure::wrap(Box::new(
            move |value: String, start: u32, end: u32, kind: String| {
                if controller.draft.get_untracked() != value {
                    return JsValue::UNDEFINED;
                }
                let selection = TextSelection {
                    start: start as usize,
                    end: end as usize,
                    ..Default::default()
                };
                let Some(edit) = formatted(controller, &value, selection, &kind) else {
                    return JsValue::NULL;
                };
                js_sys::Array::of3(
                    &edit.value.into(),
                    &(edit.selection.start as u32).into(),
                    &(edit.selection.end as u32).into(),
                )
                .into()
            },
        )
            as Box<dyn FnMut(String, u32, u32, String) -> JsValue>);
        let dispose = watch(
            editor.id,
            callback.as_ref().unchecked_ref(),
            edit.as_ref().unchecked_ref(),
        );
        scope
            .on_cleanup(move || {
                let _ = dispose.call0(&JsValue::UNDEFINED);
                drop(callback);
                drop(edit);
            })
            .unwrap_or_else(|err| scope.report_error(err));
    }
}
