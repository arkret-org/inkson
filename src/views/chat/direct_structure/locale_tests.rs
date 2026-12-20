use std::cell::RefCell;
use std::collections::BTreeMap;

use super::*;
use crate::i18n::UiLocale;
const RAW_TITLE: &str = "chat.direct_structure.new_chat {count} 原文";
const RAW_TOPIC: &str = "chat.direct_structure.archived_suffix {topic} 原始话题";
const ACTIONS: [&str; 13] = [
    "new_chat",
    "new_topic",
    "rename_chat",
    "archive_chat",
    "restore_chat",
    "place",
    "unplace",
    "reorder",
    "rename_topic_target",
    "reorder_topic",
    "archive_topic_target",
    "restore_topic_target",
    "delete_topic_target",
];
const ENGLISH: [&str; 13] = [
    "New Chat",
    "New Topic",
    "Rename Chat",
    "Archive Chat",
    "Restore Chat",
    "Move Chat to Topic",
    "Remove Chat from Topic",
    "Move Chat to end of Topic",
    "Rename Topic",
    "Move Topic to end",
    "Archive Topic",
    "Restore Topic",
    "Delete empty Topic",
];
const CHINESE: [&str; 13] = [
    "新建聊天",
    "新建话题",
    "重命名聊天",
    "归档聊天",
    "恢复聊天",
    "将聊天移入话题",
    "将聊天移出话题",
    "将聊天移到话题末尾",
    "重命名话题",
    "将话题移到末尾",
    "归档话题",
    "恢复话题",
    "删除空话题",
];

#[derive(Default)]
struct Handles {
    locale: Option<Cage<UiLocale>>,
    action: Option<Cage<String>>,
    title: Option<Cage<String>>,
    topic: Option<Cage<String>>,
    unread: Option<Cage<Option<usize>>>,
    state: Option<Cage<Option<arkret_sdk::ObjectState>>>,
    initializations: usize,
}
fn retained_direct_labels(scope: &Scope, handles: Rc<RefCell<Handles>>) -> View {
    let locale = scope.cage(UiLocale::En);
    let action = scope.cage({
        handles.borrow_mut().initializations += 1;
        "new_chat".to_owned()
    });
    let title = scope.cage({
        handles.borrow_mut().initializations += 1;
        RAW_TITLE.to_owned()
    });
    let topic = scope.cage({
        handles.borrow_mut().initializations += 1;
        RAW_TOPIC.to_owned()
    });
    let unread = scope.cage({
        handles.borrow_mut().initializations += 1;
        Some(7usize)
    });
    let state = scope.cage({
        handles.borrow_mut().initializations += 1;
        Some(arkret_sdk::ObjectState::Archived)
    });
    {
        let mut handle = handles.borrow_mut();
        handle.locale = Some(locale);
        handle.action = Some(action);
        handle.title = Some(title);
        handle.topic = Some(topic);
        handle.unread = Some(unread);
        handle.state = Some(state);
    }
    let selected = scope.cage("raw-chat".to_owned());
    let source = scope.bond(move || {
        (
            locale.get(),
            title.get(),
            topic.get(),
            unread.get(),
            state.get(),
        )
    });
    reactive_distinct(
        source,
        move |scope, (locale, title, topic, unread, state)| {
            Box::new(view().fill((
                web_structure_select(
                    scope,
                    "test-direct-action",
                    crate::i18n::tr_for_locale(locale, "chat.direct_structure.action"),
                    action,
                    direct_action_options(locale),
                    Rc::new(move |next| {
                        let next_value = next;
                        action.revise(|current| *current = next_value)
                    }),
                ),
                web_structure_select(
                    scope,
                    "test-direct-labels",
                    "Chats",
                    selected,
                    vec![
                        (
                            "raw-chat".to_owned(),
                            direct_chat_option_label(
                                locale,
                                &title,
                                unread.as_ref(),
                                &state,
                                Some(&topic),
                            ),
                        ),
                        (
                            "raw-chat-without-topic".to_owned(),
                            direct_chat_option_label(locale, &title, None, &None, None),
                        ),
                    ],
                    Rc::new(move |next| {
                        let next_value = next;
                        selected.revise(|current| *current = next_value)
                    }),
                ),
            )))
        },
    )
}
// Exercise the production browser factory against the semantic model. Native
// admission and actual callbacks are covered separately below.
fn rendered_options(app: &glory::App) -> (BTreeMap<String, String>, Option<String>) {
    fn visit(
        app: &glory::App,
        id: glory::render::NodeId,
        options: &mut BTreeMap<String, String>,
        selected: &mut Option<String>,
    ) {
        let tree = app.tree();
        let node = tree.node(id).unwrap();
        if let glory::render::Props::Select(props) = node.descriptor.view().props {
            let is_actions = props.options().count() == 13;
            for (option, _) in props.options() {
                options.insert(option.value.clone(), option.label.clone());
                if is_actions && props.selection.keys.contains(&option.key) {
                    *selected = Some(option.value.clone());
                }
            }
        }
        for child in &node.children {
            visit(app, *child, options, selected);
        }
    }
    let mut options = BTreeMap::new();
    let mut selected = None;
    for root in app.tree().roots() {
        visit(app, *root, &mut options, &mut selected);
    }
    (options, selected)
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn native_direct_choice_keeps_full_protocol_values_and_real_selection_callbacks() {
    fn nodes(app: &glory::App, class: &str) -> Vec<glory::render::NodeId> {
        fn visit(
            tree: &glory::render::memory::Memory,
            id: glory::render::NodeId,
            class: &str,
            result: &mut Vec<glory::render::NodeId>,
        ) {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|value| value == class)
            {
                result.push(id);
            }
            if matches!(
                node.descriptor.view().props,
                glory::render::Props::Select(_)
            ) {
                let parent = node.parent.expect("Sapid form proxy parent");
                assert!(tree.node(parent).unwrap().descriptor.view().hidden());
            }
            for child in &node.children {
                visit(tree, *child, class, result);
            }
        }
        let tree = app.tree();
        let mut result = vec![];
        for root in tree.roots() {
            visit(&tree, *root, class, &mut result);
        }
        result
    }
    let app = glory::App::memory();
    let first = "ak:strand:full-protocol-identity/原始名称";
    let second = "ak:strand:another-identity/metadata?value=untouched";
    let selected = app.scope().cage(first.to_owned());
    let changes = app.scope().cage(Vec::new());
    app.mount(structure_select(
        app.scope(),
        "direct-contract",
        "Chats",
        selected,
        vec![
            (first.into(), "First chat".into()),
            (second.into(), "Second chat".into()),
        ],
        Rc::new(move |next| {
            changes.revise(|values| values.push(next.clone()));
            selected.revise(|value| *value = next);
        }),
    ))
    .unwrap();
    let trigger = nodes(&app, "native-choice-trigger")[0];
    for (index, expected) in [(1, second), (0, first)] {
        assert!(
            app.dispatch(trigger, glory::render::Event::Activate)
                .unwrap()
        );
        app.flush().unwrap();
        let options = nodes(&app, "sapid-select-option");
        assert_eq!(options.len(), 2);
        assert!(
            app.dispatch(options[index], glory::render::Event::Activate)
                .unwrap()
        );
        app.flush().unwrap();
        assert_eq!(selected.get_untracked(), expected);
        assert_eq!(nodes(&app, "native-choice-trigger"), vec![trigger]);
    }
    assert_eq!(
        changes.get_untracked(),
        vec![second.to_owned(), first.to_owned()]
    );
}
#[test]
fn retained_direct_labels_preserve_actions_typed_state_counts_and_original_metadata() {
    let handles = Rc::new(RefCell::new(Handles::default()));
    let app = glory::App::memory();
    let capture = handles.clone();
    app.mount(widget(move |scope| {
        retained_direct_labels(scope, capture.clone()).build(scope)
    }))
    .unwrap();
    app.flush().unwrap();
    let locale = handles.borrow().locale.unwrap();
    let action = handles.borrow().action.unwrap();
    let title = handles.borrow().title.unwrap();
    let topic = handles.borrow().topic.unwrap();
    let unread = handles.borrow().unread.unwrap();
    let state = handles.borrow().state.unwrap();
    for count in [None, Some(0), Some(7), Some(usize::MAX)] {
        for object_state in [
            None,
            Some(arkret_sdk::ObjectState::Active),
            Some(arkret_sdk::ObjectState::Archived),
        ] {
            for wire_action in ACTIONS {
                {
                    let next_value = count;
                    unread.revise(|current| *current = next_value)
                };
                {
                    let next_value = object_state.clone();
                    state.revise(|current| *current = next_value)
                };
                {
                    let next_value = wire_action.to_owned();
                    action.revise(|current| *current = next_value)
                };
                {
                    let next_value = UiLocale::En;
                    locale.revise(|current| *current = next_value)
                };
                app.flush().unwrap();
                let (english, _) = rendered_options(&app);
                for language in [UiLocale::Zh, UiLocale::En] {
                    {
                        let next_value = language;
                        locale.revise(|current| *current = next_value)
                    };
                    app.flush().unwrap();
                    let (options, selected_action) = rendered_options(&app);
                    assert_eq!(options.len(), 15);
                    let labels = if language == UiLocale::Zh {
                        CHINESE
                    } else {
                        ENGLISH
                    };
                    for (value, label) in ACTIONS.into_iter().zip(labels) {
                        assert_eq!(options.get(value).map(String::as_str), Some(label));
                    }
                    let suffix = count
                        .map(|count| {
                            if language == UiLocale::Zh {
                                format!("（{count} 条未读）")
                            } else {
                                format!(" ({count} unread)")
                            }
                        })
                        .unwrap_or_default();
                    let archived = if object_state == Some(arkret_sdk::ObjectState::Archived) {
                        if language == UiLocale::Zh {
                            "（已归档）"
                        } else {
                            " (archived)"
                        }
                    } else {
                        ""
                    };
                    assert_eq!(
                        options.get("raw-chat"),
                        Some(&format!("{RAW_TITLE}{suffix}{archived} · {RAW_TOPIC}"))
                    );
                    assert_eq!(
                        options.get("raw-chat-without-topic").map(String::as_str),
                        Some(RAW_TITLE)
                    );
                    assert_eq!(selected_action.as_deref(), Some(wire_action));
                    assert_eq!(action.get(), wire_action);
                    assert_eq!(title.get(), RAW_TITLE);
                    assert_eq!(topic.get(), RAW_TOPIC);
                    assert_eq!(unread.get(), count);
                    assert_eq!(state.get(), object_state);
                    assert_eq!(
                        handles.borrow().initializations,
                        5,
                        "locale changes retain every original state cell"
                    );
                    if language == UiLocale::En {
                        assert_eq!(options, english);
                    }
                }
            }
        }
    }
}
