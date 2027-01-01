//! Gate: UI modules must not carry bare English display text.
//!
//! Inkson's dictionaries are complete (en / zh are within a couple of keys of
//! each other), but for a long time most feature pages never called `tr()` —
//! they hardcoded English literals. The result was a shell that followed the
//! selected locale while the page content stayed English, and the existing
//! `i18n::missing_translation_snapshot()` warning could not see it: a literal
//! that never reaches `tr()` is invisible to a missing-key sink.
//!
//! This test closes that hole for modules that have been migrated. It is a
//! source scan rather than a runtime check for exactly that reason — the
//! defect is text that never enters the i18n system at all.
//!
//! Fully migrated modules must stay clean. Other UI files have individual
//! literal inventories so a deletion never finances a different display string.
//! Re-run with INKSON_PRUNE_UI_TEXT=1 after a cleanup to retire stale entries.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

/// Paths under `src/` whose display text must be fully localized.
const MIGRATED_ROOTS: &[&str] = &["views/setup", "app/feature_gate.rs"];

/// Attribute names whose values are never user-visible prose: CSS classes,
/// test hooks, protocol/wire constants, element ids.
const NON_PROSE_ATTRS: &[&str] = &[
    "class:",
    "id:",
    "r#type:",
    "rows:",
    "index:",
    "value:",
    "to:",
    "html_for:",
    "r#for:",
    "\"data-",
    "\"aria-hidden\"",
    "lang:",
    "href:",
    "src:",
];

fn crate_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files_under(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    let mut out = Vec::new();
    let entries = fs::read_dir(root)
        .unwrap_or_else(|error| panic!("read source directory {}: {error}", root.display()));
    for entry in entries {
        let entry = entry
            .unwrap_or_else(|error| panic!("read directory entry {}: {error}", root.display()));
        let path = entry.path();
        if path.is_dir() {
            out.extend(rust_files_under(&path));
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    out.sort();
    out
}

/// Strip `{placeholder}` spans so an interpolation-only literal such as
/// `"{title} ({id})"` is not mistaken for prose.
fn strip_placeholders(literal: &str) -> String {
    let mut out = String::new();
    let mut depth = 0_usize;
    for ch in literal.chars() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// A literal counts as prose when, after placeholders are removed, it has at
/// least two whitespace-separated runs containing an ASCII letter. One word is
/// not enough: wire values (`"high_assurance"`), ids and single-token markers
/// are all one word, and flagging them would make the gate unusable.
fn looks_like_prose(literal: &str) -> bool {
    let stripped = strip_placeholders(literal);
    stripped
        .split_whitespace()
        .filter(|word| word.chars().any(|ch| ch.is_ascii_alphabetic()))
        .count()
        >= 2
}

/// An i18n key, e.g. `setup.action.create_realm` — allowed anywhere.
fn is_i18n_key(literal: &str) -> bool {
    !literal.is_empty()
        && literal
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '.' || ch == '_')
}

/// Extract double-quoted literals from one line, honouring `\"` escapes.
fn string_literals(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut literal = String::new();
        let mut closed = false;
        while let Some(inner) = chars.next() {
            match inner {
                '\\' => {
                    // Keep the escaped char so `\n` inside a literal does not
                    // terminate the scan early.
                    if let Some(escaped) = chars.next() {
                        literal.push(escaped);
                    }
                }
                '"' => {
                    closed = true;
                    break;
                }
                _ => literal.push(inner),
            }
        }
        if closed {
            out.push(literal);
        }
    }
    out
}

fn line_is_skippable(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") {
        return true;
    }
    NON_PROSE_ATTRS
        .iter()
        .any(|attr| trimmed.starts_with(attr) || trimmed.contains(&format!(" {attr}")))
}

/// `tracing::warn!(...)` and friends carry operator-facing diagnostics that
/// stay English on purpose — they are read in journals, not in the UI. The
/// message is often on a different line from the macro name, so track bracket
/// depth to skip the whole invocation rather than just its first line.
fn tracing_span_depth_delta(line: &str) -> isize {
    line.chars().fold(0_isize, |depth, ch| match ch {
        '(' => depth + 1,
        ')' => depth - 1,
        _ => depth,
    })
}

#[derive(Default)]
struct NativeFrame {
    close: char,
    callee: String,
    argument: usize,
}
/// Class/identity arguments have the same role as the old non-prose attributes.
/// Display arguments, including names/placeholders and button labels, remain checked.
type LiteralContexts = BTreeMap<(usize, String), VecDeque<Option<String>>>;

fn native_literal_contexts(source: &str) -> LiteralContexts {
    let mut contexts = LiteralContexts::new();
    let chars = source.chars().collect::<Vec<_>>();
    let mut frames = Vec::<NativeFrame>::new();
    let (mut index, mut line) = (0, 1);
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\n' {
            line += 1;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'/') {
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if ch == '"' {
            let start_line = line;
            let mut literal = String::new();
            index += 1;
            while index < chars.len() {
                let ch = chars[index];
                if ch == '\n' {
                    line += 1;
                }
                if ch == '\\'
                    && let Some(next) = chars.get(index + 1)
                {
                    if *next == '\n' {
                        line += 1;
                    }
                    literal.push(*next);
                    index += 2;
                    continue;
                }
                if ch == '"' {
                    break;
                }
                literal.push(ch);
                index += 1;
            }
            let nearest = frames.iter().rev().find(|frame| !frame.callee.is_empty());
            let structural = nearest.is_some_and(|frame| {
                let name = frame.callee.rsplit("::").next().unwrap_or(&frame.callee);
                matches!(
                    (name, frame.argument),
                    (
                        "stack"
                            | "line"
                            | "paragraph"
                            | "class"
                            | "href"
                            | "target"
                            | "source"
                            | "expect",
                        0
                    ) | ("heading" | "ui_icon_with_class", 1)
                ) || matches!(
                    (frame.callee.as_str(), frame.argument),
                    ("session_shell::action", 0) | ("native::button", 1)
                )
            });
            // Occurrences on one line can have identical text in a CSS
            // attribute and a label. Keep the role of each occurrence.
            let context = (!structural).then(|| {
                nearest.map_or_else(
                    || "literal".to_owned(),
                    |frame| format!("{}[{}]", frame.callee, frame.argument),
                )
            });
            contexts
                .entry((start_line, literal))
                .or_default()
                .push_back(context);
            index += 1;
            continue;
        }
        match ch {
            '(' => {
                frames.push(NativeFrame {
                    close: ')',
                    callee: {
                        let mut end = index;
                        while end > 0 && chars[end - 1].is_whitespace() {
                            end -= 1;
                        }
                        let mut start = end;
                        while start > 0
                            && (chars[start - 1].is_alphanumeric()
                                || matches!(chars[start - 1], '_' | ':'))
                        {
                            start -= 1;
                        }
                        chars[start..end].iter().collect()
                    },
                    argument: 0,
                });
            }
            '[' | '{' => {
                frames.push(NativeFrame {
                    close: if ch == '[' { ']' } else { '}' },
                    ..Default::default()
                });
            }
            ')' | ']' | '}' => {
                if frames.last().is_some_and(|frame| frame.close == ch) {
                    frames.pop();
                }
            }
            ',' => {
                if let Some(frame) = frames.last_mut()
                    && frame.close == ')'
                {
                    frame.argument += 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    contexts
}

fn bare_prose(source: &str) -> Vec<(usize, String, String)> {
    let mut contexts = native_literal_contexts(source);
    let mut findings = Vec::new();
    let mut tracing_depth = 0_isize;
    for (index, line) in source.lines().enumerate() {
        if tracing_depth > 0 {
            tracing_depth += tracing_span_depth_delta(line);
            continue;
        }
        if line.contains("tracing::") {
            let delta = tracing_span_depth_delta(line);
            if delta > 0 {
                tracing_depth = delta;
            }
            continue;
        }
        if line_is_skippable(line) {
            continue;
        }
        for literal in string_literals(line) {
            let context = contexts
                .get_mut(&(index + 1, literal.clone()))
                .and_then(VecDeque::pop_front)
                .unwrap_or_else(|| Some("literal".to_owned()));
            let Some(context) = context else {
                continue;
            };
            if is_i18n_key(&literal) || !looks_like_prose(&literal) {
                continue;
            }
            findings.push((index + 1, context, literal));
        }
    }
    findings
}

// Keep both gates scoped to shipped UI. Test fixtures contain English
// assertions about the localized output, including the setup clock notices.
fn test_source(relative: &str) -> bool {
    relative
        .split('/')
        .any(|part| part == "tests" || part == "tests.rs" || part.ends_with("_tests.rs"))
}

#[test]
fn migrated_ui_modules_carry_no_bare_english_text() {
    let src = crate_src_dir();
    let mut violations = Vec::new();

    for root in MIGRATED_ROOTS {
        let root_path = src.join(root);
        assert!(
            root_path.exists(),
            "MIGRATED_ROOTS entry no longer exists: {root} — update the list \
             instead of dropping coverage"
        );
        let files = rust_files_under(&root_path)
            .into_iter()
            .filter(|file| {
                let relative = file.strip_prefix(&src).unwrap().to_string_lossy();
                !test_source(&relative.replace('\\', "/"))
            })
            .collect::<Vec<_>>();
        assert!(
            !files.is_empty(),
            "no Rust source files under {}",
            root_path.display()
        );
        for file in files {
            let relative = file
                .strip_prefix(&src)
                .unwrap_or(&file)
                .display()
                .to_string();
            for (line, _, literal) in bare_prose(&fs::read_to_string(&file).unwrap()) {
                violations.push(format!("  src/{relative}:{line}  \"{literal}\""));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "bare English UI text found in migrated modules — move it into \
         src/i18n/en.rs + zh.rs and render it with crate::i18n::tr(key):\n{}",
        violations.join("\n")
    );
}

#[test]
fn realm_creation_has_no_private_sovereign_deployment_controls() {
    let setup = crate_src_dir().join("views/setup");
    let files = rust_files_under(&setup);
    assert!(
        !files.is_empty(),
        "no Realm setup sources under {}",
        setup.display()
    );
    let source = files
        .into_iter()
        .map(|path| {
            fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
                .to_ascii_lowercase()
        })
        .collect::<Vec<_>>()
        .join("\n");

    for retired in [
        "sovereign",
        "hosted_on",
        "deployment_profile",
        "profile_override",
        "enclave_realms",
        "/_coland/admin/deployment",
    ] {
        assert!(
            !source.contains(retired),
            "Realm creation must not expose retired private deployment control {retired:?}"
        );
    }
}

fn literal_inventory(relative: &str, source: &str) -> Vec<String> {
    bare_prose(source)
        .into_iter()
        .map(|(_, role, literal)| {
            let normalized = literal.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("{relative}\t{role}\t{normalized:?}")
        })
        .collect()
}

fn ui_text_inventory() -> Vec<String> {
    let src = crate_src_dir();
    let mut inventory = Vec::new();
    for file in rust_files_under(&src) {
        let relative = file
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if relative.starts_with("i18n/") || test_source(&relative) {
            continue;
        }
        let source = fs::read_to_string(&file).unwrap();
        if !is_native_ui_source(&source)
            && !["views/", "components/", "app/", "presentation/"]
                .iter()
                .any(|prefix| relative.starts_with(prefix))
        {
            continue;
        }
        inventory.extend(literal_inventory(&relative, &source));
    }
    inventory.sort();
    inventory
}

fn inventory_delta(expected: &[String], actual: &[String]) -> (Vec<String>, Vec<String>) {
    let mut delta = BTreeMap::<&str, isize>::new();
    for item in expected {
        *delta.entry(item).or_default() -= 1;
    }
    for item in actual {
        *delta.entry(item).or_default() += 1;
    }
    let mut added = vec![];
    let mut removed = vec![];
    for (item, count) in delta {
        let list = if count > 0 { &mut added } else { &mut removed };
        list.extend(std::iter::repeat_n(item.to_owned(), count.unsigned_abs()));
    }
    (added, removed)
}

#[test]
fn ui_text_backlog_cannot_grow() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/ui_text_literals.txt");
    let baseline = fs::read_to_string(&path)
        .expect("existing UI text exceptions")
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let actual = ui_text_inventory();
    let (added, removed) = inventory_delta(&baseline, &actual);
    if !removed.is_empty() {
        eprintln!("Removed UI text exceptions:\n{}", removed.join("\n"));
    }
    assert!(
        added.is_empty(),
        "Translate new UI literals.\nAdded:\n{}",
        added.join("\n")
    );
    // Explicit maintenance can only remove exceptions. Never authorize a new
    // literal, including a same-count replacement, when refreshing the file.
    if !removed.is_empty() && std::env::var("INKSON_PRUNE_UI_TEXT").as_deref() == Ok("1") {
        let contents = actual
            .into_iter()
            .map(|item| format!("{item}\n"))
            .collect::<String>();
        fs::write(path, contents).expect("shrink obsolete UI text exceptions");
    }
}

#[test]
fn inventory_tracks_replacements_duplicates_roles_and_deletions() {
    let scan = |source| literal_inventory("view.rs", source);
    let old = scan(r#"button("Original wording")"#);
    let new = scan(r#"button("Different wording")"#);
    assert_eq!(old.len(), 1);
    assert_eq!(inventory_delta(&old, &new), (new.clone(), old.clone()));
    let twice = scan(r#"button("Original wording"); button("Original wording")"#);
    assert_eq!(inventory_delta(&old, &twice), (old.clone(), vec![]));
    assert_eq!(inventory_delta(&old, &[]), (vec![], old.clone()));
    assert_ne!(scan(r#"label("Original wording")"#), old);
    assert_eq!(
        scan(r#"node.class("Original wording"); button("Original  wording")"#),
        old
    );
    assert_eq!(
        scan(r#"button("Original wording"); node.class("Original wording")"#),
        old
    );
    assert_eq!(
        scan(r#"native::button("Original wording", "btn secondary", true, handler)"#),
        scan(r#"native::button("Original wording", "btn tertiary", true, handler)"#)
    );
    assert_eq!(
        scan(r#"native::button("Original wording", "btn secondary", true, handler)"#).len(),
        1
    );
}

fn is_native_ui_source(source: &str) -> bool {
    let code = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    code.contains("-> View")
        || code.contains("->View")
        || code.contains("sapid::")
        || code.contains("glory::prelude::view(")
        || code.contains("glory::ui::view(")
}
fn has_translation_path(source: &str) -> bool {
    ["tr(", "tr_args(", "translated(", "tr_for_locale("]
        .iter()
        .any(|needle| source.contains(needle))
}
#[test]
fn native_ui_scan_checks_display_text_and_preserves_structural_arguments() {
    let source = "node.parent.expect(\"Sapid form proxy parent\"); stack(\"event error-banner\",vec![paragraph(\"muted body\",\"English display text\"),sapid::button().class(\"btn secondary\").label(\"Untranslated action label\")])";
    let actual = bare_prose(source)
        .into_iter()
        .map(|(_, _, value)| value)
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        ["English display text", "Untranslated action label"]
    );
    assert!(is_native_ui_source(
        "pub fn page()->View { paragraph(\"\",\"bare prose\") }"
    ));
    assert!(!has_translation_path(
        "sapid::button().label(\"bare prose\")"
    ));
}
#[test]
fn native_route_entrypoints_remain_covered() {
    let src = crate_src_dir();
    let routing =
        fs::read_to_string(src.join("app/route_surface.rs")).expect("production view routing");
    for module in [
        "dashboard",
        "contacts",
        "directory",
        "setup",
        "settings",
        "realm_admin",
        "kanban",
        "chat",
        "call",
        "applets",
        "onboarding",
        "quarantine",
        "global_search",
    ] {
        let file = src.join(format!("views/{module}.rs"));
        let file = if file.exists() {
            file
        } else {
            src.join(format!("views/{module}/mod.rs"))
        };
        let dir = src.join(format!("views/{module}"));
        let mut paths = if dir.is_dir() {
            rust_files_under(&dir)
        } else {
            vec![]
        };
        if !paths.contains(&file) {
            paths.push(file.clone());
        }
        let source = paths
            .into_iter()
            .map(|path| {
                fs::read_to_string(&path).unwrap_or_else(|error| {
                    panic!("missing actual UI entry {}: {error}", path.display())
                })
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            is_native_ui_source(&source),
            "{module} has no actual native UI entry"
        );
        assert!(
            source.contains("pub fn page("),
            "{module} must expose its real Glory page entry"
        );
        assert!(
            routing.contains(&format!("{module}::page")),
            "{module} is not reached by production routing"
        );
    }
}
