use std::rc::Rc;

use glory::prelude::*;

use super::widgets::{action, choice, heading, line, paragraph, reactive, stack, switch_toggle};
use crate::presentation::{InksonContext, View};
use crate::updates::{Command, Phase, Status};

pub(super) fn page(_scope: &Scope, context: Rc<InksonContext>) -> View {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::updates::AndroidHost;
        reactive(context.updates.host, move |scope, host| match host {
            AndroidHost::Hidden => super::widgets::empty(),
            AndroidHost::Preview => paragraph(
                "muted",
                context.translated(scope, "settings.update.preview"),
            ),
            AndroidHost::Failed => paragraph(
                "muted",
                context.translated(scope, "settings.update.check_failed"),
            ),
            AndroidHost::Release => panel(scope, context.clone()),
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    panel(_scope, context)
}
fn panel(scope: &Scope, context: Rc<InksonContext>) -> View {
    let prefs = context.updates.prefs;
    let status = context.updates.status;
    let panel = context.clone();
    let locale = context.locale;
    stack(
        "event settings-updates",
        vec![
            heading(
                2,
                "settings-content-title",
                context.translated(
                    scope,
                    if cfg!(target_arch = "wasm32") {
                        "settings.update.android"
                    } else {
                        "settings.update.title"
                    },
                ),
            ),
            reactive(status, move |scope, state| {
                summary(scope, panel.clone(), state)
            }),
            reactive(
                scope.bond(move || (prefs.get(), locale.get())),
                move |scope, (p, _)| {
                    let interval = context.clone();
                    let parallel = context.clone();
                    let auto = context.clone();
                    #[cfg(windows)]
                    let install = context.clone();
                    let options = [
                        ("0", "manual"),
                        ("6", "six"),
                        ("24", "daily"),
                        ("168", "weekly"),
                    ]
                    .into_iter()
                    .map(|(v, key)| (v.to_owned(), context.tr(&format!("settings.update.{key}"))))
                    .collect();
                    stack(
                        "settings-update-options",
                        vec![
                            choice(
                                scope,
                                context.clone(),
                                "update-interval",
                                "settings.update.interval",
                                scope.cage(p.hours.to_string()),
                                options,
                                true,
                                move |v| {
                                    if let Ok(n) = v.parse() {
                                        interval.updates.change(|p| p.hours = n)
                                    }
                                },
                            ),
                            choice(
                                scope,
                                context.clone(),
                                "update-parallel",
                                "settings.update.parallel",
                                scope.cage(p.parallel.to_string()),
                                [1, 2, 4, 8]
                                    .into_iter()
                                    .map(|n| (n.to_string(), n.to_string()))
                                    .collect(),
                                true,
                                move |v| {
                                    if let Ok(n) = v.parse() {
                                        parallel.updates.change(|p| p.parallel = n)
                                    }
                                },
                            ),
                            switch_toggle(
                                scope,
                                context.clone(),
                                "update-auto",
                                "settings.update.auto",
                                p.automatic_download,
                                true,
                                move |v| auto.updates.change(|p| p.automatic_download = v),
                            ),
                            #[cfg(windows)]
                            switch_toggle(
                                scope,
                                context.clone(),
                                "update-on-exit",
                                "settings.update.on_exit",
                                p.install_on_exit,
                                true,
                                move |v| install.updates.change(|p| p.install_on_exit = v),
                            ),
                            paragraph(
                                "muted",
                                context.translated(
                                    scope,
                                    if cfg!(target_arch = "wasm32") {
                                        "settings.update.android_hint"
                                    } else if cfg!(windows) {
                                        "settings.update.windows_hint"
                                    } else {
                                        "settings.update.hint"
                                    },
                                ),
                            ),
                        ],
                    )
                },
            ),
        ],
    )
}

fn summary(scope: &Scope, context: Rc<InksonContext>, state: Status) -> View {
    use Phase::*;
    let key = match state.phase {
        #[cfg(target_arch = "wasm32")]
        Permission => "permission",
        Idle => "idle",
        Checking => "checking",
        Current => "current",
        Unpublished => "unpublished",
        Available => "available",
        Downloading => "downloading",
        Ready => "ready",
        Opening => "opening",
        #[cfg(windows)]
        Restart => "restarting",
        CheckFailed => "check_failed",
        DownloadFailed => "download_failed",
        OpenFailed => "open_failed",
    };
    let mut rows = vec![paragraph(
        "settings-update-status",
        context.translated(scope, format!("settings.update.{key}")),
    )];
    if let Some(package) = state.package.filter(|_| !matches!(state.phase, Checking)) {
        let size = package.size as f64;
        let total = format!("{:.1}", size / 1048576.);
        let package_size = total.clone();
        rows.push(paragraph(
            "muted",
            context.translated_args(scope, "settings.update.package_size", move || {
                vec![
                    ("name", package.name.clone()),
                    ("size", package_size.clone()),
                ]
            }),
        ));
        if matches!(state.phase, Downloading) {
            let bytes = context.updates.bytes;
            let percent = scope.bond(move || 100. * bytes.get() as f64 / size);
            rows.push(Box::new(sapid::progress(percent)));
            rows.push(paragraph(
                "muted",
                context.translated_args(scope, "settings.update.download_progress", move || {
                    vec![
                        ("percent", format!("{:.0}", percent.get())),
                        ("received", format!("{:.1}", bytes.get() as f64 / 1048576.)),
                        ("size", total.clone()),
                    ]
                }),
            ));
        }
    }
    if !state.checked.is_empty() {
        rows.push(line(
            "settings-update-last",
            vec![
                paragraph("muted", context.translated(scope, "settings.update.last")),
                paragraph("muted", state.checked),
            ],
        ));
    }
    let button = |key: &str, style: &str, cmd: Command| {
        let owner = context.clone();
        action(
            scope,
            context.clone(),
            &format!("update-{key}"),
            &if cfg!(windows) && key == "open" {
                "settings.update.restart".to_owned()
            } else {
                format!("settings.update.{key}")
            },
            &format!("btn {style}"),
            true,
            move || owner.updates.send(cmd),
        )
    };
    let mut actions = Vec::new();
    match state.phase {
        Available => actions.push(button("download", "primary", Command::Download)),
        DownloadFailed => actions.push(button("retry", "primary", Command::Download)),
        ref phase if phase.can_open() => actions.push(button("open", "primary", Command::Open)),
        Downloading => actions.push(button("cancel", "secondary", Command::Cancel)),
        _ => {}
    }
    if !matches!(state.phase, Downloading | Checking | Opening) && key != "restarting" {
        actions.push(button("check", "secondary", Command::Check));
    }
    if !actions.is_empty() {
        rows.push(line("settings-update-actions", actions));
    }
    stack("settings-update-summary", rows)
}

#[test]
fn updates_apace_actions_follow_download_state() {
    use glory::render::Event;
    use glory::ui::{App, group};

    use crate::presentation::{BootState, SharedStateStore};
    let app = App::new(glory::apace::Renderer::new);
    let directory = tempfile::tempdir().unwrap();
    let context = InksonContext::new(
        app.scope(),
        BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                directory.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: SharedStateStore::new(crate::state::LocalStateStore::with_path(
                directory.path().join("state.json"),
            )),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        crate::routes::Route::Dashboard,
        |_| Box::pin(std::future::pending()),
    );
    app.mount(group().fill(page(app.scope(), context.clone())))
        .unwrap();
    app.flush().unwrap();
    let find = |class: &str| {
        let tree = app.tree();
        let mut nodes = tree.roots().to_vec();
        while let Some(id) = nodes.pop() {
            let node = tree.node(id).unwrap();
            if node.descriptor.view().classes.iter().any(|c| c == class) {
                return Some(id);
            }
            nodes.extend(node.children.iter().copied());
        }
        None
    };
    let press = |class: &str| {
        app.dispatch(find(class).unwrap(), Event::Activate).unwrap();
        app.flush().unwrap();
        context.updates.next_command()
    };
    assert!(find("update-auto").is_some());
    assert!(matches!(press("update-check"), Command::Check));
    let show = |phase| {
        context.updates.status.revise(|state| {
            state.package = Some(crate::updates::Package::sample());
            state.phase = phase;
        });
        app.flush().unwrap();
    };
    show(Phase::Available);
    assert!(matches!(press("update-download"), Command::Download));
    show(Phase::Downloading);
    context.updates.bytes.revise(|n| *n = 512);
    app.flush().unwrap();
    assert!(find("update-open").is_none());
    assert!(matches!(press("update-cancel"), Command::Cancel));
    show(Phase::DownloadFailed);
    assert!(matches!(press("update-retry"), Command::Download));
    show(Phase::Ready);
    assert!(matches!(press("update-open"), Command::Open));
}
