//! Device-local updater. Its lifetime is independent of accounts and settings routes.
#[cfg(not(target_arch = "wasm32"))]
mod download;
#[cfg(not(target_arch = "wasm32"))]
use download as platform;
#[cfg(target_arch = "wasm32")]
mod android;
#[cfg(target_arch = "wasm32")]
use android as platform;
mod release;
#[cfg(windows)]
pub(crate) mod windows;

use std::rc::Rc;
use std::time::Duration;

use glory::prelude::*;
pub(crate) use release::Package;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::presentation::InksonContext;

#[derive(Clone, Copy, Deserialize, Serialize, Debug)]
#[serde(default)]
pub(crate) struct Preferences {
    pub hours: u16,
    pub automatic_download: bool,
    #[cfg(windows)]
    pub install_on_exit: bool,
    pub parallel: u8,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            hours: 24,
            automatic_download: cfg!(all(windows, not(debug_assertions))),
            #[cfg(windows)]
            install_on_exit: false,
            parallel: 4,
        }
    }
}

impl Preferences {
    fn normalized(mut self) -> Self {
        if !matches!(self.hours, 0 | 6 | 24 | 168) {
            self.hours = 24;
        }
        if !matches!(self.parallel, 1 | 2 | 4 | 8) {
            self.parallel = 4;
        }
        self
    }
}

#[derive(Clone, Default, Debug)]
pub(crate) enum Phase {
    #[default]
    Idle,
    Checking,
    Current,
    Unpublished,
    Available,
    Downloading,
    Ready,
    Opening,
    CheckFailed,
    DownloadFailed,
    OpenFailed,
    #[cfg(windows)]
    Restart,
    #[cfg(target_arch = "wasm32")]
    Permission,
}

#[derive(Clone, Default)]
pub(crate) struct Status {
    pub phase: Phase,
    pub checked: String,
    pub package: Option<Package>,
}

#[derive(Clone, Copy)]
pub(crate) enum Command {
    Check,
    Download,
    Cancel,
    Open,
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
pub(crate) enum AndroidHost {
    Hidden,
    Preview,
    Release,
    Failed,
}

pub(crate) struct Updates {
    #[cfg(target_arch = "wasm32")]
    pub host: Cage<AndroidHost>,
    pub prefs: Cage<Preferences>,
    pub status: Cage<Status>,
    pub bytes: Cage<u64>,
    commands: mpsc::Sender<Command>,
    receiver: std::cell::RefCell<Option<mpsc::Receiver<Command>>>,
}

#[cfg(not(target_arch = "wasm32"))]
fn settings_file() -> std::path::PathBuf {
    crate::state::app_data_dir().join("updates.json")
}

impl Updates {
    pub fn new(scope: &Scope) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        let prefs: Preferences = std::fs::read(settings_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        #[cfg(target_arch = "wasm32")]
        let prefs = Preferences::default();
        let (commands, receiver) = mpsc::channel(1);
        Self {
            #[cfg(target_arch = "wasm32")]
            host: scope.cage(AndroidHost::Hidden),
            prefs: scope.cage(prefs.normalized()),
            status: scope.cage(Status::default()),
            bytes: scope.cage(0),
            commands,
            receiver: std::cell::RefCell::new(Some(receiver)),
        }
    }
    pub fn change(&self, edit: impl FnOnce(&mut Preferences)) {
        let mut next = self.prefs.get_untracked();
        edit(&mut next);
        #[cfg(not(target_arch = "wasm32"))]
        let save = || -> anyhow::Result<()> {
            let dir = crate::state::app_data_dir();
            anyhow::ensure!(dir.is_absolute());
            std::fs::create_dir_all(&dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            serde_json::to_writer(&mut tmp, &next)?;
            tmp.persist(settings_file())?;
            Ok(())
        };
        #[cfg(not(target_arch = "wasm32"))]
        if save().is_err() {
            crate::components::feedback::toast_error("settings.update.save_failed", vec![], None);
            return;
        }
        self.prefs.revise(|p| *p = next);
    }
    #[cfg(test)]
    pub fn next_command(&self) -> Command {
        self.receiver
            .borrow_mut()
            .as_mut()
            .unwrap()
            .try_recv()
            .unwrap()
    }

    pub fn send(&self, cmd: Command) {
        let _ = self.commands.try_send(cmd);
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn android_bundled() -> bool {
    android::bundled()
}

pub(crate) fn schedule(scope: &Scope, context: Rc<InksonContext>) {
    #[cfg(target_arch = "wasm32")]
    if !android::bundled() {
        return;
    }
    #[cfg(windows)]
    {
        windows::cleanup();
        if windows::failed() {
            crate::components::feedback::toast_error(
                "settings.update.install_failed",
                vec![],
                None,
            );
        }
        let prefs = context.updates.prefs;
        let status = context.updates.status;
        scope.effect(move || {
            let state = status.get();
            if matches!(state.phase, Phase::Restart) {
                return;
            }
            let auto = prefs.get().install_on_exit
                && matches!(state.phase, Phase::Ready)
                && !state.package.as_ref().is_some_and(windows::retry_blocked);
            windows::pending(state.package.filter(|_| auto), false);
        });
    }
    let u = &context.updates;
    let Some(rx) = u.receiver.borrow_mut().take() else {
        return;
    };
    let (settings, preferences) = watch::channel(u.prefs.get_untracked());
    let prefs = u.prefs;
    let changes = settings.clone();
    scope.effect(move || {
        changes.send_replace(prefs.get());
    });
    let (tx, mut state) = watch::channel(Status::default());
    let (progress, mut bytes) = watch::channel(0);
    let status = u.status;
    let received = u.bytes;
    #[cfg(not(target_arch = "wasm32"))]
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    #[cfg(not(target_arch = "wasm32"))]
    runtime.spawn(worker(rx, preferences, tx, progress));
    #[cfg(target_arch = "wasm32")]
    {
        let host = u.host;
        let _ = scope.spawn(async move {
            let initial = match android::init().await {
                Ok(Some(p)) => p.normalized(),
                Ok(None) => {
                    host.revise(|h| *h = AndroidHost::Preview);
                    return;
                }
                Err(_) => {
                    host.revise(|h| *h = AndroidHost::Failed);
                    return;
                }
            };
            prefs.revise(|p| *p = initial);
            settings.send_replace(initial);
            host.revise(|h| *h = AndroidHost::Release);
            let saved = settings.subscribe();
            tokio::select! {
                _ = android::persist(saved) => {},
                _ = worker(rx, preferences, tx, progress) => {},
            }
        });
    }
    let _ = scope.spawn(async move {
        loop {
            tokio::select! {
                Ok(()) = state.changed() => {
                    let next = state.borrow_and_update().clone();
                    #[cfg(windows)]
                    let next = if matches!(next.phase, Phase::Restart)
                        && !next.package.clone().is_some_and(windows::request_restart)
                    {
                        Status { phase: Phase::OpenFailed, ..next }
                    } else {
                        next
                    };
                    let prior = status.get_untracked();
                    match (&prior.phase, &next.phase) {
                        (Phase::Checking, Phase::Available) => {
                            crate::components::feedback::toast_info("settings.update.notice", vec![]);
                        }
                        (Phase::Downloading, Phase::Ready) => {
                            crate::components::feedback::toast_success("settings.update.downloaded", vec![]);
                        }
                        _ => {}
                    }
                    status.revise(|s| *s = next);
                }
                Ok(()) = bytes.changed() => received.revise(|v| *v = *bytes.borrow_and_update()),
                else => break,
            }
        }
    });
}

async fn worker(
    mut rx: mpsc::Receiver<Command>,
    prefs: watch::Receiver<Preferences>,
    tx: watch::Sender<Status>,
    progress: watch::Sender<u64>,
) {
    use Phase::*;
    let mut state = Status::default();
    let mut last = None;
    let mut delay = Duration::ZERO;
    loop {
        let command = tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(cmd) => cmd,
                None => return,
            },
            _ = crate::runtime_helpers::sleep_for(delay) => {
                delay = Duration::from_secs(60);
                let hours = prefs.borrow().hours;
                let interval = Duration::from_secs(u64::from(hours) * 3600);
                if hours == 0 || last.is_some_and(|t: web_time::Instant| t.elapsed() < interval) {
                    continue;
                }
                Command::Check
            }
        };
        match command {
            Command::Check => {
                last = Some(web_time::Instant::now());
                state.phase = Checking;
                tx.send_replace(state.clone());
                let previous = state.package.take();
                let result = tokio::select! {
                    result = release::check() => result,
                    _ = tx.closed() => return,
                };
                state.checked =
                    crate::clock::canonical_to_local_datetime_input(&crate::clock::now_timestamp())
                        .unwrap_or_default()
                        .replace('T', " ");
                state.phase = match result {
                    Ok(release::Check::Available(package)) => {
                        let same = previous.as_ref().is_some_and(|old| old.tag == package.tag);
                        let cached = platform::cached(&package).await;
                        state.package = Some(package);
                        if cached {
                            Ready
                        } else if !same && prefs.borrow().automatic_download {
                            Downloading
                        } else {
                            Available
                        }
                    }
                    Ok(release::Check::Current) => Current,
                    Ok(release::Check::Unpublished) => Unpublished,
                    Err(_) => CheckFailed,
                };
            }
            Command::Download if matches!(state.phase, Available | DownloadFailed) => {
                state.phase = Downloading
            }
            Command::Open if state.phase.can_open() => {
                let Some(package) = state.package.as_ref() else {
                    continue;
                };
                state.phase = Opening;
                tx.send_replace(state.clone());
                state.phase = platform::open(package).await;
                #[cfg(windows)]
                if matches!(state.phase, Restart) {
                    tx.send_replace(state.clone());
                    state.phase = OpenFailed;
                    continue;
                }
            }
            _ => continue,
        }
        if matches!(state.phase, Downloading) {
            let Some(package) = state.package.as_ref() else {
                continue;
            };
            progress.send_replace(0);
            tx.send_replace(state.clone());
            let parallel = prefs.borrow().parallel;
            let count = std::sync::atomic::AtomicU64::new(0);
            let fetch = platform::fetch(package, parallel, |n| {
                let total = count.fetch_add(n, std::sync::atomic::Ordering::Relaxed) + n;
                if total == package.size || total - *progress.borrow() >= 256 * 1024 {
                    progress.send_replace(total);
                }
            });
            tokio::pin!(fetch);
            state.phase = loop {
                tokio::select! {
                    result = &mut fetch => break if result.is_ok() { Ready } else { DownloadFailed },
                    cmd = rx.recv() => match cmd {
                        Some(Command::Cancel) => {
                            #[cfg(target_arch="wasm32")]
                            android::cancel().await;
                            break Available
                        },
                        None => return,
                        _ => {}
                    },
                    _ = tx.closed() => return,
                }
            };
        }
        tx.send_replace(state.clone());
    }
}

impl Phase {
    pub(crate) fn can_open(&self) -> bool {
        match self {
            Self::Ready | Self::OpenFailed => true,
            #[cfg(target_arch = "wasm32")]
            Self::Permission => true,
            _ => false,
        }
    }
}
