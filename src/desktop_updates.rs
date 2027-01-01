//! Device-local updater. Its lifetime is independent of accounts and settings routes.
mod download;

use std::rc::Rc;
use std::time::Duration;

pub(crate) use download::Package;
use glory::prelude::*;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::presentation::InksonContext;

#[derive(Clone, Copy, Deserialize, Serialize, Debug)]
#[serde(default)]
pub(crate) struct Preferences {
    pub hours: u16,
    pub automatic_download: bool,
    pub parallel: u8,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            hours: 24,
            automatic_download: false,
            parallel: 4,
        }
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

pub(crate) struct Updates {
    pub prefs: Cage<Preferences>,
    pub status: Cage<Status>,
    pub bytes: Cage<u64>,
    commands: mpsc::Sender<Command>,
    receiver: std::cell::RefCell<Option<mpsc::Receiver<Command>>>,
}

fn settings_file() -> std::path::PathBuf {
    crate::state::app_data_dir().join("updates.json")
}

impl Updates {
    pub fn new(scope: &Scope) -> Self {
        let mut prefs: Preferences = std::fs::read(settings_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if !matches!(prefs.hours, 0 | 6 | 24 | 168) {
            prefs.hours = 24
        }
        if !matches!(prefs.parallel, 1 | 2 | 4 | 8) {
            prefs.parallel = 4
        }
        let (commands, receiver) = mpsc::channel(1);
        Self {
            prefs: scope.cage(prefs),
            status: scope.cage(Status::default()),
            bytes: scope.cage(0),
            commands,
            receiver: std::cell::RefCell::new(Some(receiver)),
        }
    }
    pub fn change(&self, edit: impl FnOnce(&mut Preferences)) {
        let mut next = self.prefs.get_untracked();
        edit(&mut next);
        let save = || -> anyhow::Result<()> {
            let dir = crate::state::app_data_dir();
            anyhow::ensure!(dir.is_absolute());
            std::fs::create_dir_all(&dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            serde_json::to_writer(&mut tmp, &next)?;
            tmp.persist(settings_file())?;
            Ok(())
        };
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

pub(crate) fn schedule(scope: &Scope, context: Rc<InksonContext>) {
    let u = &context.updates;
    let Some(rx) = u.receiver.borrow_mut().take() else {
        return;
    };
    let (settings, preferences) = watch::channel(u.prefs.get_untracked());
    let prefs = u.prefs;
    scope.effect(move || {
        settings.send_replace(prefs.get());
    });
    let (tx, mut state) = watch::channel(Status::default());
    let (progress, mut bytes) = watch::channel(0);
    let status = u.status;
    let received = u.bytes;
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(worker(rx, preferences, tx, progress));
    let _ = scope.spawn(async move {
        loop {
            tokio::select! {
                Ok(()) = state.changed() => {
                    let next = state.borrow_and_update().clone();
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
    let mut timer = tokio::time::interval(Duration::from_secs(60));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let command = tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(cmd) => cmd,
                None => return,
            },
            _ = timer.tick() => {
                let hours = prefs.borrow().hours;
                let interval = Duration::from_secs(u64::from(hours) * 3600);
                if hours == 0 || last.is_some_and(|t: std::time::Instant| t.elapsed() < interval) {
                    continue;
                }
                Command::Check
            }
        };
        match command {
            Command::Check => {
                last = Some(std::time::Instant::now());
                state.phase = Checking;
                tx.send_replace(state.clone());
                let previous = state.package.take();
                let result = tokio::select! {
                    result = download::check() => result,
                    _ = tx.closed() => return,
                };
                state.checked =
                    crate::clock::canonical_to_local_datetime_input(&crate::clock::now_timestamp())
                        .unwrap_or_default()
                        .replace('T', " ");
                state.phase = match result {
                    Ok(download::Check::Available(package)) => {
                        let same = previous.as_ref().is_some_and(|old| old.tag == package.tag);
                        let cached = download::verify(&download::installer(&package), &package)
                            .await
                            .is_ok();
                        state.package = Some(package);
                        if cached {
                            Ready
                        } else if !same && prefs.borrow().automatic_download {
                            Downloading
                        } else {
                            Available
                        }
                    }
                    Ok(download::Check::Current) => Current,
                    Ok(download::Check::Unpublished) => Unpublished,
                    Err(_) => CheckFailed,
                };
            }
            Command::Download if matches!(state.phase, Available | DownloadFailed) => {
                state.phase = Downloading
            }
            Command::Open if matches!(state.phase, Ready | OpenFailed) => {
                let Some(package) = state.package.as_ref() else {
                    continue;
                };
                state.phase = Opening;
                tx.send_replace(state.clone());
                let path = download::installer(package);
                state.phase = if download::verify(&path, package).await.is_err() {
                    DownloadFailed
                } else if tokio::task::spawn_blocking(move || opener::open(path))
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    Ready
                } else {
                    OpenFailed
                };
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
            let fetch = download::fetch(package, parallel, |n| {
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
                        Some(Command::Cancel) => break Available,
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
