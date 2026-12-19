//! Scoped Windows playback for authorized Ogg recordings. Never export the clear file.
use std::cell::RefCell;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};

use super::*;

struct Player(Child);

impl Drop for Player {
    fn drop(&mut self) {
        // EOF cancels the device buffer even if the parent process disappears.
        drop(self.0.stdin.take());
        for _ in 0..20 {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(source: &str) -> anyhow::Result<Player> {
    use base64::Engine as _;
    let encoded = source
        .strip_prefix("data:audio/ogg;base64,")
        .context("Ogg required")?;
    ensure!(encoded.len() <= 2_796_204);
    let audio = zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(encoded)?);
    #[cfg(all(windows, feature = "spec-conformance", feature = "desktop"))]
    if crate::conformance::workspace_login::enabled() {
        println!(
            "INKSON_WORKSPACE_AUDIO={}",
            arkret_canonical::sha256_hex(&audio)
        );
        return start_audio(&audio, true);
    }
    start_audio(&audio, false)
}

#[cfg(all(feature = "spec-conformance", feature = "desktop"))]
pub(crate) fn probe_playback() -> anyhow::Result<()> {
    let player = read_authorized_audio()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let result = runtime.block_on(refresh_probe());
    drop(player);
    result
}

#[cfg(all(feature = "spec-conformance", feature = "desktop"))]
fn read_authorized_audio() -> anyhow::Result<Player> {
    use std::io::Read;
    let mut input = std::io::stdin().lock();
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let length = u32::from_le_bytes(size) as usize;
    ensure!((1..=2_097_152).contains(&length));
    let mut audio = zeroize::Zeroizing::new(vec![0; length]);
    input.read_exact(&mut audio)?;
    start_audio(&audio, true)
}

#[cfg(all(feature = "spec-conformance", feature = "desktop"))]
async fn refresh_probe() -> anyhow::Result<()> {
    use std::io::Read;
    // The test controller holds the DPoP key. Ask it to refresh the selected
    // revision through the real issuer session without exporting credentials.
    super::monitor_playback(|| async {
        println!("INKSON_REFRESH_CURRENT");
        std::io::stdout().flush()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut byte = [0];
            let _ = tx.send(std::io::stdin().read_exact(&mut byte).map(|_| byte[0]));
        });
        match rx.await?? {
            1 => Ok(true),
            0 => Ok(false),
            _ => anyhow::bail!("invalid playback refresh response"),
        }
    })
    .await
}

fn start_audio(audio: &[u8], probe: bool) -> anyhow::Result<Player> {
    ensure!(audio.starts_with(b"OggS") && audio.len() <= 2_097_152);
    let program = |name| -> anyhow::Result<std::path::PathBuf> {
        let path =
            std::path::PathBuf::from(std::env::var_os(name).context("missing playback runtime")?);
        ensure!(path.is_absolute() && path.is_file());
        Ok(path)
    };
    let mut child = Player(
        Command::new(program("INKSON_RECORDING_PYTHON")?)
            .args(["-I", "-B", "-c", include_str!("window.py")])
            .arg(program("INKSON_RECORDING_DECODER")?)
            .args(probe.then_some("--probe"))
            .env_clear()
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").context("Windows required")?,
            )
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(if probe {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .spawn()?,
    );
    let input = child.0.stdin.as_mut().context("player closed")?;
    input.write_all(&u32::try_from(audio.len())?.to_le_bytes())?;
    input.write_all(audio)?;
    Ok(child)
}

pub(super) fn view(scope: &Scope, source: Rc<String>) -> View {
    playback_controls(scope, move || start(&source))
}

#[cfg(all(feature = "spec-conformance", feature = "desktop"))]
pub(crate) fn interactive_playback(scope: &Scope) -> View {
    fn frame<T: serde::de::DeserializeOwned>() -> anyhow::Result<T> {
        use std::io::Read;
        let mut input = std::io::stdin().lock();
        let mut length = [0; 4];
        input.read_exact(&mut length)?;
        let size = u32::from_le_bytes(length) as usize;
        ensure!((1..=262144).contains(&size));
        let mut data = zeroize::Zeroizing::new(vec![0; size]);
        input.read_exact(&mut data)?;
        Ok(serde_json::from_slice(&data)?)
    }
    fn sign_in() -> anyhow::Result<CurrentState> {
        println!("INKSON_LOGIN_REQUEST");
        std::io::stdout().flush()?;
        let (redirect, expected): (String, String) = frame()?;
        crate::identity::account_auth::loopback::test_redirect(&redirect, &expected)?;
        println!("INKSON_CALLBACK_OK");
        std::io::stdout().flush()?;
        let (stream, row): (StreamRef, CurrentState) = frame()?;
        ensure!(ready(&row, &stream));
        Ok(row)
    }
    let selected = Rc::new(RefCell::new(None));
    let state = scope.cage(0_u8);
    widgets::reactive_distinct(state, move |scope, phase| match phase {
        0 => widgets::stack(
            "call-history-panel",
            vec![
                widgets::paragraph("muted", "Inkson · 本地通话录音联验"),
                button("登录本地测试账户 Alice".into(), move || {
                    if state.get_untracked() == 0 {
                        state.revise(|value| *value = 1);
                    }
                }),
            ],
        ),
        1 => {
            let selected = selected.clone();
            let _ = scope.spawn(async move {
                let (tx, rx) = tokio::sync::oneshot::channel();
                std::thread::spawn(move || {
                    let _ = tx.send(sign_in().ok());
                });
                *selected.borrow_mut() = rx.await.unwrap_or(None);
                state.revise(|value| *value = if selected.borrow().is_some() { 2 } else { 3 });
            });
            widgets::paragraph("muted", "正在等待系统浏览器回跳…")
        }
        2 => {
            let owner = scope.downgrade();
            let player = Rc::new(RefCell::new(None::<Player>));
            let reset = player.clone();
            let _ = scope.on_cleanup(move || {
                reset.borrow_mut().take();
            });
            let row = selected.borrow().clone().expect("authenticated row");
            widgets::stack(
                "call-history-panel",
                vec![
                    widgets::paragraph("muted", "Alice · 已登录 · 通话录音"),
                    history_rows(vec![(row, ArtifactRowState::Ready)], move |row| {
                        if state.get_untracked() != 2 || player.borrow().is_some() {
                            return;
                        }
                        let CurrentState::Value { revision, .. } = row;
                        println!("INKSON_PLAY_SELECTED={}", revision.commit_id);
                        let _ = std::io::stdout().flush();
                        let Ok(audio) = read_authorized_audio() else {
                            state.revise(|value| *value = 4);
                            return;
                        };
                        let Some(scope) = owner.upgrade() else {
                            return;
                        };
                        *player.borrow_mut() = Some(audio);
                        let handle = player.clone();
                        if scope
                            .spawn(async move {
                                let _ = refresh_probe().await;
                                handle.borrow_mut().take();
                                state.revise(|value| *value = 4);
                            })
                            .is_err()
                        {
                            player.borrow_mut().take();
                        }
                    }),
                ],
            )
        }
        4 => widgets::paragraph("muted", "录音访问已结束"),
        _ => widgets::paragraph("muted", "登录失败"),
    })
}

fn playback_controls(scope: &Scope, launch: impl Fn() -> anyhow::Result<Player> + 'static) -> View {
    let player = Rc::new(RefCell::new(None::<Player>));
    let cleanup = player.clone();
    let _ = scope.on_cleanup(move || {
        cleanup.borrow_mut().take();
    });
    let status = scope.cage(String::new());
    widgets::stack(
        "call-private-audio",
        vec![
            button(crate::i18n::tr("call.history_play"), move || {
                let mut current = player.borrow_mut();
                current.take();
                match launch() {
                    Ok(next) => {
                        *current = Some(next);
                        status.revise(|s| s.clear());
                    }
                    Err(_) => status.revise(|s| *s = crate::i18n::tr("call.history_unavailable")),
                }
            }),
            widgets::paragraph("muted", status),
        ],
    )
}
