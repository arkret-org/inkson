//! Scoped Windows playback for authorized Ogg recordings. Never export the clear file.
use super::*;
use std::cell::RefCell;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};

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
    start_audio(&audio, false)
}

#[cfg(all(feature = "spec-conformance", feature = "desktop"))]
pub(crate) fn probe_playback() -> anyhow::Result<()> {
    use std::io::Read;
    let mut input = std::io::stdin().lock();
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let length = u32::from_le_bytes(size) as usize;
    ensure!((1..=2_097_152).contains(&length));
    let mut audio = zeroize::Zeroizing::new(vec![0; length]);
    input.read_exact(&mut audio)?;
    let player = start_audio(&audio, true)?;
    drop(audio);
    drop(input);
    // The test controller holds the DPoP key. Ask it to refresh the selected
    // revision through the real issuer session without exporting credentials.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let result = runtime.block_on(super::monitor_playback(|| async {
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
    }));
    drop(player);
    result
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
                match start(&source) {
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
