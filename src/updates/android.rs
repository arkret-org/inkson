//! Only the bundled app origin can access this WebView-local transport.
//! Commands carry a version and digest, never a user-selected URL or path.
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::Client;
use tokio::sync::watch;

use super::{Package, Phase, Preferences, release};

const ORIGIN: &str = "https://appassets.androidplatform.net";

pub(super) fn bundled() -> bool {
    web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .as_deref()
        == Some(ORIGIN)
}

pub(super) fn client() -> Result<Client> {
    Ok(Client::builder().build()?)
}

async fn call(client: &Client, command: &str) -> Result<Vec<u8>> {
    ensure!(bundled());
    let response = client
        .get(format!("{ORIGIN}/inkson-update"))
        .header("X-Inkson-Update", command)
        .timeout(Duration::from_secs(65))
        .send()
        .await?
        .error_for_status()?;
    Ok(response.bytes().await?.to_vec())
}
async fn text(command: &str) -> Result<String> {
    Ok(String::from_utf8(call(&client()?, command).await?)?)
}
pub(super) async fn init() -> Result<Option<Preferences>> {
    let result = text("init").await?;
    if result == "preview" {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&result)?))
}
pub(super) async fn persist(mut prefs: watch::Receiver<Preferences>) {
    while prefs.changed().await.is_ok() {
        let next = *prefs.borrow_and_update();
        let Ok(json) = serde_json::to_string(&next) else {
            continue;
        };
        if text(&format!("save {json}")).await.is_err() {
            crate::components::feedback::toast_error("settings.update.save_failed", vec![], None);
        }
    }
}
pub(super) async fn bounded(client: &Client, url: &str, max: usize) -> Result<Vec<u8>> {
    let command = if url == release::API {
        "latest".to_owned()
    } else {
        let name = url.rsplit('/').next().context("checksum")?;
        format!("checksum {name}")
    };
    let bytes = call(client, &command).await?;
    ensure!(bytes.len() <= max);
    Ok(bytes)
}
async fn package_call(command: &str, p: &Package, parallel: u8) -> Result<String> {
    text(&format!(
        "{} {} {} {} {}",
        command,
        p.tag,
        p.size,
        p.digest.as_deref().context("missing digest")?,
        parallel
    ))
    .await
}
pub(super) async fn cached(p: &Package) -> bool {
    package_call("cached", p, 1)
        .await
        .is_ok_and(|reply| reply == "ready")
}
pub(super) async fn open(p: &Package) -> Phase {
    match package_call("open", p, 1).await.as_deref() {
        Ok("opened") => Phase::Ready,
        Ok("permission") => Phase::Permission,
        Ok("invalid") => Phase::DownloadFailed,
        _ => Phase::OpenFailed,
    }
}
pub(super) async fn cancel() {
    let _ = text("cancel").await;
}
pub(super) async fn fetch(p: &Package, parallel: u8, progress: impl Fn(u64)) -> Result<()> {
    let job = package_call("start", p, parallel).await?;
    ensure!(job.parse::<u64>().is_ok());
    let mut received = 0;
    loop {
        crate::runtime_helpers::sleep_for(Duration::from_millis(300)).await;
        let status = text(&format!("progress {job}")).await?;
        if status == "ready" {
            progress(p.size - received);
            return Ok(());
        }
        let total = status.parse::<u64>()?;
        ensure!((received..=p.size).contains(&total));
        progress(total - received);
        received = total;
    }
}
