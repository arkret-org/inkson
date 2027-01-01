//! Release metadata and bounded, independently positioned HTTP range streams.
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use futures_util::future::try_join_all;
use reqwest::{Client, Response, StatusCode, header};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const API: &str = "https://api.github.com/repos/arkret-org/inkson/releases/latest";
const LIMIT: u64 = 1024 * 1024 * 1024;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    digest: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Package {
    pub tag: String,
    pub name: String,
    pub size: u64,
    url: String,
    digest: Option<String>,
}

#[cfg(test)]
impl Package {
    pub(crate) fn sample() -> Self {
        Self {
            tag: "v1.0.0".into(),
            name: "installer".into(),
            size: 1024,
            url: String::new(),
            digest: None,
        }
    }
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .user_agent(concat!("Inkson/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(12))
        .read_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(1800))
        .build()?)
}

fn select(release: Release, current: &str, os: &str, arch: &str) -> Result<Option<Package>> {
    let tag = release.tag_name;
    let version = Version::parse(tag.strip_prefix('v').context("tag")?)?;
    ensure!(
        !release.draft && !release.prerelease && version.pre.is_empty() && version.build.is_empty()
    );
    if !version.cmp_precedence(&Version::parse(current)?).is_gt() {
        return Ok(None);
    }
    let suffix = match (os, arch) {
        ("windows", "x86_64") => "windows-x64-setup.exe",
        ("macos", "aarch64" | "x86_64") => "macos-universal.pkg",
        ("linux", "aarch64") => "linux-arm64.deb",
        ("linux", "x86_64") => "linux-x64.deb",
        _ => anyhow::bail!("unsupported platform"),
    };
    let name = format!("inkson-{tag}-{suffix}");
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == name)
        .context("installer")?;
    ensure!((1..=LIMIT).contains(&asset.size));
    let digest = asset
        .digest
        .as_deref()
        .map(|s| s.strip_prefix("sha256:").context("digest"))
        .transpose()?
        .map(str::to_owned);
    if digest.is_none() {
        ensure!(
            release
                .assets
                .iter()
                .any(|a| a.name == format!("{name}.sha256"))
        );
    }
    let url = format!(
        "{}/releases/download/{tag}/{name}",
        env!("CARGO_PKG_REPOSITORY")
    );
    Ok(Some(Package {
        tag,
        name,
        size: asset.size,
        url,
        digest,
    }))
}

async fn bounded(client: &Client, url: &str, max: usize) -> Result<Vec<u8>> {
    let mut response = client
        .get(url)
        .timeout(Duration::from_secs(30))
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(bytes.len() + chunk.len() <= max);
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) enum Check {
    Unpublished,
    Current,
    Available(Package),
}

pub(super) async fn check() -> Result<Check> {
    let client = client()?;
    let bytes = match bounded(&client, API, 2 * 1024 * 1024).await {
        Err(error)
            if error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
                == Some(StatusCode::NOT_FOUND) =>
        {
            return Ok(Check::Unpublished);
        }
        result => result?,
    };
    let Some(mut p) = select(
        serde_json::from_slice(&bytes)?,
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    )?
    else {
        return Ok(Check::Current);
    };
    if p.digest.is_none() {
        let bytes = bounded(&client, &format!("{}.sha256", p.url), 512).await?;
        let text = std::str::from_utf8(&bytes)?.trim_end();
        p.digest = Some(
            text.strip_suffix(&format!("  {}", p.name))
                .context("checksum filename")?
                .to_owned(),
        );
    }
    ensure!(
        p.digest
            .as_ref()
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    Ok(Check::Available(p))
}

async fn request(client: &Client, p: &Package, start: u64, end: u64) -> Result<Response> {
    let mut get = client
        .get(&p.url)
        .header(header::ACCEPT_ENCODING, "identity");
    if end - start < p.size {
        get = get.header(header::RANGE, format!("bytes={start}-{}", end - 1));
    }
    Ok(get.send().await?.error_for_status()?)
}

async fn write(
    response: Response,
    tmp: &tempfile::NamedTempFile,
    start: u64,
    end: u64,
    total: u64,
    progress: &impl Fn(u64),
) -> Result<()> {
    let mut response = response;
    if end - start == total {
        ensure!(response.status() == StatusCode::OK);
    } else {
        ensure!(response.status() == StatusCode::PARTIAL_CONTENT);
        let expected = format!("bytes {start}-{}/{total}", end - 1);
        ensure!(
            response
                .headers()
                .get(header::CONTENT_RANGE)
                .is_some_and(|v| v == expected.as_str())
        );
    }
    ensure!(response.content_length().is_none_or(|n| n == end - start));
    let mut out = tokio::fs::File::from_std(tmp.reopen()?);
    out.seek(std::io::SeekFrom::Start(start)).await?;
    let mut offset = start;
    while let Some(bytes) = response.chunk().await? {
        offset += bytes.len() as u64;
        ensure!(offset <= end);
        out.write_all(&bytes).await?;
        progress(bytes.len() as u64);
    }
    ensure!(offset == end);
    out.flush().await?;
    Ok(())
}

pub(super) async fn verify(path: &Path, p: &Package) -> Result<()> {
    let mut file = tokio::fs::File::open(path).await?;
    ensure!(file.metadata().await?.len() == p.size);
    let mut hash = Sha256::new();
    let mut buf = vec![0; 256 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    ensure!(
        p.digest.as_deref() == Some(hex::encode(hash.finalize()).as_str()),
        "SHA-256 mismatch"
    );
    Ok(())
}

pub(super) fn installer(p: &Package) -> PathBuf {
    crate::state::app_data_dir().join("updates").join(&p.name)
}

pub(super) async fn fetch(p: &Package, parallel: u8, progress: impl Fn(u64)) -> Result<PathBuf> {
    let dir = crate::state::app_data_dir().join("updates");
    ensure!(dir.is_absolute());
    tokio::fs::create_dir_all(&dir).await?;
    download(&client()?, p, &dir, parallel, progress).await
}

async fn download(
    client: &Client,
    p: &Package,
    dir: &Path,
    parallel: u8,
    progress: impl Fn(u64),
) -> Result<PathBuf> {
    let path = dir.join(&p.name);
    if verify(&path, p).await.is_ok() {
        return Ok(path);
    }
    let tmp = tempfile::NamedTempFile::new_in(dir)?;
    let count = u64::from(parallel.clamp(1, 8)).min(p.size);
    let end = p.size / count;
    // Reuse the first response when a server ignores Range.
    let first = request(client, p, 0, end).await?;
    if first.status() == StatusCode::OK {
        write(first, &tmp, 0, p.size, p.size, &progress).await?;
    } else {
        let file = &tmp;
        let report = &progress;
        let rest = try_join_all((1..count).map(|i| async move {
            let start = p.size * i / count;
            let stop = p.size * (i + 1) / count;
            write(
                request(client, p, start, stop).await?,
                file,
                start,
                stop,
                p.size,
                report,
            )
            .await
        }));
        tokio::try_join!(write(first, &tmp, 0, end, p.size, &progress), rest)?;
    }
    verify(tmp.path(), p).await?;
    tmp.persist(&path)?;
    Ok(path)
}

#[cfg(test)]
mod tests;
