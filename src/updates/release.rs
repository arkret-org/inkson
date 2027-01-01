//! Stable release selection shared by native desktop and the bundled Android client.
use anyhow::{Context, Result, ensure};
use reqwest::StatusCode;
use semver::Version;
use serde::Deserialize;

use super::platform;

pub(super) const API: &str = "https://api.github.com/repos/arkret-org/inkson/releases/latest";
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
    pub(super) url: String,
    pub(super) digest: Option<String>,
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
        ("android", _) => "android-universal.apk",
        ("windows", "x86_64") => "windows-x64-setup.exe",
        ("macos", "aarch64" | "x86_64") => "macos-universal.pkg",
        ("linux", "aarch64") => "linux-arm64.deb",
        ("linux", "x86_64") => "linux-x64.deb",
        _ => anyhow::bail!("unsupported platform"),
    };
    let name = if os == "android" {
        format!("inkson-{version}-{suffix}")
    } else {
        format!("inkson-{tag}-{suffix}")
    };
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

pub(super) enum Check {
    Unpublished,
    Current,
    Available(Package),
}

pub(super) async fn check() -> Result<Check> {
    let client = platform::client()?;
    let bytes = match platform::bounded(&client, API, 2 * 1024 * 1024).await {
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
        if cfg!(target_arch = "wasm32") {
            "android"
        } else {
            std::env::consts::OS
        },
        std::env::consts::ARCH,
    )?
    else {
        return Ok(Check::Current);
    };
    if p.digest.is_none() {
        let bytes = platform::bounded(&client, &format!("{}.sha256", p.url), 512).await?;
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

#[test]
fn android_rejects_preview_and_missing_checksum() {
    let release = |name: &str, digest: Option<String>| Release {
        tag_name: "v1.0.0".into(),
        draft: false,
        prerelease: false,
        assets: vec![Asset {
            name: name.into(),
            size: 100,
            digest,
        }],
    };
    assert!(
        select(
            release(
                "inkson-1.0.0-android-universal-preview.apk",
                Some(format!("sha256:{}", "0".repeat(64)))
            ),
            "0.1.0",
            "android",
            "x86_64"
        )
        .is_err()
    );
    assert!(
        select(
            release("inkson-1.0.0-android-universal.apk", None),
            "0.1.0",
            "android",
            "aarch64"
        )
        .is_err()
    );
}

#[test]
fn stable_version_and_platform_match_release_workflow() {
    for (os, arch, suffix) in [
        ("android", "aarch64", "android-universal.apk"),
        ("windows", "x86_64", "windows-x64-setup.exe"),
        ("linux", "aarch64", "linux-arm64.deb"),
        ("linux", "x86_64", "linux-x64.deb"),
        ("macos", "aarch64", "macos-universal.pkg"),
        ("macos", "x86_64", "macos-universal.pkg"),
    ] {
        let release = |tag: &str| Release {
            tag_name: tag.into(),
            draft: false,
            prerelease: false,
            assets: vec![Asset {
                name: format!(
                    "inkson-{}-{suffix}",
                    if os == "android" { &tag[1..] } else { tag }
                ),
                size: 42,
                digest: Some(format!("sha256:{}", "0".repeat(64))),
            }],
        };
        assert!(
            select(release("v0.10.0"), "0.9.9", os, arch)
                .unwrap()
                .is_some()
        );
        assert!(
            select(release("v0.10.0"), "0.10.0", os, arch)
                .unwrap()
                .is_none()
        );
        assert!(
            select(release("v0.10.0"), "1.0.0", os, arch)
                .unwrap()
                .is_none()
        );
        assert!(select(release("v1.0.0-beta"), "0.1.0", os, arch).is_err());
        assert!(select(release("v1.0.0"), "0.1.0", "windows", "aarch64").is_err());
    }
}
