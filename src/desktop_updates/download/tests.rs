use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::Barrier;

use super::*;

#[test]
fn stable_version_and_platform_match_release_workflow() {
    for (os, arch, suffix) in [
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
                name: format!("inkson-{tag}-{suffix}"),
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

const CONTENT: &str = "0123456789abcde";
async fn fixture(mode: &'static str) -> (Client, Package) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/installer", listener.local_addr().unwrap());
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap();
    let p = Package {
        tag: "v1.0.0".into(),
        name: "installer".into(),
        size: CONTENT.len() as u64,
        url,
        digest: Some(hex::encode(Sha256::digest(CONTENT.as_bytes()))),
    };
    tokio::spawn(async move {
        let count = if mode == "parallel" { 4 } else { 1 };
        let barrier = Arc::new(Barrier::new(count));
        for _ in 0..count {
            let (mut sock, _) = listener.accept().await.unwrap();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    buf.push(sock.read_u8().await.unwrap());
                }
                let request = String::from_utf8(buf).unwrap().to_lowercase();
                if mode == "single" || mode == "fallback" {
                    assert_eq!(request.contains("range: bytes="), mode == "fallback");
                    sock.write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{CONTENT}")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                    return;
                }
                let range = request
                    .split("range: bytes=")
                    .nth(1)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap();
                let (a, b) = range.split_once('-').unwrap();
                let body = &CONTENT[a.parse::<usize>().unwrap()..=b.parse::<usize>().unwrap()];
                let total = if mode == "wrong" { 16 } else { 15 };
                sock.write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {range}/{total}\r\n\r\n",body.len()).as_bytes()).await.unwrap();
                // No body can complete until every range has been requested.
                barrier.wait().await;
                if mode == "stall" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                let _ = sock.write_all(body.as_bytes()).await;
            });
        }
    });
    (client, p)
}

#[tokio::test]
async fn parallel_ranges_single_stream_and_ignored_range() {
    for mode in ["parallel", "single", "fallback"] {
        let (client, p) = fixture(mode).await;
        let dir = tempfile::tempdir().unwrap();
        let count = std::cell::Cell::new(0);
        let path = download(
            &client,
            &p,
            dir.path(),
            if mode == "single" { 1 } else { 4 },
            |n| count.set(count.get() + n),
        )
        .await
        .unwrap();
        assert_eq!(count.get(), p.size);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), CONTENT);
        std::fs::write(&path, "X123456789abcde").unwrap();
        assert!(verify(&path, &p).await.is_err());
    }
}

#[tokio::test]
async fn invalid_range_bad_digest_and_cancellation_never_publish() {
    for mode in ["wrong", "fallback", "stall"] {
        let (client, mut p) = fixture(mode).await;
        if mode == "fallback" {
            p.digest = Some("0".repeat(64));
        }
        let dir = tempfile::tempdir().unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            download(&client, &p, dir.path(), 4, |_| {}),
        )
        .await;
        if mode == "stall" {
            assert!(result.is_err());
        } else {
            assert!(result.unwrap().is_err());
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
