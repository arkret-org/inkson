//! Native sign-in. Bind the registered loopback origin before launching the browser.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use url::Url;

pub(crate) const REDIRECT: &str = "http://127.0.0.1/auth/callback";

fn callback(target: &str, expected: &str) -> Result<String> {
    ensure!(target.starts_with("/auth/callback?") && !target.contains('#'));
    let url = Url::parse(&format!("http://127.0.0.1{target}"))?;
    let mut states = url.query_pairs().filter(|(k, _)| k == "state");
    ensure!(
        !expected.is_empty()
            && states.next().is_some_and(|(_, v)| v == expected)
            && states.next().is_none()
    );
    let mut results = url
        .query_pairs()
        .filter(|(k, _)| k == "code" || k == "error");
    ensure!(results.next().is_some_and(|(_, v)| !v.trim().is_empty()) && results.next().is_none());
    Ok(url.into())
}

fn request(stream: &mut std::net::TcpStream, host: &str) -> Result<String> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut lines = BufReader::new(stream.take(16384)).lines();
    let first = lines.next().ok_or_else(|| anyhow::anyhow!("empty"))??;
    let target = first
        .strip_prefix("GET ")
        .and_then(|s| s.strip_suffix(" HTTP/1.1"))
        .filter(|s| s.is_ascii() && !s.contains(char::is_whitespace))
        .ok_or_else(|| anyhow::anyhow!("invalid request"))?;
    let mut valid = false;
    for line in lines {
        let line = line?;
        if line.is_empty() && valid {
            return Ok(target.to_owned());
        }
        if let Some((key, val)) = line.split_once(':')
            && key.eq_ignore_ascii_case("host")
        {
            ensure!(!valid && val.trim() == host);
            valid = true;
        }
    }
    anyhow::bail!("invalid headers")
}

pub(crate) fn receive(authorize: &str, expected: &str) -> Result<String> {
    let listener = TcpListener::bind(("127.0.0.1", 80))?;
    listener.set_nonblocking(true)?;
    super::open_oidc_authorize_url(authorize)?;
    let deadline = Instant::now() + Duration::from_secs(180);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Ok(url) =
                    request(&mut stream, "127.0.0.1").and_then(|s| callback(&s, expected))
                {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n<script>history.replaceState(null,'','/auth/callback')</script>Return to Inkson.")?;
                    return Ok(url);
                }
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("browser response timed out")
}

// Local test issuer uses a private CA. Relay only its validated final redirect,
// never a password, session cookie or verifier. No code on the process command line.
#[cfg(all(feature = "spec-conformance", feature = "desktop", windows))]
pub(crate) fn test_redirect(redirect: &str, state: &str) -> Result<()> {
    let url = Url::parse(redirect)?;
    ensure!(url.as_str().starts_with(&format!("{REDIRECT}?")) && url.fragment().is_none());
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("random"))?;
    let path = format!(
        "/{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let relay = TcpListener::bind(("127.0.0.1", 0))?;
    let host = relay.local_addr()?.to_string();
    let start = format!("http://{host}{path}");
    let location = url.clone();
    relay.set_nonblocking(true)?;
    std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(45);
        while Instant::now() < until {
            if let Ok((mut stream, _)) = relay.accept()
                && request(&mut stream, &host).is_ok_and(|s| s == path)
            {
                let _ = write!(
                    stream,
                    "HTTP/1.1 303 See Other\r\nLocation: {location}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n"
                );
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    });
    ensure!(receive(&start, state)? == url.as_str());
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn callback_is_bound_to_exact_path_and_single_result() {
        assert!(super::callback("/auth/callback?state=s&code=c", "s").is_ok());
        for target in [
            "/?state=s&code=c",
            "/auth/callback?state=x&code=c",
            "/auth/callback?state=s&state=s&code=c",
            "/auth/callback?state=s&code=c&error=e",
            "/auth/callback?state=s&code=",
        ] {
            assert!(super::callback(target, "s").is_err());
        }
    }
}
