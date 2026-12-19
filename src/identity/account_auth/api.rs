use std::time::Duration;

use anyhow::Context;
use reqwest::header::{HeaderValue, RETRY_AFTER};
use reqwest::{Client, StatusCode};
use url::Url;

use super::OidcDiscoveryDocument;

const OIDC_DISCOVERY_DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(5);
const OIDC_DISCOVERY_MAX_TOTAL_WAIT: Duration = Duration::from_secs(60);

fn discovery_retry_delay(
    status: StatusCode,
    retry_after: Option<&HeaderValue>,
) -> Option<Duration> {
    if !matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    ) {
        return None;
    }
    let seconds = retry_after
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .map(|seconds| seconds.max(1));
    Some(
        seconds
            .map(Duration::from_secs)
            .unwrap_or(OIDC_DISCOVERY_DEFAULT_RETRY_DELAY),
    )
}

/// Standard OIDC discovery URL for an auth method: the explicit
/// `openid_configuration` when present, else `{issuer}/.well-known/openid-configuration`.
pub fn oidc_discovery_url(method: &arkret_sdk::AuthenticationMethod) -> Option<String> {
    if let Some(config) = method
        .openid_configuration_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(config.to_owned());
    }
    method
        .issuer_uri
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|issuer| {
            format!(
                "{}/.well-known/openid-configuration",
                issuer.trim_end_matches('/')
            )
        })
}

pub async fn provider_sessions_url(
    station: &str,
    principal: &arkret_sdk::DidCoreId,
) -> anyhow::Result<Option<Url>> {
    let authority = super::AuthorityResolver::discover(station).await?;
    let Ok(method) = authority.oidc_method() else {
        return Ok(None);
    };
    let Some(discovery_url) = oidc_discovery_url(&method) else {
        return Ok(None);
    };
    let document = fetch_oidc_discovery(&discovery_url).await?;
    Ok(bound_sessions_url(
        &document,
        method.issuer_uri.as_deref(),
        principal.as_str(),
    ))
}

fn bound_sessions_url(
    document: &OidcDiscoveryDocument,
    issuer: Option<&str>,
    principal: &str,
) -> Option<Url> {
    if issuer != Some(document.issuer.as_str()) {
        return None;
    }
    let mut target = Url::parse(document.bound_sessions_uri.as_str()?).ok()?;
    let authorization = Url::parse(&document.authorization_endpoint).ok()?;
    let loopback = matches!(target.host(), Some(url::Host::Domain("localhost")))
        || matches!(target.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(target.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    if target.origin() != authorization.origin()
        || !(target.scheme() == "https" || target.scheme() == "http" && loopback)
        || !target.username().is_empty()
        || target.password().is_some()
        || target.fragment().is_some()
        || target.query_pairs().any(|(key, _)| key == "principal_id")
    {
        return None;
    }
    target
        .query_pairs_mut()
        .append_pair("principal_id", principal);
    Some(target)
}

/// Standard OIDC discovery (`/.well-known/openid-configuration`) for the
/// chosen `methods[].oidc`. `openid_configuration` is taken verbatim from
/// the auth method when present; otherwise it is derived from the issuer.
/// No Arkret-private OAuth endpoint family is involved.
pub async fn fetch_oidc_discovery(discovery_url: &str) -> anyhow::Result<OidcDiscoveryDocument> {
    let url = Url::parse(discovery_url)
        .with_context(|| format!("invalid OIDC discovery URL: {discovery_url}"))?;
    #[cfg(target_arch = "wasm32")]
    let client = Client::new();
    #[cfg(not(target_arch = "wasm32"))]
    let client = arkret_egress_reqwest::apply_explicit_tls_roots(Client::builder())
        .map_err(anyhow::Error::msg)?
        .build()?;
    let mut total_wait = Duration::ZERO;
    let mut attempt = 0_u32;

    loop {
        attempt += 1;
        let response = client
            .get(url.clone())
            .send()
            .await
            .context("OIDC discovery request failed")?;

        if response.status().is_success() {
            return response
                .json()
                .await
                .context("parse OIDC discovery document");
        }

        let retry_delay =
            discovery_retry_delay(response.status(), response.headers().get(RETRY_AFTER));
        if let Some(delay) = retry_delay
            && total_wait
                .checked_add(delay)
                .is_some_and(|next| next <= OIDC_DISCOVERY_MAX_TOTAL_WAIT)
        {
            total_wait += delay;
            tracing::info!(
                %discovery_url,
                attempt,
                retry_after_seconds = delay.as_secs(),
                total_wait_seconds = total_wait.as_secs(),
                "OIDC discovery is temporarily unavailable; retrying"
            );
            crate::runtime_helpers::sleep_for(delay).await;
            continue;
        }

        let status = response.status();
        return response
            .error_for_status()
            .with_context(|| {
                if total_wait.is_zero() {
                    format!("OIDC discovery returned {status}")
                } else {
                    format!(
                        "OIDC discovery remained unavailable after {} seconds ({attempt} attempts); last status was {status}",
                        total_wait.as_secs()
                    )
                }
            })?
            .json()
            .await
            .context("parse OIDC discovery document");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_portal_requires_pinned_issuer_and_explicit_safe_destination() {
        let mut document: OidcDiscoveryDocument = serde_json::from_value(serde_json::json!({
            "issuer": "https://id.example/", "authorization_endpoint": "https://accounts.example/authorize"
        })).unwrap();
        let resolve = |doc: &OidcDiscoveryDocument| {
            bound_sessions_url(doc, Some("https://id.example/"), "user:a")
        };
        assert!(resolve(&document).is_none());
        for invalid in [
            "https://elsewhere.example/sessions",
            "http://accounts.example/sessions",
            "file:///sessions",
            "https://accounts.example/?principal_id=x",
        ] {
            document.bound_sessions_uri = invalid.into();
            assert!(resolve(&document).is_none());
        }
        document.bound_sessions_uri = "https://accounts.example/prefix/sessions".into();
        assert!(bound_sessions_url(&document, Some("https://other.example/"), "user:a").is_none());
        assert_eq!(
            resolve(&document).unwrap().as_str(),
            "https://accounts.example/prefix/sessions?principal_id=user%3Aa"
        );
    }

    #[test]
    fn transient_gateway_errors_honor_retry_after_seconds() {
        let retry_after = HeaderValue::from_static("7");
        for status in [
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert_eq!(
                discovery_retry_delay(status, Some(&retry_after)),
                Some(Duration::from_secs(7))
            );
        }
    }

    #[test]
    fn service_unavailable_uses_bounded_default_for_invalid_retry_after() {
        let retry_after = HeaderValue::from_static("not-a-delay");
        assert_eq!(
            discovery_retry_delay(StatusCode::SERVICE_UNAVAILABLE, Some(&retry_after)),
            Some(OIDC_DISCOVERY_DEFAULT_RETRY_DELAY)
        );
    }

    #[test]
    fn permanent_discovery_errors_are_not_retried() {
        assert_eq!(discovery_retry_delay(StatusCode::BAD_REQUEST, None), None);
        assert_eq!(discovery_retry_delay(StatusCode::NOT_FOUND, None), None);
    }
}
