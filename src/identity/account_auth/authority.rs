use url::Url;

/// Drop the cached authority resolution(s). Called on an explicit reconnect /
/// server switch (`connect()`), so a genuinely re-pointed Account Authority is
/// re-probed instead of served from a stale cache.
pub fn clear_authority_resolver_cache() {
    crate::station_connection::reset_discovery();
}

pub async fn resolve_principal_gate_account_base_url(station_url: &str) -> anyhow::Result<String> {
    Ok(AuthorityResolver::discover(station_url)
        .await?
        .gate_account_base_url)
}

/// T1.Y4 — Account Authority resolver. The Station's root
/// `/_arkret/describe` (service-surface §2.5.1) publishes a strongly-typed
/// `authentication_metadata.account_authority.gate_account_base_url`; every Arkret
/// `/_arkret/gate/account/*` request MUST be derived from that single base,
/// and the available authentication methods come from
/// `authentication_metadata.methods[]`.
///
/// The resolver fails closed: if the describe response does not carry a strong
/// `account_authority`, it errors instead of guessing a per-operation route.
#[derive(Clone, Debug)]
pub struct AuthorityResolver {
    /// Absolute `gate_account_base_url` — the only origin client `gate/account`
    /// calls are routed to (service-surface §2.5.1).
    pub gate_account_base_url: String,
    /// Audience the issued session grant authenticates against.
    pub principal_audience: String,
    /// Station trust domain used by the principal-control bootstrap.
    pub principal_trust_domain: arkret_sdk::TrustDomainId,
    /// Authentication methods the Account Authority accepts.
    pub methods: Vec<arkret_sdk::AuthenticationMethod>,
}

impl AuthorityResolver {
    /// Discover the Account Authority from the Station's root
    /// `/_arkret/describe` and its strongly-typed `authentication_metadata`.
    pub async fn discover(station_url: &str) -> anyhow::Result<Self> {
        let description = crate::station_connection::accepted_description(station_url).await?;
        Self::from_description(station_url, &description)
    }

    pub(crate) fn from_description(
        station_url: &str,
        description: &arkret_sdk::ServiceDescribe,
    ) -> anyhow::Result<Self> {
        let metadata = &description.authentication_metadata;
        let gate_account_base_url = resolve_gate_account_base_url(station_url, metadata)?;
        let principal_audience = description.service_id.to_string();
        Ok(Self {
            gate_account_base_url,
            principal_audience,
            principal_trust_domain: description.trust_domain.clone(),
            methods: metadata.methods.to_vec(),
        })
    }

    /// Pick the first `oidc` method from `authentication_metadata.methods[]`.
    pub fn oidc_method(&self) -> anyhow::Result<arkret_sdk::AuthenticationMethod> {
        if let Some(method) = self
            .methods
            .iter()
            .find(|method| method.method == arkret_sdk::AuthMethodKind::Oidc)
        {
            return Ok(method.clone());
        }
        anyhow::bail!("Station describe published no oidc auth method in methods[]")
    }
}

/// Derive the single client-visible `gate_account_base_url` from `authentication_metadata`.
///
/// The published base is mandatory; the origin is not a fallback route.
pub(crate) fn resolve_gate_account_base_url(
    _station_url: &str,
    metadata: &arkret_sdk::AuthenticationMetadata,
) -> anyhow::Result<String> {
    let authority = metadata.account_authority.as_ref().ok_or_else(|| {
        anyhow::anyhow!("Station describe is missing authentication_metadata.account_authority")
    })?;
    let base = Url::parse(&authority.gate_account_base_url)?;
    arkret_sdk::validate_connection_url(&base, true)?;
    anyhow::ensure!(
        base.origin().ascii_serialization() == authority.origin.as_str(),
        "Account Authority origin differs from its published base"
    );
    Ok(normalize_gate_account_base_url(base.as_str()))
}

fn normalize_gate_account_base_url(base: &str) -> String {
    base.trim_end_matches('/').to_owned()
}
