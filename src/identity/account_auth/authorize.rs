use anyhow::Context;
// Only the `#[cfg(any(target_arch = "wasm32", test))]` scaffold storage-key
// helper hashes with SHA-256; on a native production build this import is
// unused, so it carries the same cfg as its sole consumer.
#[cfg(any(target_arch = "wasm32", test))]
use sha2::{Digest as _, Sha256};
use url::Url;

#[cfg(any(target_arch = "wasm32", test))]
use super::OIDC_SCAFFOLD_STORAGE_KEY_PREFIX;
use super::util::{
    PKCE_VERIFIER_BYTES, STATE_NONCE_TOKEN_BYTES, pkce_code_challenge_s256, preferred_pkce_method,
    random_url_safe_token,
};
use super::{
    INKSON_OIDC_CLIENT_ID, OidcDiscoveryDocument, OidcEntryPoint, OidcScaffoldBundle,
    PersistedOidcScaffold,
};

/// T1.Y1 — build the authorize scaffold (PKCE state/nonce/verifier + the full
/// `authorization_endpoint` URL) directly from standard OIDC discovery and the
/// chosen `methods[].oidc`, without any Arkret-private bridge. `client_id` is
/// taken from the auth method when published, else falls back to the native
/// inkson client id.
pub fn build_oidc_authorize_scaffold(
    discovery: &OidcDiscoveryDocument,
    method: &arkret_sdk::AuthenticationMethod,
    redirect_uri: &str,
    principal_audience: &str,
    entry_point: &OidcEntryPoint,
    ui_locale: &str,
) -> anyhow::Result<OidcScaffoldBundle> {
    if let Some(issuer) = &method.issuer_uri {
        anyhow::ensure!(
            issuer == &discovery.issuer,
            "OIDC discovery issuer differs from the selected Station authentication method"
        );
    }
    let client_id = method
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| INKSON_OIDC_CLIENT_ID.to_owned());
    let state = random_url_safe_token(STATE_NONCE_TOKEN_BYTES)?;
    let nonce = random_url_safe_token(STATE_NONCE_TOKEN_BYTES)?;
    let code_verifier = random_url_safe_token(PKCE_VERIFIER_BYTES)?;
    preferred_pkce_method(&discovery.code_challenge_methods_supported)
        .ok_or_else(|| anyhow::anyhow!("OIDC issuer must support PKCE S256"))?;
    let code_challenge = pkce_code_challenge_s256(&code_verifier);
    let authorize_url = build_standard_authorize_url(
        discovery,
        method,
        &client_id,
        redirect_uri,
        entry_point,
        ui_locale,
        &state,
        &nonce,
        &code_challenge,
    )?;
    Ok(OidcScaffoldBundle {
        client_id,
        state,
        nonce,
        code_verifier,
        authorize_url,
        callback_uri: redirect_uri.to_owned(),
        principal_audience: principal_audience.to_owned(),
    })
}

/// Build a standard OpenID Connect authorization-code + PKCE authorize URL
/// from a discovery document and auth method. No Arkret-private scopes are
/// required: `scope` is `openid` plus the method's declared scopes. Device and
/// Station bindings belong to the typed AccountHandoff/session wire,
/// not OAuth scope or RFC 8707 resource projection.
#[allow(clippy::too_many_arguments)]
fn build_standard_authorize_url(
    discovery: &OidcDiscoveryDocument,
    method: &arkret_sdk::AuthenticationMethod,
    client_id: &str,
    redirect_uri: &str,
    entry_point: &OidcEntryPoint,
    ui_locale: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> anyhow::Result<String> {
    let mut url = Url::parse(&discovery.authorization_endpoint).with_context(|| {
        format!(
            "invalid authorization_endpoint: {}",
            discovery.authorization_endpoint
        )
    })?;
    let mut scope_tokens: Vec<String> = vec!["openid".to_owned()];
    for scope in &method.scopes {
        let scope = scope.trim();
        if !scope.is_empty() && !scope_tokens.iter().any(|existing| existing == scope) {
            scope_tokens.push(scope.to_owned());
        }
    }
    if !discovery.scopes_supported.is_empty()
        && scope_tokens.iter().any(|requested| {
            !discovery
                .scopes_supported
                .iter()
                .any(|supported| supported == requested)
        })
    {
        anyhow::bail!("OIDC issuer does not advertise every requested scope");
    }
    let scope = scope_tokens.join(" ");
    let pkce_method = preferred_pkce_method(&discovery.code_challenge_methods_supported)
        .ok_or_else(|| anyhow::anyhow!("OIDC issuer must support PKCE S256"))?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("response_type", "code");
        query.append_pair("client_id", client_id);
        query.append_pair("redirect_uri", redirect_uri);
        query.append_pair("scope", &scope);
        query.append_pair("state", state);
        query.append_pair("nonce", nonce);
        if !ui_locale.trim().is_empty() {
            query.append_pair("ui_locales", ui_locale.trim());
        }
        // This selects only the Account Authority interaction surface. The
        // returned typed handoff remains authoritative for the authenticated
        // account's bound or identity-creation state.
        match entry_point {
            OidcEntryPoint::CreateIdentity => {
                query.append_pair("prompt", "create");
            }
            OidcEntryPoint::SignIn => {
                query.append_pair("prompt", "login");
                query.append_pair("max_age", "0");
            }
        }
        query.append_pair("code_challenge_method", pkce_method);
        query.append_pair("code_challenge", code_challenge);
    }
    Ok(url.to_string())
}

/// Assemble the durable scaffold record from a freshly-built authorize bundle
/// plus the resolved Account Authority routing. Persisted across the browser
/// redirect so the callback can restore PKCE verifier / state / nonce and the
/// routing needed for either a returning-device session grant or an account
/// handoff.
pub fn build_persisted_oidc_scaffold(
    station_binding: &arkret_sdk::StationConnectionBinding,
    bundle: &OidcScaffoldBundle,
    gate_account_base_url: &str,
    station_url: &str,
    device_id: &str,
    issuer: &str,
    principal_trust_domain: &arkret_sdk::TrustDomainId,
    expected_principal_did: Option<&arkret_sdk::Did>,
    expected_device_id: Option<&arkret_sdk::DeviceId>,
) -> PersistedOidcScaffold {
    PersistedOidcScaffold {
        station_binding: station_binding.clone(),
        expected_state: bundle.state.clone(),
        expected_nonce: bundle.nonce.clone(),
        code_verifier: bundle.code_verifier.clone(),
        client_id: bundle.client_id.clone(),
        station_url: station_url.to_owned(),
        device_id: device_id.to_owned(),
        principal_audience: bundle.principal_audience.clone(),
        callback_uri: bundle.callback_uri.clone(),
        authorize_url: bundle.authorize_url.clone(),
        issuer: issuer.to_owned(),
        gate_account_base_url: gate_account_base_url.to_owned(),
        principal_trust_domain: principal_trust_domain.to_string(),
        expected_principal_did: expected_principal_did.cloned(),
        expected_device_id: expected_device_id.cloned(),
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn oidc_scaffold_storage_key(state: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"inkson.oidc-scaffold-state-v1\0");
    digest.update(state.as_bytes());
    format!(
        "{OIDC_SCAFFOLD_STORAGE_KEY_PREFIX}{}",
        arkret_sdk::base64url_encode(digest.finalize())
    )
}

#[cfg(target_arch = "wasm32")]
pub fn persist_oidc_scaffold(payload: &PersistedOidcScaffold) -> anyhow::Result<()> {
    let window =
        web_sys::window().ok_or_else(|| anyhow::anyhow!("browser window is not available"))?;
    let storage = window
        .local_storage()
        .map_err(|error| anyhow::anyhow!("failed to access localStorage: {error:?}"))?
        .ok_or_else(|| anyhow::anyhow!("localStorage is not available"))?;
    storage
        .set_item(
            &oidc_scaffold_storage_key(&payload.expected_state),
            &serde_json::to_string(payload)?,
        )
        .map_err(|error| anyhow::anyhow!("failed to persist OIDC scaffold: {error:?}"))?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
static NATIVE_LOGIN: std::sync::Mutex<Option<PersistedOidcScaffold>> = std::sync::Mutex::new(None);

#[cfg(not(target_arch = "wasm32"))]
pub fn persist_oidc_scaffold(payload: &PersistedOidcScaffold) -> anyhow::Result<()> {
    *NATIVE_LOGIN
        .lock()
        .map_err(|_| anyhow::anyhow!("login lock"))? = Some(payload.clone());
    Ok(())
}

#[cfg(target_arch = "wasm32")]
pub fn restore_oidc_scaffold(state: &str) -> anyhow::Result<Option<PersistedOidcScaffold>> {
    let window =
        web_sys::window().ok_or_else(|| anyhow::anyhow!("browser window is not available"))?;
    let Some(storage) = window
        .local_storage()
        .map_err(|error| anyhow::anyhow!("failed to access localStorage: {error:?}"))?
    else {
        return Ok(None);
    };
    let Some(payload) = storage
        .get_item(&oidc_scaffold_storage_key(state))
        .map_err(|error| anyhow::anyhow!("failed to load OIDC scaffold: {error:?}"))?
    else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_str(&payload)?))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn restore_oidc_scaffold(state: &str) -> anyhow::Result<Option<PersistedOidcScaffold>> {
    let slot = NATIVE_LOGIN
        .lock()
        .map_err(|_| anyhow::anyhow!("login lock"))?;
    Ok(slot.as_ref().filter(|v| v.expected_state == state).cloned())
}

#[cfg(target_arch = "wasm32")]
pub fn clear_persisted_oidc_scaffold(state: &str) -> anyhow::Result<()> {
    let window =
        web_sys::window().ok_or_else(|| anyhow::anyhow!("browser window is not available"))?;
    let Some(storage) = window
        .local_storage()
        .map_err(|error| anyhow::anyhow!("failed to access localStorage: {error:?}"))?
    else {
        return Ok(());
    };
    storage
        .remove_item(&oidc_scaffold_storage_key(state))
        .map_err(|error| anyhow::anyhow!("failed to clear OIDC scaffold: {error:?}"))?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn clear_persisted_oidc_scaffold(state: &str) -> anyhow::Result<()> {
    let mut slot = NATIVE_LOGIN
        .lock()
        .map_err(|_| anyhow::anyhow!("login lock"))?;
    if slot.as_ref().is_some_and(|v| v.expected_state == state) {
        *slot = None;
    }
    Ok(())
}

/// Remove every pending redirect scaffold when ending the browser session.
/// Individual callbacks always use [`clear_persisted_oidc_scaffold`] so one
/// flow cannot delete another flow's PKCE/state record.
#[cfg(target_arch = "wasm32")]
pub fn clear_all_persisted_oidc_scaffolds() -> anyhow::Result<()> {
    let window =
        web_sys::window().ok_or_else(|| anyhow::anyhow!("browser window is not available"))?;
    let Some(storage) = window
        .local_storage()
        .map_err(|error| anyhow::anyhow!("failed to access localStorage: {error:?}"))?
    else {
        return Ok(());
    };
    let mut keys = Vec::new();
    for index in 0..storage.length().unwrap_or_default() {
        if let Ok(Some(key)) = storage.key(index)
            && key.starts_with(OIDC_SCAFFOLD_STORAGE_KEY_PREFIX)
        {
            keys.push(key);
        }
    }
    for key in keys {
        storage
            .remove_item(&key)
            .map_err(|error| anyhow::anyhow!("failed to clear OIDC scaffold: {error:?}"))?;
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn clear_all_persisted_oidc_scaffolds() -> anyhow::Result<()> {
    *NATIVE_LOGIN
        .lock()
        .map_err(|_| anyhow::anyhow!("login lock"))? = None;
    Ok(())
}

#[cfg(test)]
mod storage_scope_tests {
    use super::*;

    #[test]
    fn oidc_scaffold_keys_are_isolated_by_state() {
        assert_ne!(
            oidc_scaffold_storage_key("state-a"),
            oidc_scaffold_storage_key("state-b")
        );
    }
}
