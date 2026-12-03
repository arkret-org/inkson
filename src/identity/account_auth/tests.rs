use url::Url;

use super::*;

/// PKCE verifier MUST be 43 chars for our 32-byte seed (RFC 7636 §4.1
/// allows 43-128). Any drift from 32-byte seeds breaks the S256 fixed
/// challenge size; pin it so a future refactor catches the mismatch.
#[test]
fn pkce_verifier_is_url_safe_43_chars() {
    let verifier = random_url_safe_token(PKCE_VERIFIER_BYTES).unwrap();
    assert_eq!(verifier.len(), 43, "32-byte seed → 43-char URL-safe base64");
    assert!(
        verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "must be URL-safe base64 (no padding, no +/)"
    );
}

/// Two consecutive verifier draws MUST differ. If `random_url_safe_token`
/// ever falls back to a deterministic source this test fires.
#[test]
fn random_tokens_are_unguessable() {
    let a = random_url_safe_token(PKCE_VERIFIER_BYTES).unwrap();
    let b = random_url_safe_token(PKCE_VERIFIER_BYTES).unwrap();
    assert_ne!(a, b, "RNG must not return the same value twice in a row");
}

/// S256 challenge for a known verifier matches the RFC 7636 Appendix B
/// test vector — confirms we hash the right bytes and base64-encode
/// without padding.
#[test]
fn s256_challenge_matches_rfc7636_test_vector() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = pkce_code_challenge_s256(verifier);
    assert_eq!(
        challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "S256 challenge MUST match RFC 7636 Appendix B"
    );
}

/// `open_oidc_authorize_url` MUST refuse non-http(s) schemes —
/// hand-crafted `javascript:` / `file:` URLs would be a phishing
/// surface on the desktop target.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn open_oidc_authorize_url_rejects_non_http_schemes() {
    let result = open_oidc_authorize_url("javascript:alert(1)");
    assert!(result.is_err(), "javascript: scheme MUST be rejected");
    let result = open_oidc_authorize_url("file:///etc/passwd");
    assert!(result.is_err(), "file: scheme MUST be rejected");
}

#[test]
fn callback_url_uses_current_href_when_query_is_present() {
    let callback = callback_url_with_query(
        "http://127.0.0.1:8080/auth/callback?code=c&state=s",
        Some("http://127.0.0.1:8080/auth/callback?code=old&state=old"),
    )
    .unwrap();
    assert_eq!(
        callback,
        "http://127.0.0.1:8080/auth/callback?code=c&state=s"
    );
}

#[test]
fn callback_url_falls_back_to_initial_navigation_after_router_strips_query() {
    let callback = callback_url_with_query(
        "http://127.0.0.1:8080/auth/callback",
        Some("http://127.0.0.1:8080/auth/callback?code=c&state=s"),
    )
    .unwrap();
    assert_eq!(
        callback,
        "http://127.0.0.1:8080/auth/callback?code=c&state=s"
    );
}

#[test]
fn callback_url_rejects_initial_navigation_from_different_location() {
    let err = callback_url_with_query(
        "http://127.0.0.1:8080/auth/callback",
        Some("http://127.0.0.1:8080/other?code=c&state=s"),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("does not contain callback query parameters")
    );
}

fn test_discovery() -> OidcDiscoveryDocument {
    OidcDiscoveryDocument {
        issuer: "https://issuer.example".to_owned(),
        authorization_endpoint: "https://issuer.example/auth".to_owned(),
        bound_sessions_uri: serde_json::Value::Null,
        code_challenge_methods_supported: vec!["S256".to_owned()],
        scopes_supported: vec!["openid".to_owned(), "profile".to_owned()],
    }
}

fn test_oidc_method() -> arkret_sdk::AuthenticationMethod {
    arkret_sdk::AuthenticationMethod {
        method: arkret_sdk::AuthMethodKind::Oidc,
        issuer_uri: Some("https://issuer.example".to_owned()),
        provider_uri: None,
        openid_configuration_url: Some(
            "https://issuer.example/.well-known/openid-configuration".to_owned(),
        ),
        client_id: Some("inkson-test".to_owned()),
        scopes: vec!["openid".to_owned(), "profile".to_owned()],
        grant_exchange: arkret_sdk::AccountHandoffExchange {
            kind: arkret_sdk::AuthGrantExchangeKind::AccountHandoff,
            extra: Default::default(),
        },
        extra: Default::default(),
    }
}

#[test]
fn authorize_scaffold_rejects_replaced_issuer() {
    let mut discovery = test_discovery();
    discovery.issuer = "https://other-issuer.example".into();
    let error = build_oidc_authorize_scaffold(
        &discovery,
        &test_oidc_method(),
        "https://app.example/auth/callback",
        "ak:did_core:web:station.example",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap_err();
    assert!(error.to_string().contains("discovery issuer differs"));
}

/// State and nonce tokens MUST diverge across calls (RFC 6749 §10.12 /
/// RFC 7636 unguessability).
#[test]
fn state_and_nonce_diverge_for_same_caller() {
    let discovery = test_discovery();
    let method = test_oidc_method();
    let bundle_a = build_oidc_authorize_scaffold(
        &discovery,
        &method,
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap();
    let bundle_b = build_oidc_authorize_scaffold(
        &discovery,
        &method,
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap();
    assert_ne!(bundle_a.state, bundle_b.state);
    assert_ne!(bundle_a.nonce, bundle_b.nonce);
    assert_ne!(bundle_a.code_verifier, bundle_b.code_verifier);
    assert_ne!(bundle_a.state, bundle_a.nonce);
}

#[test]
fn persisted_scaffold_carries_returning_account_candidate() {
    let bundle = build_oidc_authorize_scaffold(
        &test_discovery(),
        &test_oidc_method(),
        "https://app.example/auth/callback",
        "ak:did_core:webvh:z6mkfixture",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap();
    let trust_domain =
        arkret_sdk::TrustDomainId::new("ak:trust_domain:principal.example".to_owned()).unwrap();
    let expected = arkret_sdk::Did::new("did:webvh:z6mkfixture:alice.example".to_owned()).unwrap();

    let scaffold = build_persisted_oidc_scaffold(
        &arkret_sdk::StationConnectionBinding {
            service_id: principal_description().service_id,
            base_url: "https://principal.example/".into(),
            trust_domain: principal_description().trust_domain,
            authentication_metadata: principal_description().authentication_metadata,
        },
        &bundle,
        "https://auth.example/_arkret/gate/account",
        "https://principal.example",
        "ak:device:01964137-0000-7000-8000-000000000001",
        "https://issuer.example",
        &trust_domain,
        Some(&expected),
        Some(
            &arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000009".to_owned())
                .unwrap(),
        ),
    );

    assert_eq!(scaffold.expected_principal_did.as_ref(), Some(&expected));
    assert!(scaffold.expected_device_id.is_some());
}

/// `code_challenge` MUST be S256(code_verifier) when discovery supports S256.
#[test]
fn bundle_challenge_is_s256_of_verifier_when_supported() {
    let bundle = build_oidc_authorize_scaffold(
        &test_discovery(),
        &test_oidc_method(),
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap();
    let authorize_url = url::Url::parse(&bundle.authorize_url).unwrap();
    let code_challenge = authorize_url
        .query_pairs()
        .find_map(|(key, value)| (key == "code_challenge").then(|| value.into_owned()))
        .expect("authorize URL code_challenge");
    assert_eq!(
        code_challenge,
        pkce_code_challenge_s256(&bundle.code_verifier)
    );
}

#[test]
fn authorize_scaffold_rejects_plain_only_pkce_discovery() {
    let mut discovery = test_discovery();
    discovery.code_challenge_methods_supported = vec!["plain".to_owned()];
    let error = build_oidc_authorize_scaffold(
        &discovery,
        &test_oidc_method(),
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap_err();
    assert!(error.to_string().contains("PKCE S256"));
}

/// The authorize URL forces re-authentication (prompt=login, max_age=0).
#[test]
fn authorize_url_forces_reauthentication() {
    let bundle = build_oidc_authorize_scaffold(
        &test_discovery(),
        &test_oidc_method(),
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::SignIn,
        "zh",
    )
    .unwrap();
    let parsed = Url::parse(&bundle.authorize_url).unwrap();
    assert_eq!(
        parsed
            .query_pairs()
            .find(|(key, _)| key == "prompt")
            .unwrap()
            .1,
        "login"
    );
    assert_eq!(
        parsed
            .query_pairs()
            .find(|(key, _)| key == "max_age")
            .unwrap()
            .1,
        "0"
    );
    assert_eq!(
        parsed
            .query_pairs()
            .find(|(key, _)| key == "ui_locales")
            .unwrap()
            .1,
        "zh"
    );
}

/// A new-identity transaction must enter the issuer's registration flow;
/// treating it as login loses the original creation intent when the user has
/// to create an Account Authority account first.
#[test]
fn create_identity_authorize_url_uses_prompt_create() {
    let bundle = build_oidc_authorize_scaffold(
        &test_discovery(),
        &test_oidc_method(),
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::CreateIdentity,
        "zh",
    )
    .unwrap();
    let parsed = Url::parse(&bundle.authorize_url).unwrap();
    assert_eq!(
        parsed
            .query_pairs()
            .find(|(key, _)| key == "prompt")
            .unwrap()
            .1,
        "create"
    );
    assert!(
        parsed.query_pairs().all(|(key, _)| key != "max_age"),
        "prompt=create must not inherit login-only max_age"
    );
}

/// The authorize URL carries only OIDC account-authentication scopes. Device,
/// audience and long-lived IdP refresh authority are not projected into it.
#[test]
fn authorize_url_has_no_arkret_device_resource_or_offline_scope() {
    let bundle = build_oidc_authorize_scaffold(
        &test_discovery(),
        &test_oidc_method(),
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap();
    let parsed = Url::parse(&bundle.authorize_url).unwrap();
    let requested_scope = parsed
        .query_pairs()
        .find(|(key, _)| key == "scope")
        .unwrap()
        .1
        .into_owned();
    let scopes: Vec<&str> = requested_scope.split_ascii_whitespace().collect();
    assert!(scopes.contains(&"openid"));
    assert!(scopes.contains(&"profile"));
    assert!(!scopes.contains(&"offline_access"));
    assert!(scopes.iter().all(|scope| !scope.starts_with("urn:arkret:")));
    assert!(parsed.query_pairs().all(|(key, _)| key != "resource"));
}

/// `client_id` falls back to the native inkson id when the method omits it.
#[test]
fn authorize_url_falls_back_to_native_client_id() {
    let mut method = test_oidc_method();
    method.client_id = None;
    let bundle = build_oidc_authorize_scaffold(
        &test_discovery(),
        &method,
        "https://app.example/auth/callback",
        "https://principal.example/api",
        &OidcEntryPoint::SignIn,
        "en",
    )
    .unwrap();
    assert_eq!(bundle.client_id, INKSON_OIDC_CLIENT_ID);
    let parsed = Url::parse(&bundle.authorize_url).unwrap();
    assert_eq!(
        parsed
            .query_pairs()
            .find(|(key, _)| key == "client_id")
            .unwrap()
            .1,
        INKSON_OIDC_CLIENT_ID
    );
}

/// `gate_account_base_url` derivation uses the strong `account_authority`.
#[test]
fn resolve_gate_account_base_url_prefers_account_authority() {
    let mut metadata = arkret_sdk::AuthenticationMetadata::minimal();
    metadata.account_authority = Some(arkret_sdk::AccountAuthority {
        origin: arkret_sdk::WebOrigin::new("https://aa.example").unwrap(),
        gate_account_base_url: "https://aa.example/_arkret/gate/account".to_owned(),
        extra: Default::default(),
    });
    let base = resolve_gate_account_base_url("https://principal.example", &metadata).unwrap();
    assert_eq!(base, "https://aa.example/_arkret/gate/account");
}

#[test]
fn resolve_gate_account_base_url_rejects_missing_published_base() {
    let mut metadata = arkret_sdk::AuthenticationMetadata::minimal();
    metadata.account_authority = Some(arkret_sdk::AccountAuthority {
        origin: arkret_sdk::WebOrigin::new("https://aa.example").unwrap(),
        gate_account_base_url: String::new(),
        extra: Default::default(),
    });
    assert!(resolve_gate_account_base_url("https://principal.example", &metadata).is_err());
}

#[test]
fn resolve_gate_account_base_url_fails_closed_without_account_authority() {
    let metadata = arkret_sdk::AuthenticationMetadata::minimal();
    let error = resolve_gate_account_base_url("https://principal.example", &metadata).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("authentication_metadata.account_authority")
    );
}

fn principal_description() -> arkret_sdk::ServiceDescribe {
    let mut description = arkret_sdk::ServiceDescribe::development(
        arkret_sdk::Did::new("did:webvh:z6mkfixture:principal.example".to_owned()).unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:principal.example".to_owned()).unwrap(),
        arkret_sdk::ServiceKind::Station,
        vec![
            "ak.operation_bundle.station.describe.v1".to_owned(),
            "ak.operation_bundle.station.http_core_current.v1".to_owned(),
        ],
        vec![arkret_sdk::TransportBinding::HttpJson {
            base_url: "https://principal.example/_arkret".to_owned(),
            extension_profile_required: (),
        }],
    );
    description.authentication_metadata.account_authority = Some(arkret_sdk::AccountAuthority {
        origin: arkret_sdk::WebOrigin::new("https://auth.example").unwrap(),
        gate_account_base_url: "https://auth.example/_arkret/gate/account".to_owned(),
        extra: Default::default(),
    });
    description
}

#[test]
fn authority_resolver_carries_principal_trust_domain() {
    let description = principal_description();
    let resolver =
        AuthorityResolver::from_description("https://principal.example", &description).unwrap();
    assert_eq!(
        resolver.principal_trust_domain.as_str(),
        "ak:trust_domain:principal.example"
    );
}
