use arkret_models_identity::ServiceResolutionCarrier;
use serde_json::Value;
use url::Url;

#[derive(Clone, PartialEq)]
pub struct InviteeResolution {
    discovery: ServiceResolutionCarrier,
    pub invite_address: arkret_sdk::InviteAddress,
    pub handle: Option<String>,
    pub introduction_evidence: arkret_sdk::IntroductionEvidence,
    pub introduction_evidence_digest: String,
}

impl std::fmt::Debug for InviteeResolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteeResolution")
            .field("account_id", self.account_id())
            .finish_non_exhaustive()
    }
}

impl InviteeResolution {
    pub fn account_id(&self) -> &arkret_sdk::AccountId {
        &self.invite_address.account_id
    }
}

pub(crate) struct ContactRequestAddressing {
    pub(crate) target: arkret_sdk::AccountId,
    pub(crate) introduction_evidence: arkret_sdk::ContactIntroductionEvidence,
}

fn invitee_resolution(
    discovery: ServiceResolutionCarrier,
    invite_address: arkret_sdk::InviteAddress,
    handle: Option<String>,
    introduction_evidence: arkret_sdk::IntroductionEvidence,
) -> anyhow::Result<InviteeResolution> {
    invite_address
        .validate()
        .map_err(|err| anyhow::anyhow!("invalid invite_address: {err}"))?;
    discovery.validate_shape(&invite_address.account_id.station_id)?;
    let introduction_evidence_digest = introduction_evidence.delivery_digest()?.to_string();
    Ok(InviteeResolution {
        discovery,
        invite_address,
        handle,
        introduction_evidence,
        introduction_evidence_digest,
    })
}

/// Host input carries the discovery material independently of the
/// account-only address sent on the delivery operation.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplicitInviteTarget {
    account_id: arkret_sdk::AccountId,
    service_resolution: ServiceResolutionCarrier,
}

fn validate_invite_endpoint(
    endpoint: &Url,
    _discovery: Option<&arkret_sdk::http_client::Client>,
) -> anyhow::Result<()> {
    arkret_models_discovery::validate_connection_url(endpoint, false)?;
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    if _discovery.is_some_and(|client| client.permits_loopback_discovery(endpoint)) {
        return Ok(());
    }
    anyhow::ensure!(
        endpoint
            .host_str()
            .is_some_and(arkret_identity::host_is_safe_for_outbound),
        "invalid public invite endpoint"
    );
    Ok(())
}

async fn public_invite_client(
    endpoint: Url,
    discovery: &arkret_sdk::http_client::Client,
) -> anyhow::Result<arkret_sdk::http_client::Client> {
    validate_invite_endpoint(&endpoint, Some(discovery))?;
    let builder = discovery.unauthenticated_builder(endpoint)?;
    #[cfg(not(target_arch = "wasm32"))]
    let builder = builder.timeout(std::time::Duration::from_secs(15));
    Ok(builder.build()?)
}

async fn verify_invite_station(
    discovery: &arkret_sdk::http_client::Client,
    invitee: InviteeResolution,
    scan: Option<(&str, &str)>,
) -> anyhow::Result<InviteeResolution> {
    let station = &invitee.account_id().station_id;
    let resolution = match &invitee.discovery {
        ServiceResolutionCarrier::Inline { inline } => inline.clone(),
        ServiceResolutionCarrier::ResolutionUrl { resolution_url } => {
            let url = Url::parse(resolution_url)?;
            let resolver = public_invite_client(url.join("/")?, discovery).await?;
            resolver.open_service_resolution(station).await?
        }
    };
    let now = crate::clock::now_utc();
    resolution.validate_shape(station, now)?;
    anyhow::ensure!(
        resolution.service_kind == "station",
        "invite target is not a Station"
    );
    let document = &resolution.normalized_did_document;
    let current = discovery
        .resolve_service_from_did(&document.id, arkret_sdk::ServiceKind::Station)
        .await?;
    bind_invite_resolution(
        Some(discovery),
        invitee,
        &resolution,
        &current,
        scan,
        crate::clock::now_utc(),
    )
}

fn bind_invite_resolution(
    discovery: Option<&arkret_sdk::http_client::Client>,
    invitee: InviteeResolution,
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    current: &arkret_models_identity::AuthenticatedServiceResolution,
    scan: Option<(&str, &str)>,
    now: arkret_canonical::Timestamp,
) -> anyhow::Result<InviteeResolution> {
    let station = &invitee.account_id().station_id;
    let document = &resolution.normalized_did_document;
    current.validate_shape(station, now)?;
    anyhow::ensure!(
        current.normalized_did_document == *document
            && current.method_history_evidence.boundary().to_version_id
                == resolution.method_history_evidence.boundary().to_version_id,
        "invite discovery evidence differs from current Station authority"
    );
    if document.id.method() == "webvh" {
        arkret_identity::verify_authenticated_service_resolution_history(resolution, station, now)?;
    }
    let endpoint = Url::parse(&current.projection()?.base_url)?;
    validate_invite_endpoint(&endpoint, discovery)?;
    if let ServiceResolutionCarrier::ResolutionUrl { resolution_url } = &invitee.discovery {
        anyhow::ensure!(
            Url::parse(resolution_url)?.origin() == endpoint.origin(),
            "invite discovery origin differs from Station"
        );
    }
    if let Some((origin, _)) = scan {
        anyhow::ensure!(
            Url::parse(origin)? == endpoint,
            "locator origin differs from Station"
        );
    }
    if let arkret_sdk::IntroductionEvidence::LocatorRef { principal_locator } =
        &invitee.introduction_evidence
    {
        arkret_identity::verify_principal_locator(
            principal_locator,
            invitee.account_id(),
            resolution,
            scan.map(|(_, token)| token),
            now,
        )?;
    }
    anyhow::ensure!(
        invitee.introduction_evidence.delivery_digest()?.as_str()
            == invitee.introduction_evidence_digest,
        "invitation evidence changed"
    );
    Ok(invitee)
}

fn invitee_from_principal_locator(
    locator: arkret_sdk::PrincipalLocator,
) -> anyhow::Result<InviteeResolution> {
    locator
        .validate_minimal()
        .map_err(|err| anyhow::anyhow!("principal locator validation failed: {err}"))?;
    let address = locator.invite_address();
    invitee_resolution(
        locator.service_resolution.clone(),
        address,
        None,
        arkret_sdk::IntroductionEvidence::LocatorRef {
            principal_locator: locator,
        },
    )
}

fn invitee_from_target_json(target: &str) -> anyhow::Result<Option<InviteeResolution>> {
    use arkret_sdk::canonical::canonical::{
        MAX_CANONICAL_JSON_BODY_INGRESS_BYTES, parse_json_rejecting_duplicate_keys_within,
    };
    if !target.trim_start().starts_with('{') {
        return Ok(None);
    }
    let invalid = || anyhow::anyhow!("invalid invite target representation");
    let value = parse_json_rejecting_duplicate_keys_within(
        target.as_bytes(),
        MAX_CANONICAL_JSON_BODY_INGRESS_BYTES,
    )
    .map_err(|_| invalid())?;
    if value.get("schema").and_then(Value::as_str)
        == Some(arkret_sdk::SchemaId::PRINCIPAL_LOCATOR_V1)
    {
        let locator: arkret_sdk::PrincipalLocator =
            serde_json::from_value(value.clone()).map_err(|_| invalid())?;
        if serde_json::to_value(&locator)? != value {
            return Err(invalid());
        }
        return invitee_from_principal_locator(locator).map(Some);
    }
    if value.get("account_id").is_some() {
        let target: ExplicitInviteTarget = serde_json::from_value(value)?;
        return invitee_resolution(
            target.service_resolution,
            arkret_sdk::InviteAddress {
                account_id: target.account_id,
            },
            None,
            arkret_sdk::IntroductionEvidence::ExplicitAddress,
        )
        .map(Some);
    }
    anyhow::bail!("invite target JSON must be a principal locator or invite address")
}

fn locator_url_token(url: &Url) -> anyhow::Result<String> {
    if url
        .query_pairs()
        .any(|(key, _)| key == "token" || key == "locator_token")
    {
        anyhow::bail!("invite locator token must be carried in the URL fragment, not query");
    }
    let fragment = url
        .fragment()
        .map(str::trim)
        .filter(|fragment| !fragment.is_empty())
        .ok_or_else(|| anyhow::anyhow!("invite locator URL must include a #token fragment"))?;
    let mut tokens = url::form_urlencoded::parse(fragment.as_bytes())
        .filter(|(key, _)| key == "token" || key == "locator_token");
    let Some((_, token)) = tokens.next() else {
        anyhow::bail!("invite locator URL must include a #token fragment")
    };
    anyhow::ensure!(
        tokens.next().is_none() && !token.trim().is_empty(),
        "invite locator URL requires exactly one non-empty token"
    );
    Ok(token.into_owned())
}

fn locator_url_origin(url: &Url) -> anyhow::Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("invite locator URL must include a host"))?;
    let mut origin = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    Ok(origin)
}

fn parse_invite_locator_url(target: &str) -> anyhow::Result<Option<(String, String)>> {
    let url = match Url::parse(target) {
        Ok(url) => url,
        Err(_) => return Ok(None),
    };
    if !matches!(url.scheme(), "https" | "http") {
        return Ok(None);
    }
    if url.path() != "/_arkret/open/invite-locators/resolve" {
        anyhow::bail!("invite locator URL path must be /_arkret/open/invite-locators/resolve");
    }
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "invite locator URL credentials are forbidden"
    );
    let token = locator_url_token(&url)?;
    Ok(Some((locator_url_origin(&url)?, token)))
}

fn contact_locator_resolver(
    discovery: &arkret_sdk::http_client::Client,
    origin: &str,
) -> anyhow::Result<arkret_sdk::http_client::Client> {
    // Inherit only the Station's approved discovery scope. The locator cannot
    // introduce a loopback exception or receive the current session's grant.
    Ok(discovery
        .unauthenticated_builder(Url::parse(origin)?)?
        .build()?)
}

async fn resolve_principal_locator_url(
    discovery: &arkret_sdk::http_client::Client,
    target: &str,
) -> anyhow::Result<Option<arkret_sdk::PrincipalLocator>> {
    let Some((origin, token)) = parse_invite_locator_url(target)? else {
        return Ok(None);
    };
    let resolver = contact_locator_resolver(discovery, &origin)?;
    Ok(Some(request_principal_locator(&resolver, token).await?))
}

async fn request_principal_locator(
    resolver: &arkret_sdk::http_client::Client,
    token: String,
) -> anyhow::Result<arkret_sdk::PrincipalLocator> {
    let body = arkret_sdk::InviteLocatorResolveRequestBody::new(token);
    body.validate_minimal()
        .map_err(|err| anyhow::anyhow!("invalid invite locator token: {err}"))?;
    let locator: arkret_sdk::PrincipalLocator = resolver
        .resolve_invite_locator(&body)
        .await
        .map_err(|error| {
            let unavailable = matches!(
                &error,
                arkret_sdk::http_client::Error::Api { status: 404, error, .. }
                    if error.code() == arkret_sdk::error_codes::ErrorCode::NOT_FOUND
            );
            let error = anyhow::Error::from(error);
            if unavailable {
                error.context(crate::api_error::InviteLocatorUnavailable)
            } else {
                error
            }
        })?;
    locator.validate_minimal()?;
    Ok(locator)
}

fn token_value<'a>(token: &'a str, names: &[&str]) -> Option<&'a str> {
    let (key, value) = token.split_once('=')?;
    let key = key.trim().to_ascii_lowercase();
    names
        .iter()
        .any(|name| key == *name)
        .then(|| value.trim())
        .filter(|value| !value.is_empty())
}

fn parse_explicit_invite_target(target: &str) -> anyhow::Result<Option<InviteeResolution>> {
    let tokens: Vec<&str> = target
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';' | '|'))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .collect();
    let mut subject = None;
    let mut server = None;
    for token in &tokens {
        if let Some(value) = token_value(token, &["did", "subject", "subject_id", "target"]) {
            subject = Some(value);
        } else if let Some(value) = token_value(token, &["server", "service", "recipient_id"]) {
            server = Some(value);
        }
    }
    if subject.is_some() && server.is_some() {
        anyhow::bail!("DID + server invite addressing omits service_resolution");
    }
    let core_ids: Vec<&str> = tokens
        .iter()
        .copied()
        .filter(|token| arkret_sdk::DidCoreId::new((*token).to_owned()).is_ok())
        .collect();
    if core_ids.len() == 2 {
        anyhow::bail!("DID + server invite addressing omits service_resolution");
    }
    Ok(None)
}

impl crate::transport::TransportClient {
    // ── Identity & Directory ────────────────────────────────────────

    pub(crate) async fn dispatch_new_invite(
        &self,
        operation: &crate::operation::LocalOperation,
        invitee: &InviteeResolution,
    ) -> anyhow::Result<(arkret_sdk::EventId, arkret_sdk::InviteDeliveryResponseBody)> {
        let authored = self
            .event_submitter()?
            .author_independent_events(vec![operation.intent().clone()])
            .await?;
        let [authored] = <[_; 1]>::try_from(authored)
            .map_err(|_| anyhow::anyhow!("invitation requires one signed Event"))?;
        let event = authored.into_event();
        let id = event.event_id.clone();
        let outcome = self
            .dispatch_invite_material(
                invitee,
                None,
                Some(event),
                operation.local_operation_id().to_string(),
            )
            .await?;
        Ok((id, outcome))
    }

    pub(crate) async fn dispatch_accepted_invite(
        &self,
        accepted_event_id: &str,
        invitee: &InviteeResolution,
    ) -> anyhow::Result<arkret_sdk::InviteDeliveryResponseBody> {
        let event_id = arkret_sdk::EventId::new(accepted_event_id.to_owned())?;
        self.dispatch_invite_material(
            invitee,
            Some(arkret_sdk::InviteId::from_event_id(&event_id)),
            None,
            arkret_sdk::InviteId::from_event_id(&event_id).to_string(),
        )
        .await
    }

    async fn dispatch_invite_material(
        &self,
        invitee: &InviteeResolution,
        invite_id: Option<arkret_sdk::InviteId>,
        signed_invite_event: Option<arkret_sdk::Event>,
        idempotency_key: String,
    ) -> anyhow::Result<arkret_sdk::InviteDeliveryResponseBody> {
        let http = self.sdk_http_client()?;
        let invitee = verify_invite_station(&http, invitee.clone(), None).await?;
        let delivery = arkret_sdk::SelfInviteDispatchRequestBody {
            schema: arkret_sdk::SchemaId::INVITE_DELIVERY_REQUEST_V1.to_owned(),
            invite_id,
            signed_invite_event,
            invite_address: invitee.invite_address,
            service_resolution: (!matches!(
                invitee.introduction_evidence,
                arkret_sdk::IntroductionEvidence::LocatorRef { .. }
            ))
            .then_some(invitee.discovery),
            introduction_evidence: invitee.introduction_evidence,
        };
        delivery.validate_minimal()?;
        // The reply can be lost after admission. Keep both the exact signed
        // request and the key fixed for an in-memory retry.
        match http.dispatch_invite(&delivery, &idempotency_key).await {
            Err(
                arkret_sdk::http_client::Error::Http(_)
                | arkret_sdk::http_client::Error::Api { status: 503, .. },
            ) => Ok(http.dispatch_invite(&delivery, &idempotency_key).await?),
            result => Ok(result?),
        }
    }

    pub(crate) async fn contact_request_addressing(
        &self,
        target: &str,
    ) -> anyhow::Result<ContactRequestAddressing> {
        let target = target.trim();
        if target.is_empty() {
            anyhow::bail!("contact target is required");
        }
        if let Some(principal_locator) = resolve_principal_locator_url(self.http(), target).await? {
            return Ok(ContactRequestAddressing {
                target: principal_locator.account_id.clone(),
                introduction_evidence: arkret_sdk::ContactIntroductionEvidence::LocatorRef {
                    principal_locator,
                },
            });
        }
        // An explicit address is the counterparty's complete account. A bare
        // principal has no Station, and this client's Station is not a stand-in
        // for it: the same principal at another Station is a different account
        // (account-lifecycle.md §156/§158), so the request fails closed instead
        // of being addressed to whoever holds that principal here.
        let target_account =
            crate::mls_api_helpers::account_id_from_selector(target).ok_or_else(|| {
                anyhow::anyhow!(
                    "contact target must be an invite link or complete account selector"
                )
            })?;
        Ok(ContactRequestAddressing {
            target: target_account,
            introduction_evidence: arkret_sdk::ContactIntroductionEvidence::ExplicitAddress,
        })
    }

    /// U3 — pull an existing contact into a Realm using their complete AccountId,
    /// with explicit-address evidence (no locator URL). The Contact's current
    /// bidirectional `invite` scope is checked by the caller as an independent
    /// action gate and is never translated into Consent evidence.
    ///
    /// Returns the submitted invite event id and invite id on success.
    pub async fn invite_contact_to_realm(
        &self,
        realm_id: &str,
        actor_id: &str,
        contact_account: &arkret_sdk::AccountId,
    ) -> anyhow::Result<(String, String)> {
        let http = self.sdk_http_client()?;
        let station = self.describe_cached().await?;
        anyhow::ensure!(
            station.service_id == contact_account.station_id,
            "a remote contact requires service_resolution; refresh through a principal locator"
        );
        let inline = http
            .open_service_resolution(&contact_account.station_id)
            .await?;
        let candidate = invitee_resolution(
            ServiceResolutionCarrier::Inline { inline },
            arkret_sdk::InviteAddress {
                account_id: contact_account.clone(),
            },
            None,
            arkret_sdk::IntroductionEvidence::ExplicitAddress,
        )?;
        let invitee = verify_invite_station(&http, candidate, None).await?;
        let event = crate::operation::ak_ops::invite_create_structured(
            realm_id,
            actor_id,
            contact_account.clone(),
            None,
            &invitee.introduction_evidence_digest,
        )?
        .build_sdk_event("inkson")?;
        let (id, _) = self.dispatch_new_invite(&event, &invitee).await?;
        Ok((
            id.to_string(),
            arkret_sdk::InviteId::from_event_id(&id).to_string(),
        ))
    }

    pub async fn resolve_invitee_for_invite(
        &self,
        target: &str,
        realm_id: &str,
        actor_id: &str,
    ) -> anyhow::Result<InviteeResolution> {
        let target = target.trim();
        if target.is_empty() {
            anyhow::bail!("invite target is required");
        }
        if let Some(invitee) = invitee_from_target_json(target)? {
            return verify_invite_station(&self.sdk_http_client()?, invitee, None).await;
        }
        if let Some((origin, token)) = parse_invite_locator_url(target)? {
            let resolver =
                public_invite_client(Url::parse(&origin)?, &self.sdk_http_client()?).await?;
            let locator = request_principal_locator(&resolver, token.clone()).await?;
            return verify_invite_station(
                &self.sdk_http_client()?,
                invitee_from_principal_locator(locator)?,
                Some((&origin, &token)),
            )
            .await;
        }

        let _ = (realm_id, actor_id);
        if let Some(invitee) = parse_explicit_invite_target(target)? {
            return verify_invite_station(&self.sdk_http_client()?, invitee, None).await;
        }
        anyhow::bail!(crate::i18n::tr("realm_admin.invite_invalid_target"))
    }
}

#[cfg(test)]
mod invite_addressing_tests {
    use serde_json::json;

    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn contact_locator_requires_the_explicit_station_discovery_scope() {
        let origin = "https://coland-server1.localhost:24630";
        let station = arkret_sdk::http_client::ClientBuilder::new(Url::parse(origin).unwrap())
            .loopback_service_discovery("localhost", 24630)
            .unwrap()
            .build()
            .unwrap();
        let public =
            arkret_sdk::http_client::Client::new(Url::parse("https://station.example/").unwrap())
                .unwrap();
        assert!(contact_locator_resolver(&station, origin).is_ok());
        assert!(contact_locator_resolver(&public, origin).is_err());
        assert!(
            contact_locator_resolver(&station, "https://coland-server1.localhost:24631").is_err()
        );
        assert!(
            contact_locator_resolver(&station, "http://coland-server1.localhost:24630").is_err()
        );
    }

    #[test]
    fn locator_url_reads_token_from_fragment() {
        let (origin, token) = parse_invite_locator_url(
            "https://ps.bob.example:9443/_arkret/open/invite-locators/resolve#token=abc%20123",
        )
        .expect("valid locator url")
        .expect("locator url parsed");
        assert_eq!(origin, "https://ps.bob.example:9443");
        assert_eq!(token, "abc 123");
    }

    #[test]
    fn locator_url_rejects_query_token() {
        let err = parse_invite_locator_url(
            "https://ps.bob.example/_arkret/open/invite-locators/resolve?locator_token=abc",
        )
        .expect_err("query token must be rejected");
        assert!(err.to_string().contains("fragment"));
    }

    #[test]
    fn locator_scan_rejects_ambiguous_or_private_routes() {
        for target in [
            "https://user@ps.example/_arkret/open/invite-locators/resolve#token=1",
            "https://ps.example/_arkret/open/invite-locators/resolve#token=1&locator_token=2",
        ] {
            assert!(parse_invite_locator_url(target).is_err());
        }
        for url in [
            "http://ps.example/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://169.254.169.254/",
        ] {
            assert!(validate_invite_endpoint(&Url::parse(url).unwrap(), None).is_err());
        }
    }

    fn signed_locator(
        origin: &str,
        token: &str,
    ) -> (
        arkret_sdk::PrincipalLocator,
        arkret_models_identity::AuthenticatedServiceResolution,
    ) {
        use ed25519_dalek::Signer as _;
        let now = crate::clock::now_utc_canonical();
        let service = arkret_test_kit::service_identity::ServiceIdentityFixture::webvh(
            &Url::parse(origin).unwrap(),
            31,
            [31; 32],
            "signing-1",
            now - jiff::SignedDuration::from_mins(15),
            now,
        )
        .unwrap();
        let resolution = &service.resolution;
        let mut locator = arkret_sdk::PrincipalLocator {
            schema: arkret_sdk::PrincipalLocator::SCHEMA.to_owned(),
            account_id: arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
                service.service_id,
            ),
            service_resolution: ServiceResolutionCarrier::Inline {
                inline: resolution.clone(),
            },
            route_assistance: None,
            issued_at: now,
            expires_at: now + jiff::SignedDuration::from_mins(15),
            locator_ref_digest: arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(
                token.as_bytes(),
            ))
            .unwrap(),
            display_hint: None,
            proofs: Vec::new(),
        };
        let mut proof = arkret_sdk::DetachedPayloadProof {
            verification_method: service.verification_method,
            payload_digest: Some(locator.payload_digest().unwrap()),
            created_at: now,
            domain: None,
            audience: None,
            proof_purpose: None,
            jws: None,
            signature: None,
        };
        let signature = service
            .signing_key
            .sign(&locator.proof_signing_bytes(&proof).unwrap());
        proof.signature = Some(arkret_sdk::base64url_encode(signature.to_bytes()));
        locator.proofs.push(arkret_sdk::PrincipalLocatorProof {
            proof_purpose: arkret_sdk::PrincipalLocatorProofPurpose::RecipientServiceAcceptance,
            proof,
        });
        arkret_identity::verify_principal_locator(
            &locator,
            &locator.account_id,
            resolution,
            Some(token),
            now,
        )
        .unwrap();
        (locator, service.resolution)
    }

    fn principal_locator_fixture() -> Value {
        let (locator, _) = signed_locator(
            "https://ps.bob.example/",
            "bG9jYXRvci1zZWNyZXQtMTIzNDU2Nzg5",
        );
        serde_json::to_value(locator).unwrap()
    }

    #[test]
    fn principal_locator_builds_locator_ref_evidence() {
        let locator = principal_locator_fixture();
        let d = crate::canonical::canonical_sha256(&locator).unwrap();
        let raw = locator.to_string();
        assert!(invitee_from_target_json(&raw).unwrap().is_some());
        let duplicate = raw.replacen('{', r#"{"schema":"bad","#, 1);
        assert!(invitee_from_target_json(&duplicate).is_err());
        let null = raw.replacen('{', r#"{"display_hint":null,"#, 1);
        assert!(invitee_from_target_json(&null).is_err());
        let station = locator["account_id"]["station_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let locator = serde_json::from_value(locator).expect("typed principal locator");
        let invitee = invitee_from_principal_locator(locator).expect("principal locator");
        assert_eq!(
            invitee.account_id().principal_id.as_str(),
            "ak:did_core:web:bob.example"
        );
        assert_eq!(invitee.account_id().station_id.as_str(), station);
        assert_eq!(invitee.introduction_evidence.kind(), "locator_ref");
        let expected = crate::canonical::canonical_sha256(
            &json!({"kind":"locator_ref","principal_locator_digest":d}),
        )
        .unwrap();
        assert_eq!(invitee.introduction_evidence_digest, expected);
        assert!(!format!("{invitee:?}").contains(&d));
    }

    #[test]
    fn scanned_invitation_requires_the_issued_token_route_account_and_station_signature() {
        let origin = "https://invite.example/";
        let token = "a-second-invitation-has-a-different-token";
        let (mut locator, service_resolution) = signed_locator(origin, token);
        let now = locator.issued_at;
        let resolution = &service_resolution;
        let bind = |subject, route, code, at| {
            bind_invite_resolution(
                None,
                subject,
                resolution,
                resolution,
                Some((route, code)),
                at,
            )
        };
        let valid = invitee_from_principal_locator(locator.clone()).unwrap();
        bind(valid.clone(), origin, token, now).unwrap();
        assert!(bind(valid.clone(), origin, "wrong-token", now).is_err());
        assert!(bind(valid.clone(), "https://other.example/", token, now).is_err());
        assert!(bind(valid.clone(), origin, token, locator.expires_at).is_err());
        let mut altered = valid;
        altered.invite_address.account_id.principal_id =
            arkret_sdk::DidCoreId::new("ak:did_core:web:substitute.example").unwrap();
        assert!(bind(altered, origin, token, now).is_err());
        locator.proofs[0].proof.signature = Some(arkret_sdk::base64url_encode([0u8; 64]));
        assert!(
            bind(
                invitee_from_principal_locator(locator).unwrap(),
                origin,
                token,
                now
            )
            .is_err()
        );
    }

    #[test]
    fn locator_url_parser_leaves_handles_and_account_selectors_to_their_resolvers() {
        for target in [
            "alice:example.com",
            "ak:did_core:web:alice.example",
            "{\"account_id\":{}}",
        ] {
            assert!(parse_invite_locator_url(target).unwrap().is_none());
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn contact_invite_link_resolves_exact_account_and_keeps_locator_evidence() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let expected = principal_locator_fixture();
        let response = expected.to_string();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            loop {
                let mut buffer = [0; 4096];
                let count = socket.read(&mut buffer).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&buffer[..count]);
                if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                    let length: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    if request.len() >= end + 4 + length {
                        assert!(
                            headers
                                .starts_with("post /_arkret/open/invite-locators/resolve http/1.1")
                        );
                        assert!(!headers.contains("authorization:"));
                        assert!(!headers.contains("bG9jYXRvci1zZWNyZXQtMTIzNDU2Nzg5"));
                        let body: Value = serde_json::from_slice(&request[end + 4..]).unwrap();
                        assert_eq!(body["locator_token"], "bG9jYXRvci1zZWNyZXQtMTIzNDU2Nzg5");
                        break;
                    }
                }
            }
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", response.len(), response).unwrap();
        });
        let client = crate::transport::TransportClient::new(
            "http://127.0.0.1:1",
            crate::transport::RequestContext::new("private-session-must-not-be-forwarded"),
        )
        .unwrap();
        let result = client
            .contact_request_addressing(&format!(
                "http://{address}/_arkret/open/invite-locators/resolve#token=bG9jYXRvci1zZWNyZXQtMTIzNDU2Nzg5"
            ))
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(
            serde_json::to_value(result.target).unwrap(),
            expected["account_id"]
        );
        let arkret_sdk::ContactIntroductionEvidence::LocatorRef { principal_locator } =
            result.introduction_evidence
        else {
            panic!("contact must carry the resolved locator evidence");
        };
        assert_eq!(serde_json::to_value(principal_locator).unwrap(), expected);
    }

    #[test]
    fn invite_target_json_accepts_invite_address_as_explicit() {
        let raw_invite_address = json!({
            "account_id": {"principal_id": "ak:did_core:web:bob.example", "station_id": "ak:did_core:web:ps.bob.example"},
            "service_resolution": {
                "resolution_url": "https://ps.bob.example/_arkret/open/services/ak%3Adid_core%3Aweb%3Aps.bob.example/resolution"
            },
        })
        .to_string();
        let invitee = invitee_from_target_json(&raw_invite_address)
            .expect("json target parsed")
            .expect("invite address target");
        assert_eq!(
            invitee.account_id().principal_id.as_str(),
            "ak:did_core:web:bob.example"
        );
        assert_eq!(invitee.introduction_evidence.kind(), "explicit_address");
        let wire = serde_json::to_value(&invitee.invite_address).unwrap();
        assert_eq!(wire, json!({"account_id": invitee.account_id()}));
        assert!(invitee_from_target_json(&wire.to_string()).is_err());
        assert!(
            invitee_from_target_json(&raw_invite_address.replace("3Aps.bob", "3Awrong")).is_err()
        );
    }

    #[test]
    fn explicit_invite_target_without_resolution_fails_closed() {
        let error = parse_explicit_invite_target(
            "ak:did_core:web:bob.example ak:did_core:web:ps.bob.example",
        )
        .expect_err("DID + server without resolution carrier must fail closed");
        assert!(error.to_string().contains("omits service_resolution"));
    }
}
