//! Host-bound ordinary governance consumption. Audit capabilities remain
//! distinct and are never manufactured from authenticated client responses.

use arkret_sdk::CommittedEventView;
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;

mod sealed {
    pub trait Sealed {}
}

/// Only a Garth-produced capability can supply rows to durable projection.
/// Ordinary pages re-check their host/session fence on every consumption.
pub trait AcceptedPageRows: sealed::Sealed {
    fn accepted_rows(&self) -> Result<&[CommittedEventView], String>;
    fn accepted_account(&self) -> Option<&arkret_sdk::AccountId> {
        None
    }
}

impl sealed::Sealed for garth::VerifiedScanPage {}
impl AcceptedPageRows for garth::VerifiedScanPage {
    fn accepted_rows(&self) -> Result<&[CommittedEventView], String> {
        Ok(self.rows())
    }
}

impl sealed::Sealed for garth::own_station_results::OwnStationScanPage {}
impl AcceptedPageRows for garth::own_station_results::OwnStationScanPage {
    fn accepted_account(&self) -> Option<&arkret_sdk::AccountId> {
        Some(self.session().account_id())
    }
    fn accepted_rows(&self) -> Result<&[CommittedEventView], String> {
        self.rows().map_err(|error| error.to_string())
    }
}

pub(crate) async fn client_for_http(
    http: &arkret_sdk::http_client::Client,
) -> garth::Result<OwnStationStateClient> {
    if let Some(client) = http.own_station_result_client()? {
        return Ok(client);
    }
    crate::identity::session_refresh::own_station_result_client_for_http(http)
        .await
        .map_err(
            |error| match error.downcast::<arkret_sdk::http_client::Error>() {
                Ok(error) => error.into(),
                Err(error) => garth::Error::Protocol(error.to_string()),
            },
        )
}

/// Anchor this private read before selecting its response contract. Human
/// tenure comes from the exact accepted Genesis of the independently registered
/// PCR and remains bound to the live account/Device session. Transferable PCRs
/// use a fresh verified authority chain and its independently resolved route.
pub(crate) async fn consent_current_authority(
    http: &arkret_sdk::http_client::Client,
    client: &OwnStationStateClient,
    holder: &arkret_sdk::AccountId,
    registered_pcr: &arkret_sdk::RealmId,
) -> anyhow::Result<arkret_sdk::http_client::own_station_results::ConsentCurrentReadAuthority> {
    use arkret_sdk::http_client::own_station_results::ConsentCurrentReadAuthority;

    anyhow::ensure!(
        client.session()?.account_id() == holder,
        "Consent authority belongs to another Account"
    );
    // PCR originals use their authenticated own-Station disclosure, separate
    // from the immutable founding original disclosed to collaboration members.
    let event_id = arkret_sdk::EventId::from_digest(
        registered_pcr.digest_suite_code().digest_suite(),
        registered_pcr.digest_bytes(),
    );
    let genesis = client.committed_event_get(&event_id).await?;
    let CommittedEventView::Full(original) = genesis.value()? else {
        anyhow::bail!("Consent authority requires the original registered PCR Genesis");
    };
    original.validate_shape()?;
    original.commit.validate_content_address()?;
    original
        .event
        .verify_event_id_matches_content_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?;
    anyhow::ensure!(
        genesis.session() == client.session()?
            && genesis.request() == &event_id
            && original.event.event_id == event_id
            && original.event.require_realm_id()? == *registered_pcr
            && original.event.kind == arkret_sdk::EventKind::RealmCreate
            && original.event.scope_ref == arkret_sdk::ScopeRef::RealmGenesis
            && original.commit.realm_id() == Some(registered_pcr)
            && original.commit.event_ref == event_id
            && original.commit.stream_ref
                == (arkret_sdk::StreamRef::Realm {
                    realm_id: registered_pcr.clone(),
                })
            && original.commit.stream_position == 0
            && original.commit.previous_commit_ref.is_none()
            && original.commit.governance_generation == 0,
        "Consent authority original differs from the registered PCR Genesis"
    );
    let governance = arkret_sdk::GenesisGovernance::from_genesis(&original.event)?;
    if governance.is_human() {
        return Ok(ConsentCurrentReadAuthority::from_human_genesis(
            holder,
            registered_pcr,
            &genesis,
        )?);
    }
    anyhow::ensure!(
        governance.is_principal_control(),
        "Consent authority is not a PCR"
    );
    governance.require_transferable()?;
    let request = arkret_sdk::RealmAuthorityBundleRequestBody {
        realm_id: registered_pcr.clone(),
        nonce: arkret_sdk::Base64UrlString::new(crate::random::base64url_token(
            32,
            "Consent authority nonce unavailable",
        )?)
        .map_err(anyhow::Error::msg)?,
    };
    let bundle = garth::AuthorityClient::new(http.clone())
        .resolve_authority(&request)
        .await?;
    client.check_session()?;
    anyhow::ensure!(
        bundle.current_assertion.realm_id == *registered_pcr
            && bundle.genesis_event == original.event
            && bundle.genesis_commit == original.commit,
        "Consent authority chain differs from the registered PCR original"
    );
    let keys = garth::fetch_historical_station_key_directory(http, &bundle, None, None).await?;
    let freshness =
        arkret_identity::RealmAuthorityFreshness::new(crate::clock::now_utc(), request.nonce);
    let verified = arkret_identity::verify_realm_authority_bundle(&bundle, &freshness, &keys)?;
    let route: arkret_sdk::AuthenticatedServiceResolution = bundle.current_route_record.clone();
    client.check_session()?;
    genesis.value()?;
    Ok(ConsentCurrentReadAuthority::from_verified_realm(
        &verified, &route,
    )?)
}

pub(crate) fn consent_permits(
    value: &arkret_sdk::SelfConsentCurrentReadResponseBody,
    request: &arkret_sdk::ConsentCurrentReadRequestBody,
    scope: arkret_sdk::ConsentScope,
    now: arkret_canonical::Timestamp,
) -> bool {
    // Only the SDK chooses and authenticates the response branch before the read.
    match value {
        arkret_sdk::SelfConsentCurrentReadResponseBody::Signed(signed) => {
            signed.permits(request, scope, now)
        }
        arkret_sdk::SelfConsentCurrentReadResponseBody::HumanSelf(human) => {
            human.permits(request, scope, now)
        }
    }
}

pub(crate) async fn verify_local_publication<T: arkret_sdk::PublicationRequest>(
    http: &arkret_sdk::http_client::Client,
    request: T,
) -> anyhow::Result<arkret_sdk::VerifiedSubmission<T>> {
    let client = client_for_http(http).await?;
    let actor = arkret_sdk::ActorId::account(client.session()?.account_id().clone());
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("producer signing context is unavailable"))?;
    let context = signer.publication_context(&actor)?;
    Ok(arkret_sdk::VerifiedSubmission::verify(request, |_| {
        Ok(context.clone())
    })?)
}

/// Read the immutable founding original only when the authenticated Station
/// discloses it. A withheld result never becomes a synthetic Genesis Event.
pub(crate) async fn accepted_genesis(
    http: &arkret_sdk::http_client::Client,
    realm: &arkret_sdk::RealmId,
) -> garth::Result<arkret_sdk::CommittedEventFullView> {
    let client = client_for_http(http).await?;
    let response = genesis_response(&client, realm).await?;
    let arkret_sdk::CommittedEventView::Full(full) = response.into_value()? else {
        return Err(garth::Error::Protocol(
            "Genesis original is withheld".into(),
        ));
    };
    Ok(full)
}

pub(crate) async fn genesis_response(
    client: &OwnStationStateClient,
    realm: &arkret_sdk::RealmId,
) -> garth::Result<
    arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
        arkret_sdk::EventId,
        arkret_sdk::CommittedEventView,
    >,
> {
    garth::own_station_results::read_collaboration_realm_genesis(client, realm).await
}

/// A holder's closed self-principal result pins its immutable PCR. Its lifetime
/// root reference is the Genesis Event identity from which that PCR is derived;
/// no private PCR Event is reclassified as a collaboration signing-key source.
pub(crate) async fn holder_pcr_root_ref(
    http: &arkret_sdk::http_client::Client,
    realm: &arkret_sdk::RealmId,
    holder: &arkret_sdk::AccountId,
) -> anyhow::Result<arkret_sdk::EventId> {
    let client = client_for_http(http).await?;
    anyhow::ensure!(
        client.session()?.account_id() == holder,
        "PCR root is not the current complete holder Account"
    );
    client.check_session()?;
    let current = crate::transport::account::current_principal_for_authority(http, holder).await?;
    client.check_session()?;
    anyhow::ensure!(
        current.principal_control_realm_id == *realm,
        "self principal result does not name the holder's exact pinned PCR"
    );
    Ok(arkret_sdk::EventId::from_digest(
        realm.digest_suite_code().digest_suite(),
        realm.digest_bytes(),
    ))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod consent_authority_tests {
    use super::*;

    #[tokio::test]
    async fn cold_consent_authority_requires_the_actual_registered_genesis() {
        let holder = crate::test_support::authority_at_station(
            "ak:did_core:web:consent-holder.example",
            "ak:did_core:web:station.example",
        );
        let realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [71; 32],
        ));
        let (client, server) = test_http::client_with_status(
            &holder,
            vec![(
                404,
                serde_json::json!({
                    "type": "https://arkret.org/problems/not_found", "title": "Not Found", "status": 404
                }),
            )],
        );
        let http = arkret_sdk::http_client::ClientBuilder::new(
            url::Url::parse(&client.session().unwrap().binding().base_url).unwrap(),
        )
        .allow_insecure_localhost()
        .build()
        .unwrap();
        assert!(
            consent_current_authority(&http, &client, &holder, &realm)
                .await
                .is_err(),
            "an unavailable cold-start Genesis must not become Human generation zero"
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn consent_authority_rejects_another_complete_account_before_discovery() {
        let holder = crate::test_support::authority_at_station(
            "ak:did_core:web:consent-holder.example",
            "ak:did_core:web:station.example",
        );
        let other = crate::test_support::authority_at_station(
            "ak:did_core:web:consent-holder.example",
            "ak:did_core:web:other-station.example",
        );
        let realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [72; 32],
        ));
        let (client, server) = test_http::client(&holder, vec![]);
        let http = arkret_sdk::http_client::ClientBuilder::new(
            url::Url::parse(&client.session().unwrap().binding().base_url).unwrap(),
        )
        .allow_insecure_localhost()
        .build()
        .unwrap();
        let error = consent_current_authority(&http, &client, &other, &realm)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("another Account"));
        server.join().unwrap();
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod test_http {
    use std::io::{Read, Write};
    use std::sync::Arc;

    use arkret_sdk::http_client::own_station_results::{
        OwnStationSessionSnapshot, OwnStationSessionSource,
    };

    use super::*;

    struct Source(
        OwnStationSessionSnapshot,
        Arc<std::sync::atomic::AtomicBool>,
    );
    impl OwnStationSessionSource for Source {
        fn snapshot(&self) -> arkret_sdk::http_client::Result<OwnStationSessionSnapshot> {
            if !self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(arkret_sdk::http_client::Error::Protocol(
                    "session replaced".into(),
                ));
            }
            Ok(self.0.clone())
        }
    }
    /// Real bound-response fixture; it does not mint a private Bound directly
    /// or claim to validate a Station's session issuer/signatures.
    pub(crate) fn client(
        account: &arkret_sdk::AccountId,
        bodies: Vec<serde_json::Value>,
    ) -> (OwnStationStateClient, std::thread::JoinHandle<()>) {
        client_with_status(
            account,
            bodies.into_iter().map(|body| (200, body)).collect(),
        )
    }

    pub(crate) fn client_with_status(
        account: &arkret_sdk::AccountId,
        bodies: Vec<(u16, serde_json::Value)>,
    ) -> (OwnStationStateClient, std::thread::JoinHandle<()>) {
        let (client, server, _) = revocable_client(account, bodies, false);
        (client, server)
    }

    pub(crate) fn revocable_client(
        account: &arkret_sdk::AccountId,
        bodies: Vec<(u16, serde_json::Value)>,
        invalidate_on_response: bool,
    ) -> (
        OwnStationStateClient,
        std::thread::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let binding = arkret_sdk::StationConnectionBinding {
            service_id: account.station_id.clone(),
            base_url: base.clone(),
            trust_domain: arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example")
                .unwrap(),
            authentication_metadata: arkret_sdk::AuthenticationMetadata::minimal(),
        };
        let session = OwnStationSessionSnapshot::new(
            binding.clone(),
            account.clone(),
            account.station_id.clone(),
            arkret_wire::SessionGrantRef::new(
                (account.station_id.clone()).clone(),
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:01904100-0000-7000-8000-000000000003",
                )
                .unwrap(),
            ),
            1,
            "own-result-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
        let raw = arkret_sdk::http_client::ClientBuilder::new(url::Url::parse(&base).unwrap())
            .allow_insecure_localhost()
            .auth(arkret_sdk::http_client::Auth::Bearer(
                "own-result-grant".into(),
            ))
            .build()
            .unwrap();
        let active = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let server_active = active.clone();
        let server = std::thread::spawn(move || {
            for (status, body) in bodies {
                let (mut connection, _) = listener.accept().unwrap();
                connection
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 8192];
                let header_end = loop {
                    let n = connection.read(&mut buffer).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&buffer[..n]);
                    if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
                if let Some(did) = body["state"]["id"]
                    .as_str()
                    .filter(|s| s.starts_with("did:webvh:"))
                {
                    let scid = did.split(':').nth(2).unwrap();
                    assert!(
                        headers
                            .starts_with(&format!("get /u/{scid}/did.jsonl ").to_ascii_lowercase())
                    );
                    assert!(!headers.contains("authorization:"));
                    assert!(!headers.contains("dpop:"));
                } else {
                    assert!(headers.contains("authorization: bearer own-result-grant"));
                }
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .map(|n| n.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while request.len() < header_end + length {
                    let n = connection.read(&mut buffer).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&buffer[..n]);
                }
                let bytes = serde_json::to_vec(&body).unwrap();
                if invalidate_on_response {
                    server_active.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                write!(connection,"HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",bytes.len()).unwrap();
                connection.write_all(&bytes).unwrap();
            }
        });
        (
            OwnStationStateClient::new(raw, binding, Arc::new(Source(session, active.clone())))
                .unwrap(),
            server,
            active,
        )
    }
}

pub(crate) async fn current_realm_authority(
    http: &arkret_sdk::http_client::Client,
    realm: &arkret_sdk::RealmId,
) -> anyhow::Result<arkret_sdk::RealmAuthorityBundle> {
    Ok(current_realm_authority_verified(http, realm).await?.0)
}

pub(crate) async fn current_realm_authority_verified(
    http: &arkret_sdk::http_client::Client,
    realm: &arkret_sdk::RealmId,
) -> anyhow::Result<(
    arkret_sdk::RealmAuthorityBundle,
    arkret_identity::VerifiedRealmAuthority,
    arkret_identity::RealmAuthorityKeyMap,
)> {
    Ok(garth::verified_query::resolve_verified_realm_authority(http, realm).await?)
}

/// Execute a cut-verified exact current-state read bound to the current HTTP session.
pub(crate) async fn read_verified_exact_state_at_cut(
    http: &arkret_sdk::http_client::Client,
    realm: &arkret_sdk::RealmId,
    selector: arkret_sdk::exact_current_state::ExactCurrentStateSelector,
) -> Result<garth::verified_query::VerifiedExactStateCut, garth::verified_query::VerifiedQueryError>
{
    let client = client_for_http(http)
        .await
        .map_err(garth::verified_query::VerifiedQueryError::from)?;
    garth::verified_query::read_verified_exact_state_at_cut(&client, realm, selector).await
}

/// Execute a cut-verified Applet audit read bound to the current HTTP session.
pub(crate) async fn read_verified_applet_audit(
    http: &arkret_sdk::http_client::Client,
    query: &garth::verified_query::AppletAuditQuery,
) -> Result<garth::verified_query::AppletAuditSnapshot, garth::verified_query::VerifiedQueryError> {
    let client = client_for_http(http)
        .await
        .map_err(garth::verified_query::VerifiedQueryError::from)?;
    garth::verified_query::read_verified_applet_audit(http, &client, query).await
}

/// Read and verify a bound snapshot head scoped to the current HTTP session.
pub(crate) async fn read_verified_snapshot_cut(
    http: &arkret_sdk::http_client::Client,
    stream_ref: &arkret_sdk::StreamRef,
) -> Result<garth::verified_query::VerifiedSnapshotCut, garth::verified_query::VerifiedQueryError> {
    let client = client_for_http(http)
        .await
        .map_err(garth::verified_query::VerifiedQueryError::from)?;
    garth::verified_query::read_verified_snapshot_cut(&client, stream_ref).await
}

/// Read and verify an exact CapabilityGrant current state bracketed by two
/// public nonce-bound Realm authority resolutions.
pub(crate) async fn read_verified_capability_grant_at_authority_cut(
    http: &arkret_sdk::http_client::Client,
    realm: &arkret_sdk::RealmId,
    grant_id: &arkret_sdk::GrantId,
) -> Result<
    arkret_sdk::exact_current_state::CurrentCapabilityGrant,
    garth::verified_query::VerifiedQueryError,
> {
    let client = client_for_http(http)
        .await
        .map_err(garth::verified_query::VerifiedQueryError::from)?;
    garth::verified_query::read_verified_capability_grant_at_authority_cut(
        http, &client, realm, grant_id,
    )
    .await
}

/// Read a window dependency original event through the bound own-Station client.
pub(crate) async fn read_verified_window_dependency_by_event_id(
    http: &arkret_sdk::http_client::Client,
    event_id: &arkret_sdk::EventId,
) -> garth::Result<garth::own_station_results::OwnStationWindowDependency> {
    let client = client_for_http(http).await?;
    garth::own_station_results::read_window_dependency_by_event_id(&client, event_id).await
}
