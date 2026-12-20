use super::*;

struct TestFormalOwnSource {
    engine: SessionEngine<ReplaceableSessionTransport>,
    binding: arkret_sdk::StationConnectionBinding,
}
impl arkret_sdk::http_client::own_station_results::OwnStationSessionSource for TestFormalOwnSource {
    fn snapshot(
        &self,
    ) -> arkret_sdk::http_client::Result<
        arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot,
    > {
        self.engine
            .own_station_snapshot(&self.binding)
            .map_err(|error| arkret_sdk::http_client::Error::Protocol(error.to_string()))
    }
}

fn test_host_own_client(
    state: &SessionGrantState,
) -> (
    arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    Arc<TestFormalOwnSource>,
) {
    use arkret_sdk::http_client::own_station_results::{
        OwnStationSessionSource, OwnStationStateClient,
    };
    let binding = arkret_sdk::StationConnectionBinding {
        service_id: state.account_id.station_id.clone(),
        base_url: "https://coland.example/".into(),
        trust_domain: arkret_sdk::TrustDomainId::new("ak:trust_domain:coland.example").unwrap(),
        authentication_metadata: arkret_sdk::AuthenticationMetadata::minimal(),
    };
    let client = ClientBuilder::new(Url::parse(&binding.base_url).unwrap())
        .auth(Auth::Dpop(
            test_device_handle()
                .sdk_dpop_auth_for_access_token(state.session_grant.as_str().to_owned()),
        ))
        .build()
        .unwrap();
    let formal = Arc::new(TestFormalOwnSource {
        engine: SessionEngine::with_state(ReplaceableSessionTransport::default(), state.clone()),
        binding: binding.clone(),
    });
    let inner =
        OwnStationStateClient::new(client.clone(), binding.clone(), formal.clone()).unwrap();
    let (scope, device_scope_epoch) =
        crate::secure_key_store::active_device_seed_scope_snapshot().unwrap();
    let host = Arc::new(HostOwnStationSessionSource {
        provider_client: inner,
        authority: scope.authority,
        device_id: scope.device_id,
        runtime_generation: session_grant_runtime().generation.load(Ordering::SeqCst),
        identity_epoch: crate::identity::device_directory::session_cache_epoch(),
        device_scope_epoch,
    });
    host.snapshot().unwrap();
    (
        OwnStationStateClient::new(client, binding, host).unwrap(),
        formal,
    )
}

#[tokio::test]
async fn account_subscription_reconnects_when_its_captured_grant_is_replaced() {
    use garth::AccountSubscribeTransport;

    let mut state = test_grant_state();
    let device = state.device_id.clone().unwrap();
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
        &state.account_id,
        &device,
    )));
    let (client, formal) = test_host_own_client(&state);
    let transport = crate::client_core::InksonAccountTransport::new(client.http_client().unwrap());
    state.session_grant = arkret_sdk::SessionGrantSecret::from_bytes([0x56; 32]);
    formal.engine.replace_state(Some(state));
    let error = transport.subscribe(&Default::default()).await.unwrap_err();
    assert!(matches!(error, garth::Error::OwnStationSessionChanged));
    assert_eq!(
        garth::classify_error(&error),
        garth::RunErrorClass::RetryableTransport
    );
}

#[test]
fn own_station_host_projection_transaction_rejects_scope_aba_and_trust_replacement() {
    let mut state = test_grant_state();
    let principal_did = arkret_sdk::Did::new("did:webvh:z6mkfixture:alice.example").unwrap();
    state.account_id.principal_id = arkret_sdk::project_did_to_core_id(&principal_did).unwrap();
    let device = state.device_id.clone().unwrap();
    let _scope_guard = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
        &state.account_id,
        &device,
    )));
    let directory = tempfile::tempdir().unwrap();
    let mut store = LocalStateStore::with_path(directory.path().join("state.json"));
    let account = crate::test_support::AccountFixture::new(principal_did.as_str())
        .station(state.account_id.station_id.as_str())
        .server_url("https://coland.example/")
        .build();
    assert_eq!(account.authority, state.account_id);
    store.switch_active_account(&account).unwrap();
    let frame = crate::realm_events_engine::VerifiedAccountFrame::test_own_context(
        test_host_own_client(&state).0,
    );
    let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    frame
        .project_transaction(&mut store, |store| {
            store.save_realm_collaboration_role(
                realm,
                Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation),
            );
            Ok(())
        })
        .unwrap();
    let before = serde_json::to_value(store.load()).unwrap();
    crate::secure_key_store::set_active_device_seed_scope(None);
    crate::secure_key_store::set_active_device_seed_scope(Some((&state.account_id, &device)));
    assert!(
        frame
            .project_transaction(&mut store, |store| {
                store.save_realm_collaboration_role(realm, None);
                Ok(())
            })
            .is_err()
    );
    assert_eq!(serde_json::to_value(store.load()).unwrap(), before);
    let fresh = crate::realm_events_engine::VerifiedAccountFrame::test_own_context(
        test_host_own_client(&state).0,
    );
    reset_session_grant_runtime();
    assert!(
        fresh
            .project_transaction(&mut store, |store| {
                store.save_realm_collaboration_role(realm, None);
                Ok(())
            })
            .is_err()
    );
    assert_eq!(serde_json::to_value(store.load()).unwrap(), before);
}

struct ReadOnlyHolderStore(crate::secure_key_store::MemorySecureKeyStore);

impl crate::secure_key_store::SecureKeyStore for ReadOnlyHolderStore {
    fn store_secret_bytes(
        &self,
        _key: &str,
        _value: &[u8],
    ) -> Result<(), crate::secure_key_store::SecureKeyStoreError> {
        panic!("session transport construction must not publish local state");
    }

    fn get_secret_bytes(
        &self,
        key: &str,
    ) -> Result<Option<arkret_sdk::KeyBytes>, crate::secure_key_store::SecureKeyStoreError> {
        self.0.get_secret_bytes(key)
    }

    fn delete_secret(
        &self,
        _key: &str,
    ) -> Result<(), crate::secure_key_store::SecureKeyStoreError> {
        panic!("session transport construction must not delete local state");
    }

    fn list_secret_keys(
        &self,
        prefix: Option<&str>,
    ) -> Result<Vec<String>, crate::secure_key_store::SecureKeyStoreError> {
        self.0.list_secret_keys(prefix)
    }

    fn backend_info(&self) -> garth::SecureKeyStoreBackendInfo {
        self.0.backend_info()
    }
}

#[tokio::test]
async fn transport_holder_restore_is_read_only_and_exactly_account_scoped() {
    let grant = test_persisted_grant("ak:did_core:webvh:z6mkfixture:alice.example");
    let user = crate::secure_key_store::UserLocalStore::new(
        grant.account_id.clone(),
        grant.device_id.clone(),
    )
    .unwrap();
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    user.save_grant_binding_seed_b64url_durable(&secure, &URL_SAFE_NO_PAD.encode([7_u8; 32]))
        .await
        .unwrap();
    let read_only = ReadOnlyHolderStore(secure);
    let handle = load_session_holder(&grant, &read_only).unwrap();
    assert_eq!(handle.jkt(), test_device_handle().jkt());

    let mut other = grant.clone();
    other.account_id.station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    assert!(load_session_holder(&other, &read_only).is_err());
    other = grant;
    other.device_id =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000002").unwrap();
    assert!(load_session_holder(&other, &read_only).is_err());
}

#[tokio::test]
async fn transport_holder_restore_never_substitutes_the_identity_signing_seed() {
    let grant = test_persisted_grant("ak:did_core:webvh:z6mkfixture:alice.example");
    let user = crate::secure_key_store::UserLocalStore::new(
        grant.account_id.clone(),
        grant.device_id.clone(),
    )
    .unwrap();
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    user.save_signing_seed_durable(&secure, &[7_u8; 32])
        .await
        .unwrap();
    assert!(load_session_holder(&grant, &ReadOnlyHolderStore(secure)).is_err());
}

fn test_device_handle() -> DpopHandle {
    let seed = URL_SAFE_NO_PAD.encode([7_u8; 32]);
    let record =
        crate::identity::account_auth::grant_dpop::dpop_device_key_record_from_seed(&seed).unwrap();
    crate::identity::account_auth::grant_dpop::device_handle_from_seed(&seed, &record.jkt).unwrap()
}

fn test_grant_state() -> SessionGrantState {
    let principal_id =
        arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example".to_owned())
            .unwrap();
    let station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:coland.example".to_owned())
            .unwrap();
    SessionGrantState {
        account_id: arkret_sdk::AccountId::new(principal_id, station_id),
        device_id: Some(
            arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001".to_owned())
                .unwrap(),
        ),
        grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
            arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:coland.example".to_owned())
                .unwrap(),
        ),
        session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "grant.jwt.signature",
        ),
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        audience_id: arkret_sdk::DidCoreId::new(
            "ak:did_core:webvh:z6mkfixture:coland.example".to_owned(),
        )
        .unwrap(),
        granted_scope: Vec::new(),
        session_public_key: test_device_handle()
            .canonical_session_public_jwk()
            .unwrap()
            .into_string(),
        dpop_jkt: test_device_handle().jkt().to_owned(),
        pending_refresh: None,
    }
}

fn test_persisted_grant(principal_id: &str) -> PersistedSessionGrant {
    PersistedSessionGrant {
        session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "grant.jwt.signature",
        ),
        session_private_key_pem: String::new(),
        grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
            arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:coland.example").unwrap(),
        ),
        audience_id: arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:coland.example")
            .unwrap(),
        granted_scope: Vec::new(),
        account_id: arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(principal_id.to_owned()).unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:coland.example".to_owned())
                .unwrap(),
        ),
        device_id: arkret_sdk::DeviceId::new(
            "ak:device:01964137-0000-7000-8000-000000000001".to_owned(),
        )
        .unwrap(),
        station_url: url::Url::parse("https://coland.example").unwrap(),
        grant_expires_at: Some(
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        ),
        stored_at: arkret_canonical::Timestamp::now(),
        pending_refresh: None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cold_pending_refresh_uses_real_http_and_the_exact_expired_predecessor_body() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let handle = test_device_handle();
    let mut grant = test_persisted_grant("ak:did_core:webvh:z6mkfixture:alice.example");
    grant.granted_scope = vec!["ak.self.account.read.viewer.v1".to_owned()];
    grant.grant_expires_at =
        Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_mins(1));
    let proof_time = arkret_sdk::canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_mins(10),
    );
    let unsigned = arkret_wire::UnsignedAcceptedDeviceRefreshPossessionProof {
        context: arkret_wire::AcceptedDevicePossessionProofContext::V1,
        purpose: arkret_wire::AcceptedDeviceRefreshPossessionPurpose::SessionGrantRefresh,
        predecessor_session_grant_ref: grant.grant_ref.clone(),
        account_id: grant.account_id.clone(),
        device_id: grant.device_id.clone(),
        audience_id: grant.audience_id.clone(),
        holder_jkt: handle.jkt().to_owned(),
        session_intent_digest: arkret_sdk::session_grant_refresh_request_digest(
            &grant.session_grant,
            &grant.grant_ref,
            &grant.account_id.principal_id,
            &grant.device_id,
            &grant.audience_id,
            handle.jkt(),
        )
        .unwrap(),
        issued_at: proof_time,
        expires_at: proof_time + jiff::SignedDuration::from_secs(60),
        verification_method: arkret_sdk::DidUrl::new(format!(
            "did:webvh:z6mkfixture:alice.example#{}",
            grant.device_id,
        ))
        .unwrap(),
    };
    let signature = arkret_sdk::Base64UrlString::new(
        handle
            .sign_protocol_bytes(&unsigned.canonical_signing_bytes().unwrap())
            .unwrap(),
    )
    .unwrap();
    let request = arkret_sdk::session_grant::human_session_grant_refresh_request(
        &grant.session_grant,
        Some(grant.audience_id.clone()),
        grant.device_id.clone(),
        unsigned.attach_signature(signature).unwrap(),
    )
    .unwrap();
    let expected_body = arkret_sdk::canonical::canonical_json_bytes(&request).unwrap();
    grant.pending_refresh = Some(garth::PendingSessionGrantRefresh {
        request,
        expected_dpop_jkt: handle.jkt().to_owned(),
    });
    let user = crate::secure_key_store::UserLocalStore::new(
        grant.account_id.clone(),
        grant.device_id.clone(),
    )
    .unwrap();
    let secure: Arc<dyn SecureKeyStore + Send + Sync> =
        Arc::new(crate::secure_key_store::MemorySecureKeyStore::default());
    secure
        .put_secret(
            &user.secret_key(LocalStateStore::SECURE_SESSION_GRANT_KEY),
            &serde_json::to_vec(&grant).unwrap(),
            PutSecretOptions {
                durability: SecretDurability::DurableBeforeReturn,
                class: SecretClass::SessionCredential,
            },
        )
        .await
        .unwrap();
    let store = PersistedSessionGrantStore {
        generation: session_grant_runtime().generation.load(Ordering::SeqCst),
        secure_store: secure.clone(),
        user_store: user.clone(),
        station_url: grant.station_url.clone(),
        device_handle: handle.clone(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let successor_ref = arkret_sdk::SessionGrantRef::new(
        grant.grant_ref.issuer_id.clone(),
        arkret_sdk::SessionGrantId::new("ak:session_grant:01970000-0000-7000-8000-000000000093")
            .unwrap(),
    );
    let outcome = arkret_sdk::SessionGrantResponseBody {
        account_id: grant.account_id.clone(),
        issuer_id: successor_ref.issuer_id.clone(),
        device_id: Some(grant.device_id.clone()),
        session_grant: arkret_sdk::SessionGrantSecret::from_bytes([0x56; 32]),
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours(1),
        session_grant_id: successor_ref.id.clone(),
        session_public_key: handle.canonical_session_public_jwk().unwrap(),
        audience_id: grant.audience_id.clone(),
        granted_scope: grant.granted_scope.clone(),
        previous_session_grant_id: Some(grant.grant_ref.id.clone()),
    };
    let outcome_bytes = arkret_sdk::canonical::canonical_json_bytes(&outcome).unwrap();
    let refresh_url = base
        .join(crate::wire_helpers::operation_http_path(
            arkret_sdk::ServiceOperationId::GateAccountSessionGrantCommandRefreshV1,
        ))
        .unwrap();
    let captured_secret = grant.session_grant.clone();
    let expected_jkt = handle.jkt().to_owned();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        let (header_end, content_length) = loop {
            let count = socket.read(&mut buffer).await.unwrap();
            assert!(count > 0);
            bytes.extend_from_slice(&buffer[..count]);
            if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.split_once(':')
                            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .map(|(_, value)| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                break (end + 4, length);
            }
        };
        while bytes.len() < header_end + content_length {
            let count = socket.read(&mut buffer).await.unwrap();
            assert!(count > 0);
            bytes.extend_from_slice(&buffer[..count]);
        }
        let headers = std::str::from_utf8(&bytes[..header_end]).unwrap();
        assert!(headers.starts_with("POST /_arkret/gate/account/session-grants/refresh "));
        let header = |name: &str| {
            headers
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value.trim())
                })
                .unwrap()
        };
        assert!(header("authorization") == format!("DPoP {}", captured_secret.as_str()));
        let verified = arkret_sdk::signatures::dpop::verify_dpop_proof(
            &arkret_sdk::signatures::dpop::DpopVerificationRequest {
                proof_jwt: header("dpop"),
                method: "POST",
                htu: refresh_url.as_str(),
                access_token: Some(captured_secret.as_str()),
                expected_nonce: None,
                now: arkret_canonical::Timestamp::now(),
                max_age: jiff::SignedDuration::from_mins(5),
                max_future_skew: jiff::SignedDuration::from_secs(30),
            },
        )
        .unwrap();
        assert_eq!(verified.jkt, expected_jkt);
        assert_eq!(
            &bytes[header_end..header_end + content_length],
            expected_body
        );
        let response_header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            outcome_bytes.len(),
        );
        socket.write_all(response_header.as_bytes()).await.unwrap();
        socket.write_all(&outcome_bytes).await.unwrap();
    });
    let refresh_transport = ReplaceableSessionTransport::default();
    let factory = InksonAuthenticatedTransportFactory {
        principal_sdk_base_url: grant.station_url.clone(),
        account_sdk_base_url: base,
        station_url: grant.station_url.clone(),
        device_handle: handle,
        refresh_transport: refresh_transport.clone(),
    };
    let provider = SessionTransportProvider::restore(
        refresh_transport,
        factory,
        SessionRefreshOptions::default(),
        store,
    )
    .unwrap();
    let restored = provider.session().current_state().unwrap();
    assert!(
        restored.expires_at < arkret_canonical::Timestamp::now()
            && restored.pending_refresh.is_some()
    );
    assert!(provider.factory().refresh_transport.current().is_err());
    provider
        .factory()
        .configure_restored_refresh_transport(&restored)
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), provider.provide())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    let persisted = crate::state::load_session_grant_from_user_secure_store(&user, secure.as_ref())
        .unwrap()
        .unwrap();
    assert_eq!(persisted.grant_ref, successor_ref);
    assert!(persisted.pending_refresh.is_none());
}

#[test]
fn persisted_session_retains_the_issued_scope_after_reload() {
    let handle = test_device_handle();
    let mut original = test_grant_state();
    original.granted_scope = vec!["ak:self:read".to_owned(), "ak:self:write".to_owned()];
    let persisted = persisted_session_grant_from_state(
        &original,
        &Url::parse("https://coland.example").unwrap(),
        &handle,
    )
    .unwrap();
    let encoded = serde_json::to_vec(&persisted).unwrap();
    let reloaded: PersistedSessionGrant = serde_json::from_slice(&encoded).unwrap();
    let restored =
        session_grant_state_from_persisted(&reloaded, &handle, arkret_canonical::Timestamp::now())
            .unwrap();
    assert_eq!(restored.granted_scope, original.granted_scope);
    assert_eq!(restored.account_id, original.account_id);
    assert_eq!(restored.grant_ref, original.grant_ref);

    let mut incomplete = serde_json::to_value(&persisted).unwrap();
    incomplete.as_object_mut().unwrap().remove("granted_scope");
    assert!(serde_json::from_value::<PersistedSessionGrant>(incomplete).is_err());
}

#[test]
fn authenticated_and_refresh_transports_keep_their_respective_authorities() {
    let factory = InksonAuthenticatedTransportFactory {
        principal_sdk_base_url: Url::parse("https://coland.example/").unwrap(),
        account_sdk_base_url: Url::parse("https://coauth.example/").unwrap(),
        station_url: Url::parse("https://coland.example").unwrap(),
        device_handle: test_device_handle(),
        refresh_transport: ReplaceableSessionTransport::default(),
    };
    let state = test_grant_state();

    let authenticated = factory.build(&state).unwrap();
    let refresh = factory.build_account_client(&state).unwrap();

    assert_eq!(authenticated.base_url().as_str(), "https://coland.example/");
    assert_eq!(refresh.base_url().as_str(), "https://coauth.example/");
}

#[test]
fn authenticated_factory_only_enables_local_discovery_for_explicit_test_station_scope() {
    let mut factory = InksonAuthenticatedTransportFactory {
        principal_sdk_base_url: Url::parse("https://coland-server1.localhost:24630/").unwrap(),
        account_sdk_base_url: Url::parse("https://coauth-server1.localhost:24630/").unwrap(),
        station_url: Url::parse("https://coland-server1.localhost:24630/").unwrap(),
        device_handle: test_device_handle(),
        refresh_transport: ReplaceableSessionTransport::default(),
    };
    for namespace in ["localhost", "local.host"] {
        factory.station_url =
            Url::parse(&format!("https://coland-server1.{namespace}:24630/")).unwrap();
        #[cfg(feature = "wasm-localstorage-secrets-test")]
        assert_eq!(
            factory.loopback_service_discovery_scope(),
            Some((namespace, 24630))
        );
        #[cfg(not(feature = "wasm-localstorage-secrets-test"))]
        assert_eq!(factory.loopback_service_discovery_scope(), None);
        let state = test_grant_state();
        #[cfg(feature = "wasm-localstorage-secrets-test")]
        {
            factory.principal_sdk_base_url = factory.station_url.clone();
            factory.account_sdk_base_url =
                Url::parse(&format!("https://coauth-server1.{namespace}:24630/")).unwrap();
            assert_eq!(
                factory.build_principal_client(&state).unwrap().base_url(),
                &factory.principal_sdk_base_url
            );
            assert_eq!(
                factory.build_account_client(&state).unwrap().base_url(),
                &factory.account_sdk_base_url
            );
        }
        #[cfg(not(feature = "wasm-localstorage-secrets-test"))]
        if namespace == "localhost" {
            assert!(factory.build_principal_client(&state).is_err());
            assert!(factory.build_account_client(&state).is_err());
        }
    }
    for station in [
        "http://coland-server1.localhost:24630/",
        "https://coland.example:24630/",
        "https://coland-server1.localhost.evil.example:24630/",
        "https://127.0.0.1:24630/",
        "https://10.0.0.1:24630/",
        "https://user:secret@coland-server1.localhost:24630/",
    ] {
        factory.station_url = Url::parse(station).unwrap();
        assert_eq!(factory.loopback_service_discovery_scope(), None);
    }
}

#[test]
fn session_grant_core_id_matches_its_principal_did_without_string_equality() {
    let did = arkret_sdk::Did::new("did:webvh:z6mkfixture:alice.example".to_owned()).unwrap();
    let core_id = arkret_sdk::project_did_to_core_id(&did).unwrap();
    let grant = test_persisted_grant(core_id.as_str());

    assert!(grant_matches_principal_did(&grant, &did));
    assert!(grant_matches_principal_id(&grant, &core_id));
    assert_ne!(grant.account_id.principal_id.as_str(), did.as_str());
}

/// A persisted grant that stores anything other than a `DidCoreId` is an
/// invalid record. It MUST NOT be repaired by back-projecting a DID —
/// the session is simply unusable and the caller re-authenticates.
#[test]
fn session_grant_holding_a_did_is_rejected_rather_than_back_projected() {
    let did = arkret_sdk::Did::new("did:webvh:z6mkfixture:alice.example".to_owned()).unwrap();
    let mut persisted = serde_json::to_value(test_persisted_grant(
        "ak:did_core:webvh:z6mkfixture:alice.example",
    ))
    .unwrap();
    persisted["account_id"]["principal_id"] = serde_json::Value::String(did.to_string());

    assert!(serde_json::from_value::<PersistedSessionGrant>(persisted).is_err());
}

#[tokio::test]
async fn rejected_grant_cleanup_preserves_identity_and_pending_auth_material() {
    let account = crate::test_support::AccountFixture::new("did:web:alice.example").build();
    let mut grant = test_persisted_grant(account.principal_id().as_str());
    grant.account_id = account.authority.clone();
    grant.device_id = account.device_id.clone();
    let user = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )
    .unwrap();
    let store = crate::secure_key_store::MemorySecureKeyStore::default();
    user.save_secret(
        &store,
        LocalStateStore::SECURE_SESSION_GRANT_KEY,
        &serde_json::to_string(&grant).unwrap(),
    )
    .unwrap();
    user.save_secret(
        &store,
        LocalStateStore::SECURE_DPOP_DEVICE_KEY,
        "retained-key",
    )
    .unwrap();
    store
        .store_secret("test.pending-auth", "retained-transaction")
        .unwrap();
    session_credential_mutation_lock()
        .lock()
        .await
        .clear_rejected_session_grant(&account, Some(&grant), &store)
        .await
        .unwrap();
    assert!(
        crate::state::load_session_grant_from_user_secure_store(&user, &store)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        user.load_secret(&store, LocalStateStore::SECURE_DPOP_DEVICE_KEY)
            .unwrap()
            .as_deref(),
        Some("retained-key")
    );
    assert_eq!(
        store.get_secret("test.pending-auth").unwrap().as_deref(),
        Some("retained-transaction")
    );
    session_credential_mutation_lock()
        .lock()
        .await
        .clear_rejected_session_grant(&account, Some(&grant), &store)
        .await
        .unwrap();
}

#[tokio::test]
async fn late_denial_does_not_delete_replacement_grant() {
    let account = crate::test_support::AccountFixture::new("did:web:alice.example").build();
    let mut old = test_persisted_grant(account.principal_id().as_str());
    old.account_id = account.authority.clone();
    old.device_id = account.device_id.clone();
    let mut replacement = old.clone();
    replacement.session_grant =
        crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "replacement.jwt.signature",
        );
    let user = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )
    .unwrap();
    let store = crate::secure_key_store::MemorySecureKeyStore::default();
    user.save_secret(
        &store,
        LocalStateStore::SECURE_SESSION_GRANT_KEY,
        &serde_json::to_string(&replacement).unwrap(),
    )
    .unwrap();
    assert!(
        session_credential_mutation_lock()
            .lock()
            .await
            .clear_rejected_session_grant(&account, Some(&old), &store)
            .await
            .is_err()
    );
    assert_eq!(
        crate::state::load_session_grant_from_user_secure_store(&user, &store)
            .unwrap()
            .unwrap()
            .session_grant,
        replacement.session_grant
    );
}

#[test]
fn production_grant_restore_reads_the_active_secure_scope() {
    let grant = test_persisted_grant("ak:did_core:webvh:z6mkfixture:alice.example");
    let authority = arkret_sdk::AccountId::new(
        grant.account_id.principal_id.clone(),
        arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:coland.example".to_owned())
            .unwrap(),
    );
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
        &authority,
        &grant.device_id,
    )));
    let user_store =
        crate::secure_key_store::UserLocalStore::new(authority, grant.device_id.clone()).unwrap();
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    user_store
        .save_secret(
            &secure_store,
            LocalStateStore::SECURE_SESSION_GRANT_KEY,
            &serde_json::to_string(&grant).unwrap(),
        )
        .unwrap();

    let restored = load_active_session_grant("https://coland.example", &secure_store).unwrap();

    assert_eq!(restored.grant_ref, grant.grant_ref);
    assert_eq!(restored.account_id, grant.account_id);
    assert_eq!(restored.device_id, grant.device_id);
}

#[test]
fn onboarding_grant_restore_uses_the_explicit_account_without_an_active_scope() {
    let did = arkret_sdk::Did::new("did:webvh:z6mkfixture:alice.example".to_owned()).unwrap();
    let principal_id = arkret_sdk::project_did_to_core_id(&did).unwrap();
    let grant = test_persisted_grant(principal_id.as_str());
    let authority = arkret_sdk::AccountId::new(
        principal_id,
        arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:coland.example".to_owned())
            .unwrap(),
    );
    let account = crate::config::ActiveAccountContext::new(
        "ak:profile:test".to_owned(),
        authority.clone(),
        arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap(),
        arkret_sdk::PrincipalResolutionProjection {
            did,
            method_history_head: "head-test".to_owned(),
            version_id: "version-test".to_owned(),
            resolution_event_ref: "event-test".to_owned(),
            updated_at: arkret_canonical::Timestamp::now(),
        },
        grant.device_id.clone(),
        url::Url::parse("https://coland.example").unwrap(),
    )
    .unwrap();
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let user_store =
        crate::secure_key_store::UserLocalStore::new(authority, grant.device_id.clone()).unwrap();
    let secure_store = crate::secure_key_store::MemorySecureKeyStore::default();
    user_store
        .save_secret(
            &secure_store,
            LocalStateStore::SECURE_SESSION_GRANT_KEY,
            &serde_json::to_string(&grant).unwrap(),
        )
        .unwrap();

    let restored = load_account_session_grant_with_secure_store(&account, &secure_store).unwrap();

    assert_eq!(restored.grant_ref, grant.grant_ref);
    assert!(crate::secure_key_store::active_device_seed_scope().is_none());

    let mut wrong_server = account.clone();
    wrong_server.server_url = url::Url::parse("https://other.example").unwrap();
    let error =
        load_account_session_grant_with_secure_store(&wrong_server, &secure_store).unwrap_err();
    assert!(error.to_string().contains("account server"));

    let mut wrong_audience = grant;
    wrong_audience.audience_id =
        arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:other.example").unwrap();
    wrong_audience.grant_ref.issuer_id = wrong_audience.audience_id.clone();
    wrong_audience.account_id.station_id = wrong_audience.audience_id.clone();
    user_store
        .save_secret(
            &secure_store,
            LocalStateStore::SECURE_SESSION_GRANT_KEY,
            &serde_json::to_string(&wrong_audience).unwrap(),
        )
        .unwrap();
    let error = load_account_session_grant_with_secure_store(&account, &secure_store).unwrap_err();
    assert!(error.to_string().contains("account audience"));
}
