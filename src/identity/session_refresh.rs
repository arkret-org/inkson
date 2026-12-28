//! Session keep-alive, driven by the persisted `ak.session.grant`.
//!
//! ②(A+②) model (api-conventions.md §3.3): there is **no** second client-visible
//! local session credential minted by coland. After login, the client
//! holds the `ak.session.grant` (issued by the Account Authority) plus the
//! grant-binding (DPoP) key whose thumbprint is the grant's `cnf.jkt`. The grant
//! itself is the live credential for `/_arkret/self/*`: every request presents
//! `Authorization: DPoP <grant>` + a matching per-request `DPoP` proof.
//!
//! The shared `SessionTransportProvider` owns durable restore, due and forced
//! refresh, single-flight coordination, persistence, and authenticated client
//! rebuild. Inkson supplies only its secure grant store, DPoP factory, and UI
//! result mapping.

#[cfg(target_arch = "wasm32")]
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use anyhow::Context as _;
use arkret_sdk::http_client::{Auth, ClientBuilder};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
// The refresh decision layer (constants, `RefreshDecision`, the due/dead
// predicates) is garth's — inkson only maps its persisted grant into
// `garth::SessionGrantRefreshState` and supplies the wall clock. Semantics
// notes that used to live on a local copy: `NoGrant` must not clear a live
// credential; `GrantExpired` still attempts rotation so only the refresh
// endpoint's terminal error decides whether session material is cleared.
pub use garth::POLL_INTERVAL_SECS;
use garth::session::BoxSessionFuture;
use garth::{
    AuthenticatedTransportFactory, SecretClass, SecureKeyStore, SessionEngine, SessionGrantState,
    SessionGrantStore, SessionGrantTransport, SessionRefreshOptions, SessionTransportProvider,
    TransportProvider,
};
use url::Url;

use crate::config::normalize_server_url;
use crate::identity::account_auth::grant_dpop::DpopHandle;
use crate::state::{LocalStateStore, PersistedSessionGrant};

#[derive(Clone, Default)]
struct ReplaceableSessionTransport {
    client: Arc<Mutex<Option<arkret_sdk::http_client::Client>>>,
}

impl ReplaceableSessionTransport {
    fn replace(&self, client: arkret_sdk::http_client::Client) {
        *self.client.lock().unwrap_or_else(PoisonError::into_inner) = Some(client);
    }

    fn current(&self) -> garth::Result<arkret_sdk::http_client::Client> {
        self.client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| garth::Error::Protocol("session transport is not configured".into()))
    }
}

impl SessionGrantTransport for ReplaceableSessionTransport {
    fn observe_lifecycle(&self, event: garth::run::EngineEvent) {
        tracing::trace!(target: "session", ?event, "client runtime transition");
    }

    fn issue_session_grant<'a>(
        &'a self,
        request: arkret_sdk::SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, arkret_sdk::SessionGrantResponseBody> {
        let client = self.current();
        Box::pin(async move {
            client?
                .auth_issue_session_grant(&request)
                .await
                .map_err(Into::into)
        })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        request: arkret_sdk::SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, arkret_sdk::SessionGrantResponseBody> {
        let client = self.current();
        Box::pin(async move {
            client?
                .auth_refresh_session_grant(&request)
                .await
                .map_err(Into::into)
        })
    }
}

#[derive(Clone)]
struct InksonAuthenticatedTransportFactory {
    principal_sdk_base_url: Url,
    account_sdk_base_url: Url,
    station_url: Url,
    device_handle: DpopHandle,
    refresh_transport: ReplaceableSessionTransport,
}

impl InksonAuthenticatedTransportFactory {
    fn configure_restored_refresh_transport(&self, state: &SessionGrantState) -> garth::Result<()> {
        if state.grant_ref.issuer_id != state.audience_id
            || state.account_id.station_id != state.audience_id
            || state.dpop_jkt != self.device_handle.jkt()
        {
            return Err(garth::Error::Protocol(
                "restored refresh transport differs from the captured issuer or holder".into(),
            ));
        }
        self.refresh_transport
            .replace(self.build_account_client(state)?);
        Ok(())
    }

    fn service_discovery_builder(&self, base_url: Url) -> garth::Result<ClientBuilder> {
        station_client_builder(self.station_url.as_str(), base_url)
    }

    fn build_principal_client(
        &self,
        state: &SessionGrantState,
    ) -> garth::Result<arkret_sdk::http_client::Client> {
        self.service_discovery_builder(self.principal_sdk_base_url.clone())?
            .allow_insecure_localhost()
            .auth(Auth::Dpop(
                self.device_handle
                    .sdk_dpop_auth_for_access_token(state.session_grant.as_str().to_owned()),
            ))
            .build()
            .map_err(Into::into)
    }

    fn build_account_client(
        &self,
        state: &SessionGrantState,
    ) -> garth::Result<arkret_sdk::http_client::Client> {
        self.service_discovery_builder(self.account_sdk_base_url.clone())?
            .allow_insecure_localhost()
            .auth(Auth::Dpop(
                self.device_handle
                    .sdk_dpop_auth_for_access_token(state.session_grant.as_str().to_owned()),
            ))
            .build()
            .map_err(Into::into)
    }

    fn persisted(&self, state: &SessionGrantState) -> anyhow::Result<PersistedSessionGrant> {
        persisted_session_grant_from_state(state, &self.station_url, &self.device_handle)
    }
}

impl AuthenticatedTransportFactory for InksonAuthenticatedTransportFactory {
    fn endpoint_auth_pins(
        &self,
        owner: &arkret_wire::AccountId,
    ) -> garth::Result<arkret_wire::EndpointAuthPins> {
        garth::endpoint_auth::retained_pins(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
            owner,
        )
    }

    type Transport = arkret_sdk::http_client::Client;

    fn build(&self, state: &SessionGrantState) -> garth::Result<Self::Transport> {
        self.build_principal_client(state)
    }

    fn refresh_options(
        &self,
        state: &SessionGrantState,
        _fallback: &SessionRefreshOptions,
    ) -> garth::Result<SessionRefreshOptions> {
        self.refresh_transport
            .replace(self.build_account_client(state)?);
        let persisted = self
            .persisted(state)
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let proof = mint_session_grant_refresh_proof(&persisted, self.device_handle.jkt())
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let request = arkret_sdk::session_grant::human_session_grant_refresh_request(
            &persisted.session_grant,
            Some(state.audience_id.clone()),
            state
                .device_id
                .clone()
                .ok_or_else(|| garth::Error::Protocol("human refresh device is absent".into()))?,
            proof,
        )
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        Ok(SessionRefreshOptions {
            request: Some(request),
            expected_dpop_jkt: Some(self.device_handle.jkt().to_owned()),
        })
    }
}

#[derive(Clone)]
struct PersistedSessionGrantStore {
    generation: u64,
    secure_store: Arc<dyn SecureKeyStore + Send + Sync>,
    user_store: crate::secure_key_store::UserLocalStore,
    station_url: Url,
    device_handle: DpopHandle,
}

impl PersistedSessionGrantStore {
    fn ensure_current(&self) -> garth::Result<()> {
        if session_grant_runtime().generation.load(Ordering::SeqCst) != self.generation {
            return Err(garth::Error::Protocol(
                "session provider ownership changed".into(),
            ));
        }
        Ok(())
    }
}

/// Exclusive access to a credential mutation. Login and cleanup hold it across
/// their generation checks, durable writes and in-memory state changes.
pub(crate) struct SessionCredentialMutation(());

pub(crate) fn session_credential_mutation_lock()
-> &'static tokio::sync::Mutex<SessionCredentialMutation> {
    static LOCK: OnceLock<tokio::sync::Mutex<SessionCredentialMutation>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(SessionCredentialMutation(())))
}

impl SessionGrantStore for PersistedSessionGrantStore {
    async fn load(&self) -> garth::Result<Option<SessionGrantState>> {
        self.ensure_current()?;
        let key = self
            .user_store
            .secret_key(LocalStateStore::SECURE_SESSION_GRANT_KEY);
        let bytes = self.secure_store.read_secret_bytes_durable(&key).await?;
        self.ensure_current()?;
        bytes
            .map(|bytes| {
                let grant: PersistedSessionGrant = serde_json::from_slice(&bytes)?;
                session_grant_state_from_persisted(
                    &grant,
                    &self.device_handle,
                    arkret_canonical::Timestamp::now(),
                )
                .map_err(|error| garth::Error::Protocol(error.to_string()))
            })
            .transpose()
    }

    fn save<'a>(
        &'a self,
        state: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = garth::Result<()>> + garth::MaybeSend + 'a {
        let encoded =
            persisted_session_grant_from_state(state, &self.station_url, &self.device_handle)
                .and_then(|grant| serde_json::to_vec(&grant).map_err(Into::into))
                .map_err(|error: anyhow::Error| garth::Error::Protocol(error.to_string()));
        async move {
            let _write = session_credential_mutation_lock().lock().await;
            self.ensure_current()?;
            let encoded = encoded?;
            self.secure_store
                .put_secret(
                    &self
                        .user_store
                        .secret_key(LocalStateStore::SECURE_SESSION_GRANT_KEY),
                    &encoded,
                    SecretClass::SessionCredential,
                )
                .await
                .map_err(garth::Error::from)
        }
    }

    async fn compare_exchange<'a>(
        &'a self,
        expected: &'a SessionGrantState,
        next: &'a SessionGrantState,
    ) -> garth::Result<bool> {
        let _write = session_credential_mutation_lock().lock().await;
        self.ensure_current()?;
        let key = self
            .user_store
            .secret_key(LocalStateStore::SECURE_SESSION_GRANT_KEY);
        let previous = self
            .secure_store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(garth::Error::from)?;
        let Some(previous) = previous else {
            session_grant_runtime().reset();
            return Err(garth::Error::OwnStationSessionChanged);
        };
        let persisted: PersistedSessionGrant = serde_json::from_slice(&previous)
            .map_err(|error| garth::Error::Storage(error.to_string()))?;
        let actual = session_grant_state_from_persisted(
            &persisted,
            &self.device_handle,
            arkret_canonical::Timestamp::now(),
        )
        .map_err(|error| garth::Error::Storage(error.to_string()))?;
        if actual != *expected {
            session_grant_runtime().reset();
            return Err(garth::Error::OwnStationSessionChanged);
        }
        let replacement =
            persisted_session_grant_from_state(next, &self.station_url, &self.device_handle)
                .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&replacement)
                .map_err(|error| garth::Error::Storage(error.to_string()))?,
        );
        let replaced = match self
            .secure_store
            .compare_exchange_secret_bytes_durable(&key, Some(&previous), &bytes)
            .await
        {
            Ok(replaced) => replaced,
            Err(error) => {
                session_grant_runtime().reset();
                return Err(error.into());
            }
        };
        if !replaced {
            session_grant_runtime().reset();
            return Err(garth::Error::OwnStationSessionChanged);
        }
        // A retired runtime may leave its valid captured-account record,
        // but it cannot publish the result into the new account lifetime.
        self.ensure_current()?;
        Ok(true)
    }

    async fn clear(&self) -> garth::Result<()> {
        let _write = session_credential_mutation_lock().lock().await;
        self.ensure_current()?;
        let key = self
            .user_store
            .secret_key(LocalStateStore::SECURE_SESSION_GRANT_KEY);
        match self.secure_store.delete_secret_durable(&key).await {
            Ok(()) | Err(garth::SecureKeyStoreError::NotFound) => self.ensure_current(),
            Err(error) => Err(error.into()),
        }
    }
}

type InksonSessionProvider = SessionTransportProvider<
    ReplaceableSessionTransport,
    InksonAuthenticatedTransportFactory,
    PersistedSessionGrantStore,
>;

#[derive(Clone)]
struct ActiveSessionProvider {
    server_key: String,
    device_id: String,
    provider: InksonSessionProvider,
}

#[derive(Default)]
struct SessionGrantRuntime {
    generation: AtomicU64,
    provider: Mutex<Option<ActiveSessionProvider>>,
}

impl SessionGrantRuntime {
    fn get(&self, server_key: &str, device_id: &str) -> Option<InksonSessionProvider> {
        self.provider
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|active| active.server_key == server_key && active.device_id == device_id)
            .map(|active| active.provider.clone())
    }

    fn replace(&self, server_key: String, device_id: String, provider: InksonSessionProvider) {
        *self.provider.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(ActiveSessionProvider {
                server_key,
                device_id,
                provider,
            });
    }

    fn get_for_server(&self, server_key: &str) -> Option<InksonSessionProvider> {
        self.provider
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|active| active.server_key == server_key)
            .map(|active| active.provider.clone())
    }

    fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        *self.provider.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

#[cfg(not(target_arch = "wasm32"))]
type SessionGrantRuntimeHandle = Arc<SessionGrantRuntime>;

#[cfg(target_arch = "wasm32")]
type SessionGrantRuntimeHandle = Rc<SessionGrantRuntime>;

#[cfg(not(target_arch = "wasm32"))]
static SESSION_GRANT_RUNTIME: OnceLock<SessionGrantRuntimeHandle> = OnceLock::new();

#[cfg(target_arch = "wasm32")]
thread_local! {
    static SESSION_GRANT_RUNTIME: SessionGrantRuntimeHandle =
        Rc::new(SessionGrantRuntime::default());
}

fn session_grant_runtime() -> SessionGrantRuntimeHandle {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SESSION_GRANT_RUNTIME
            .get_or_init(|| Arc::new(SessionGrantRuntime::default()))
            .clone()
    }
    #[cfg(target_arch = "wasm32")]
    {
        SESSION_GRANT_RUNTIME.with(Clone::clone)
    }
}

impl SessionCredentialMutation {
    /// Remove only the rejected account/device credential; retain all identity,
    /// recovery and pending-authentication keys. A changed grant is not this denial's target.
    pub(crate) async fn clear_rejected_session_grant(
        &self,
        account: &crate::config::ActiveAccountContext,
        expected: Option<&PersistedSessionGrant>,
        secure_store: &dyn SecureKeyStore,
    ) -> anyhow::Result<()> {
        let user_store = crate::secure_key_store::UserLocalStore::new(
            account.authority.clone(),
            account.device_id.clone(),
        )?;
        let current =
            crate::state::load_session_grant_from_user_secure_store(&user_store, secure_store)?;
        if let Some(current) = current.as_ref() {
            anyhow::ensure!(
                expected.is_some_and(|expected| current.account_id == expected.account_id
                    && current.device_id == expected.device_id
                    && current.grant_ref == expected.grant_ref
                    && current.session_grant == expected.session_grant),
                "session changed before rejected grant cleanup"
            );
        }
        secure_store
            .delete_secret_durable(
                &user_store.secret_key(LocalStateStore::SECURE_SESSION_GRANT_KEY),
            )
            .await?;
        Ok(())
    }
}

pub fn reset_session_grant_runtime() {
    session_grant_runtime().reset();
    crate::identity::authoring_generation::reset_verified_authoring_generations();
}

/// Outcome the refresh harness returns to the caller.
fn grant_refresh_state(grant: &PersistedSessionGrant) -> garth::SessionGrantRefreshState {
    garth::SessionGrantRefreshState {
        grant_expires_at: grant.grant_expires_at,
    }
}

/// True when the persisted grant is within `garth::GRANT_ROTATION_SKEW_SECS` of
/// its own expiry and should be rotated (grant-binding DPoP proof → fresh
/// grant). `None` grant expiry is "not due" — the 401 path handles
/// unknown-expiry grants, and we must not rotate blindly without a deadline.
/// True when the grant itself has gone past its `grant_expires_at`.
pub fn grant_is_dead(grant: &PersistedSessionGrant) -> bool {
    grant.pending_refresh.is_none()
        && garth::grant_is_dead(
            &grant_refresh_state(grant),
            arkret_canonical::Timestamp::now(),
        )
}

/// Inspect the persisted grant and decide what the caller should do.
///
/// ②(A+②): "Due" means the grant itself is near its own expiry and should be
/// rotated (grant-binding DPoP proof → fresh grant). There is no separate
/// minted local session expiry to chase — the grant *is* the credential.
fn normalized_server_key(server_url: &Url) -> String {
    normalize_server_url(server_url.as_str())
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

/// True when a persisted grant is scoped to the active Station.
///
/// The client currently keeps one foreground server session. A grant minted
/// for another server must not be refreshed in the background or persisted as
/// the active server's credential.
pub fn grant_matches_station(grant: &PersistedSessionGrant, station_url: &str) -> bool {
    let grant_server = normalized_server_key(&grant.station_url);
    let Ok(active_server_url) = Url::parse(station_url) else {
        return false;
    };
    let active_server = normalized_server_key(&active_server_url);
    !grant_server.is_empty()
        && grant_server == active_server
        && grant.grant_ref.issuer_id == grant.audience_id
        && grant.account_id.station_id == grant.audience_id
}

/// Restore the shared provider from the durable grant and return its current
/// authenticated SDK client. Due refresh and transport rebuild happen inside
/// `SessionTransportProvider`; callers must not repeat expiry decisions.
pub async fn provide_authenticated_sdk_client(
    station_url: &str,
) -> anyhow::Result<arkret_sdk::http_client::Client> {
    Ok(provide_authenticated_session(station_url).await?.client)
}

pub(crate) struct AuthenticatedSession {
    pub holder: DpopHandle,
    pub client: arkret_sdk::http_client::Client,
    pub grant: PersistedSessionGrant,
}

/// The provider supplies the formal live grant; the host additionally rejects
/// results after account/device replacement, including a switch away and back.
struct HostOwnStationSessionSource {
    provider_client: arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    runtime_generation: u64,
    identity_epoch: u64,
    device_scope_epoch: u64,
}

impl arkret_sdk::http_client::own_station_results::OwnStationSessionSource
    for HostOwnStationSessionSource
{
    fn endpoint_auth_pins(
        &self,
        owner: &arkret_wire::AccountId,
    ) -> arkret_sdk::http_client::Result<arkret_wire::EndpointAuthPins> {
        self.provider_client.endpoint_auth_pins(owner)
    }

    fn snapshot(
        &self,
    ) -> arkret_sdk::http_client::Result<
        arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot,
    > {
        let scope = crate::secure_key_store::active_device_seed_scope_snapshot();
        if session_grant_runtime().generation.load(Ordering::SeqCst) != self.runtime_generation
            || crate::identity::device_directory::session_cache_epoch() != self.identity_epoch
            || !scope.as_ref().is_some_and(|(scope, epoch)| {
                scope.authority == self.authority
                    && scope.device_id == self.device_id
                    && *epoch == self.device_scope_epoch
            })
        {
            return Err(arkret_sdk::http_client::Error::OwnStationSessionChanged);
        }
        self.provider_client.session().cloned()
    }
}

pub(crate) async fn own_station_result_client_for_http(
    http: &arkret_sdk::http_client::Client,
) -> anyhow::Result<arkret_sdk::http_client::own_station_results::OwnStationStateClient> {
    own_station_result_client(http.base_url().as_str(), Some(http)).await
}

/// Capture the provider's authority, device and grant together for a subscription attempt.
pub(crate) async fn provide_own_station_sdk_client(
    station_url: &str,
) -> anyhow::Result<arkret_sdk::http_client::Client> {
    Ok(own_station_result_client(station_url, None)
        .await?
        .http_client()?)
}

async fn own_station_result_client(
    station_url: &str,
    requested_http: Option<&arkret_sdk::http_client::Client>,
) -> anyhow::Result<arkret_sdk::http_client::own_station_results::OwnStationStateClient> {
    use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
    let runtime = session_grant_runtime();
    let runtime_generation = runtime.generation.load(Ordering::SeqCst);
    let identity_epoch = crate::identity::device_directory::session_cache_epoch();
    let initial_scope = crate::secure_key_store::active_device_seed_scope_snapshot()
        .context("own Station result consumption has no active authority/device")?;
    let accepted = crate::station_connection::load_accepted(station_url).await?;
    let authenticated = provide_authenticated_session(station_url).await?;
    let (scope, device_scope_epoch) = crate::secure_key_store::active_device_seed_scope_snapshot()
        .context("own Station result consumption has no active authority/device")?;
    anyhow::ensure!(
        initial_scope == (scope.clone(), device_scope_epoch),
        "own Station authority/device changed during transport restoration"
    );
    anyhow::ensure!(
        authenticated.grant.account_id == scope.authority
            && authenticated.grant.device_id == scope.device_id,
        "own Station grant differs from active authority/device"
    );
    let provider = runtime
        .get(
            &normalized_server_key(&authenticated.grant.station_url),
            authenticated.grant.device_id.as_str(),
        )
        .context("own Station result consumption has no formal session provider")?;
    let client = requested_http.cloned().unwrap_or(authenticated.client);
    let provider_client = provider.own_station_result_client(client.clone(), accepted.clone())?;
    #[cfg_attr(
        target_arch = "wasm32",
        expect(
            clippy::arc_with_non_send_sync,
            reason = "The SDK takes Arc on both targets and permits browser-local session sources."
        )
    )]
    let source = Arc::new(HostOwnStationSessionSource {
        provider_client,
        authority: scope.authority,
        device_id: scope.device_id,
        runtime_generation,
        identity_epoch,
        device_scope_epoch,
    });
    Ok(OwnStationStateClient::new(client, accepted, source)?)
}

fn load_active_session_grant(
    station_url: &str,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<PersistedSessionGrant> {
    let scope = crate::secure_key_store::active_device_seed_scope()
        .context("session grant restore has no active authority/device scope")?;
    let user_store = crate::secure_key_store::UserLocalStore::new(
        scope.authority.clone(),
        scope.device_id.clone(),
    )?;
    let grant = crate::state::load_session_grant_from_user_secure_store(&user_store, secure_store)?
        .filter(|grant| grant_matches_station(grant, station_url))
        .context("no session grant is available for the active Station")?;
    if grant.account_id != scope.authority || grant.device_id != scope.device_id {
        anyhow::bail!("session grant does not match the active authority/device scope");
    }
    Ok(grant)
}

/// Restore the grant for one already-resolved account without relying on the
/// process-wide active scope. This is the only safe read during onboarding:
/// the root still advertises `pending_login`, while the accepted grant has
/// already moved to its authority/device-scoped secure store.
pub(crate) fn load_account_session_grant_with_secure_store(
    account: &crate::config::ActiveAccountContext,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<PersistedSessionGrant> {
    let user_store = crate::secure_key_store::UserLocalStore::new(
        account.authority.clone(),
        account.device_id.clone(),
    )?;
    let grant = crate::state::load_session_grant_from_user_secure_store(&user_store, secure_store)?
        .context("no session grant is available for the accepted account")?;
    if !grant_matches_station(&grant, account.server_url.as_str()) {
        anyhow::bail!("session grant does not match the accepted account server");
    }
    if !grant_matches_principal_did(&grant, account.did()) {
        anyhow::bail!("session grant does not match the accepted account principal");
    }
    if grant.device_id != account.device_id {
        anyhow::bail!("session grant does not match the accepted account device");
    }
    if grant.audience_id != account.authority.station_id {
        anyhow::bail!("session grant does not match the accepted account audience");
    }
    Ok(grant)
}

// Transport construction reads the exact accepted holder without publishing a
// separate account-main snapshot. Such a snapshot can be stale while the live
// projector is committing its current-index pointer and cursor.
fn load_session_holder(
    grant: &PersistedSessionGrant,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<DpopHandle> {
    let user_store = crate::secure_key_store::UserLocalStore::new(
        grant.account_id.clone(),
        grant.device_id.clone(),
    )?;
    crate::identity::account_auth::grant_dpop::load_user_device_key_with_secure_store(
        &user_store,
        secure_store,
    )?
    .context("session grant has no durable DPoP holder key")
}

fn loopback_service_discovery_scope(_station_url: &Url) -> Option<(&'static str, u16)> {
    // The joint test fixture explicitly enables this feature. Production
    // sessions never infer egress permission from debug assertions or DIDs.
    #[cfg(feature = "joint-loopback-discovery")]
    if _station_url.scheme() == "https"
        && _station_url.username().is_empty()
        && _station_url.password().is_none()
        && _station_url.fragment().is_none()
    {
        let host = _station_url.host_str().unwrap_or_default();
        let namespace = ["localhost", "local.host"].into_iter().find(|namespace| {
            host == *namespace
                || host
                    .strip_suffix(*namespace)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        });
        if let Some(namespace) = namespace {
            return Some((namespace, _station_url.port_or_known_default()?));
        }
    }
    None
}

/// Keep discovery limited to the namespace and port of the selected Station.
/// An advertised Account Authority endpoint cannot widen this scope.
pub(crate) fn station_client_builder(station: &str, base_url: Url) -> garth::Result<ClientBuilder> {
    let builder = ClientBuilder::new(base_url);
    if let Some((namespace, port)) = Url::parse(station)
        .ok()
        .as_ref()
        .and_then(loopback_service_discovery_scope)
    {
        return builder
            .loopback_service_discovery(namespace, port)
            .map_err(Into::into);
    }
    Ok(builder)
}

/// Bind the request and its DPoP credential to the same refreshed grant.
pub(crate) async fn prepare_session_revoke(
    account: &crate::config::ActiveAccountContext,
    request: &arkret_models_kernel::account_lifecycle::SessionRevokeRequestBody,
) -> anyhow::Result<arkret_sdk::http_client::SessionGrantRevokeAttempt> {
    let station = account.server_url.as_str();
    let gate =
        crate::identity::account_auth::resolve_principal_gate_account_base_url(station).await?;
    let grant = provide_authenticated_session(station).await?.grant;
    anyhow::ensure!(
        grant.account_id == account.authority && grant.device_id == account.device_id,
        "active account changed before session revocation"
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let holder = load_session_holder(&grant, secure.as_ref())?;
    let client = station_client_builder(station, sdk_base_url_from_gate_account_base_url(&gate)?)?
        .allow_insecure_localhost()
        .auth(Auth::Dpop(holder.sdk_dpop_auth_for_access_token(
            grant.session_grant.as_str().to_owned(),
        )))
        .build()?;
    Ok(client.prepare_session_grant_revoke(&grant.grant_ref.id, request)?)
}

pub(crate) async fn provide_authenticated_session(
    station_url: &str,
) -> anyhow::Result<AuthenticatedSession> {
    authenticated_session(station_url, RefreshTrigger::IfDue).await
}

enum RefreshTrigger {
    IfDue,
    Unauthorized,
}

async fn authenticated_session(
    station_url: &str,
    trigger: RefreshTrigger,
) -> anyhow::Result<AuthenticatedSession> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let generation =
        crate::presentation::current_context().map(|app| app.services.session.generation());
    let grant = load_active_session_grant(station_url, secure_store.as_ref())?;
    let device_handle = load_session_holder(&grant, secure_store.as_ref())?;
    let runtime = session_grant_runtime();
    let runtime_generation = runtime.generation.load(Ordering::SeqCst);
    let provider =
        session_transport_provider(runtime.as_ref(), &grant, &device_handle, secure_store).await?;
    let on_error = |error: garth::Error| {
        // A background transport can observe revocation first. Once Garth
        // retires that provider, a later bootstrap sees only a missing grant.
        let error = anyhow::Error::from(error);
        if (matches!(
            error.downcast_ref::<garth::Error>(),
            Some(garth::Error::SessionRefreshProofRejected(_))
        ) || crate::api_error::is_device_revoked_error(&error))
            && let (Some(generation), Some(app)) =
                (generation, crate::presentation::current_context())
            && app.state_store.read(|store| {
                store.session_grant().is_some_and(|live| {
                    live.account_id == grant.account_id
                        && live.device_id == grant.device_id
                        && live.grant_ref == grant.grant_ref
                })
            })
        {
            app.services.session.invalidate_if_generation(
                generation,
                crate::api_error::localized_error_copy("error.session_expired"),
            );
        }
        error
    };
    if matches!(trigger, RefreshTrigger::Unauthorized) {
        provider
            .refresh_after_unauthorized()
            .await
            .map_err(on_error)
            .context("session grant refresh")?;
        anyhow::ensure!(
            runtime.generation.load(Ordering::SeqCst) == runtime_generation,
            "session provider ownership changed during refresh"
        );
    }
    let client = provider
        .provide()
        .await
        .map_err(on_error)
        .context("provide authenticated session transport")?;
    anyhow::ensure!(
        runtime.generation.load(Ordering::SeqCst) == runtime_generation,
        "session provider ownership changed during transport provide"
    );
    let state = provider
        .session()
        .current_state()
        .context("authenticated session provider has no grant state")?;
    anyhow::ensure!(
        state.account_id == grant.account_id && state.device_id.as_ref() == Some(&grant.device_id),
        "authenticated session grant changed account or device during refresh"
    );
    Ok(AuthenticatedSession {
        client,
        grant: persisted_session_grant_from_state(&state, &grant.station_url, &device_handle)?,
        holder: device_handle,
    })
}

pub(crate) async fn refresh_authenticated_session_after_unauthorized(
    station_url: &str,
) -> anyhow::Result<AuthenticatedSession> {
    authenticated_session(station_url, RefreshTrigger::Unauthorized).await
}

/// One-shot joint-test scheduling fault: rotate the real issuer grant while a
/// caller retains an already-created SDK transport. No token or key leaves Rust.
#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
pub(crate) async fn rotate_captured_transport_for_test(
    station_url: &str,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<(String, String)> {
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let grant = load_active_session_grant(station_url, secure.as_ref())?;
    anyhow::ensure!(
        &grant.account_id == account && &grant.device_id == device,
        "captured transport test belongs to another account/device"
    );
    let holder = load_session_holder(&grant, secure.as_ref())?;
    let runtime = session_grant_runtime();
    let provider = session_transport_provider(runtime.as_ref(), &grant, &holder, secure).await?;
    let previous = provider
        .session()
        .current_state()
        .context("captured transport test has no current issuer grant")?;
    // This is the production refresh exchange and durable grant store, not a
    // fabricated denial or a mutation of local expiry/authorization material.
    provider.refresh_for_sensitive_action().await?;
    let successor = provider
        .session()
        .current_state()
        .context("captured transport test lost the successor grant")?;
    anyhow::ensure!(
        successor.account_id == previous.account_id
            && successor.device_id == previous.device_id
            && successor.grant_ref != previous.grant_ref,
        "issuer refresh did not preserve the holder and rotate its grant"
    );
    Ok((
        serde_json::to_string(&previous.grant_ref)?,
        serde_json::to_string(&successor.grant_ref)?,
    ))
}

pub(crate) fn cached_authenticated_sdk_client(
    station_url: &str,
) -> Option<arkret_sdk::http_client::Client> {
    let station_url = Url::parse(station_url).ok()?;
    session_grant_runtime()
        .get_for_server(&normalized_server_key(&station_url))?
        .cached_transport()
}

async fn session_transport_provider(
    runtime: &SessionGrantRuntime,
    grant: &PersistedSessionGrant,
    device_handle: &DpopHandle,
    secure_store: Arc<dyn crate::secure_key_store::SecureKeyStore + Send + Sync>,
) -> anyhow::Result<InksonSessionProvider> {
    let generation = runtime.generation.load(Ordering::SeqCst);
    let server_key = normalized_server_key(&grant.station_url);
    if let Some(provider) = runtime.get(&server_key, grant.device_id.as_str()) {
        return Ok(provider);
    }

    // Restoring the provider resolves the Account Authority asynchronously.
    // Several app effects can arrive here together before the first restore
    // reaches `runtime.replace`; serialize that cold path so every caller
    // shares one SessionEngine and therefore one consumable-grant refresh gate.
    let _initialization = session_provider_initialization_lock().lock().await;
    if let Some(provider) = runtime.get(&server_key, grant.device_id.as_str()) {
        return Ok(provider);
    }

    let gate_account_base_url =
        crate::identity::account_auth::resolve_principal_gate_account_base_url(
            grant.station_url.as_str(),
        )
        .await
        .context("resolve Account Authority")?;
    let account_sdk_base_url = sdk_base_url_from_gate_account_base_url(&gate_account_base_url)?;
    let principal_sdk_base_url = grant.station_url.clone();
    let refresh_transport = ReplaceableSessionTransport::default();
    let factory = InksonAuthenticatedTransportFactory {
        principal_sdk_base_url,
        account_sdk_base_url,
        station_url: grant.station_url.clone(),
        device_handle: device_handle.clone(),
        refresh_transport: refresh_transport.clone(),
    };
    let principal_core_id = persisted_grant_principal_id(grant)?;
    let active_scope = crate::secure_key_store::active_device_seed_scope()
        .context("session grant restore has no active authority/device scope")?;
    if active_scope.authority.principal_id != principal_core_id
        || active_scope.device_id != grant.device_id
    {
        anyhow::bail!("session grant does not match the active authority/device scope");
    }
    anyhow::ensure!(
        runtime.generation.load(Ordering::SeqCst) == generation,
        "session provider ownership changed"
    );
    let state_store = PersistedSessionGrantStore {
        generation,
        secure_store,
        user_store: crate::secure_key_store::UserLocalStore::new(
            active_scope.authority,
            active_scope.device_id,
        )?,
        station_url: grant.station_url.clone(),
        device_handle: device_handle.clone(),
    };
    let refresh_options = SessionRefreshOptions {
        request: None,
        expected_dpop_jkt: Some(device_handle.jkt().to_owned()),
    };
    let provider = match SessionTransportProvider::restore(
        refresh_transport.clone(),
        factory.clone(),
        refresh_options.clone(),
        state_store.clone(),
    )
    .await?
    {
        restored if restored.session().current_state().is_some() => restored,
        _ => {
            SessionTransportProvider::with_store(
                SessionEngine::with_state(
                    refresh_transport,
                    session_grant_state_from_persisted(
                        grant,
                        device_handle,
                        arkret_canonical::Timestamp::now(),
                    )?,
                ),
                factory,
                refresh_options,
                state_store,
            )
            .await?
        }
    };
    // A durable pending request bypasses refresh_options so it cannot be
    // reauthored. Configure its authenticated HTTP transport independently of
    // proof construction, including when the captured predecessor has expired.
    let restored = provider
        .session()
        .current_state()
        .context("restored session provider has no captured grant")?;
    provider
        .factory()
        .configure_restored_refresh_transport(&restored)?;
    anyhow::ensure!(
        runtime.generation.load(Ordering::SeqCst) == generation,
        "session provider ownership changed"
    );
    runtime.replace(server_key, grant.device_id.to_string(), provider.clone());
    Ok(provider)
}

fn session_provider_initialization_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn persisted_session_grant_from_state(
    state: &SessionGrantState,
    station_url: &Url,
    device_handle: &DpopHandle,
) -> anyhow::Result<PersistedSessionGrant> {
    let device_id = state
        .device_id
        .as_ref()
        .context("session grant state has no device_id")?;
    let public = device_handle.canonical_session_public_jwk()?;
    anyhow::ensure!(
        state.dpop_jkt == device_handle.jkt() && state.session_public_key == public.as_str(),
        "issued session grant differs from the secure holder key"
    );
    let session_private_key_pem = device_handle
        .session_signing_key_pkcs8_pem()
        .map_err(|error| anyhow::anyhow!("export device session key: {error}"))?;
    Ok(PersistedSessionGrant {
        session_grant: state.session_grant.clone(),
        session_private_key_pem: session_private_key_pem.to_string(),
        grant_ref: state.grant_ref.clone(),
        audience_id: state.audience_id.clone(),
        granted_scope: state.granted_scope.clone(),
        account_id: state.account_id.clone(),
        device_id: device_id.clone(),
        station_url: station_url.clone(),
        grant_expires_at: Some(state.expires_at),
        stored_at: arkret_canonical::Timestamp::now(),
        pending_refresh: state.pending_refresh.clone(),
    })
}

fn session_grant_state_from_persisted(
    grant: &PersistedSessionGrant,
    device_handle: &DpopHandle,
    now: arkret_canonical::Timestamp,
) -> anyhow::Result<SessionGrantState> {
    let _ = now;
    let expires_at = grant
        .grant_expires_at
        .context("stored session grant has no issuer expiry")?;
    anyhow::ensure!(
        grant.grant_ref.issuer_id == grant.audience_id,
        "stored session grant issuer differs from its bound Station"
    );
    Ok(SessionGrantState {
        account_id: grant.account_id.clone(),
        device_id: Some(grant.device_id.clone()),
        grant_ref: grant.grant_ref.clone(),
        session_grant: grant.session_grant.clone(),
        expires_at,
        audience_id: grant.audience_id.clone(),
        granted_scope: grant.granted_scope.clone(),
        session_public_key: device_handle.canonical_session_public_jwk()?.into_string(),
        dpop_jkt: device_handle.jkt().to_owned(),
        pending_refresh: grant.pending_refresh.clone(),
    })
}

/// Resolve the stable core principal authorized by a persisted session grant.
///
/// Records always store a `DidCoreId`. Anything else is an invalid record: the
/// caller must treat the failure as "no usable session" and re-authenticate,
/// never reconstruct a core id from some other identifier form.
pub(crate) fn persisted_grant_principal_id(
    grant: &PersistedSessionGrant,
) -> anyhow::Result<arkret_sdk::DidCoreId> {
    Ok(grant.account_id.principal_id.clone())
}

pub(crate) fn grant_matches_principal_did(
    grant: &PersistedSessionGrant,
    principal_did: &arkret_sdk::Did,
) -> bool {
    let Ok(expected_core_id) = arkret_sdk::project_did_to_core_id(principal_did) else {
        return false;
    };
    grant_matches_principal_id(grant, &expected_core_id)
}

pub(crate) fn grant_matches_principal_id(
    grant: &PersistedSessionGrant,
    principal_id: &arkret_sdk::DidCoreId,
) -> bool {
    persisted_grant_principal_id(grant).is_ok_and(|grant_core_id| grant_core_id == *principal_id)
}

pub(crate) fn sdk_base_url_from_gate_account_base_url(
    gate_account_base_url: &str,
) -> anyhow::Result<Url> {
    arkret_sdk::http_client::Client::account_gate_service_base(gate_account_base_url)
        .context("invalid Account Authority gate base")
}

fn mint_session_grant_refresh_proof(
    grant: &PersistedSessionGrant,
    holder_jkt: &str,
) -> anyhow::Result<arkret_sdk::AcceptedDeviceRefreshPossessionProof> {
    let principal_core = persisted_grant_principal_id(grant)?;
    let device_id = grant.device_id.clone();
    let audience = grant.audience_id.clone();
    let predecessor_session_grant_ref = grant.grant_ref.clone();
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("active device identity signer is not installed"))?;
    let principal_did = arkret_sdk::Did::new(signer.signer_did().to_owned())
        .map_err(|error| anyhow::anyhow!("soft logout restore signer did: {error}"))?;
    if arkret_sdk::project_did_to_core_id(&principal_did)? != principal_core {
        anyhow::bail!("active signer did does not project to the refresh principal_id");
    }
    let verification_method = arkret_sdk::DidUrl::new(format!("{principal_did}#{device_id}"))
        .map_err(|error| anyhow::anyhow!("soft logout restore verification method: {error}"))?;
    let session_intent_digest = arkret_sdk::session_grant_refresh_request_digest(
        &grant.session_grant,
        &predecessor_session_grant_ref,
        &principal_core,
        &device_id,
        &audience,
        holder_jkt,
    )?;
    let issued_at = arkret_canonical::Timestamp::now();
    let expires_at = issued_at + jiff::SignedDuration::from_secs(60);
    let unsigned = arkret_wire::UnsignedAcceptedDeviceRefreshPossessionProof {
        context: arkret_wire::AcceptedDevicePossessionProofContext::V1,
        purpose: arkret_wire::AcceptedDeviceRefreshPossessionPurpose::SessionGrantRefresh,
        predecessor_session_grant_ref,
        account_id: arkret_wire::AccountId::new(principal_core, audience.clone()),
        device_id,
        audience_id: audience,
        holder_jkt: holder_jkt.to_owned(),
        session_intent_digest,
        issued_at,
        expires_at,
        verification_method,
    };
    let signature = arkret_sdk::Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(signer.sign_raw(&unsigned.canonical_signing_bytes()?)?),
    )
    .map_err(|error| anyhow::anyhow!(error))?;
    unsigned.attach_signature(signature).map_err(Into::into)
}

#[cfg(test)]
mod tests;
