//! Authenticated transport construction + the view/engine-facing call
//! wrapper (`with_authed_api*` / [`ApiCallError`]).
//!
//! This is the crate-level HTTP exit for authenticated self-path calls:
//! consumed by sync engines, bootstrap, MLS admission, and UI views.

use crate::api_error::{is_auth_expired_error, is_terminal_session_grant_error};
use crate::transport::TransportClient;

#[derive(Clone)]
pub(crate) struct AuthoringSessionFence {
    session_epoch: u64,
    pub(crate) signer: std::sync::Arc<crate::event_signer::InksonEventSigner>,
    scope: Option<crate::secure_key_store::ActiveDeviceSeedScope>,
}

impl AuthoringSessionFence {
    pub(crate) fn same_session_identity(&self, other: &Self) -> bool {
        self.session_epoch == other.session_epoch
            && self.scope == other.scope
            && std::sync::Arc::ptr_eq(&self.signer, &other.signer)
    }

    pub(crate) fn belongs_to_account(&self, account: &arkret_sdk::AccountId) -> bool {
        self.scope.as_ref().is_some_and(|scope| {
            &scope.authority == account && self.signer.device_id() == Some(scope.device_id.as_str())
        })
    }

    pub(crate) fn capture() -> anyhow::Result<Self> {
        Ok(Self {
            session_epoch: crate::identity::device_directory::session_cache_epoch(),
            signer: crate::event_signer::active_signer()
                .ok_or_else(|| anyhow::anyhow!("active authoring signer is required"))?,
            scope: crate::secure_key_store::active_device_seed_scope(),
        })
    }

    pub(crate) fn check(&self) -> anyhow::Result<()> {
        self.check_session_identity()
    }

    /// UI cleanup may finish after authority evidence is refreshed, but it
    /// must still belong to the same account, device and signer instance.
    pub(crate) fn check_session_identity(&self) -> anyhow::Result<()> {
        let active = crate::event_signer::active_signer();
        anyhow::ensure!(
            self.session_epoch == crate::identity::device_directory::session_cache_epoch()
                && self.scope == crate::secure_key_store::active_device_seed_scope()
                && active
                    .as_ref()
                    .is_some_and(|signer| std::sync::Arc::ptr_eq(signer, &self.signer)),
            "frozen operation belongs to a replaced account session or signer"
        );
        Ok(())
    }
}

/// Create an authenticated API client from a base URL and optional session credential.
pub fn authed_api(base_url: &str, session_credential: String) -> anyhow::Result<TransportClient> {
    authed_api_with_sync(base_url, session_credential, None)
}

fn session_transport(
    session: crate::identity::session_refresh::AuthenticatedSession,
    cursor: Option<String>,
) -> TransportClient {
    let mut context = crate::transport::RequestContext::new(session.grant.session_grant.as_str());
    context.dpop = Some(session.holder);
    if let Some(cursor) = cursor {
        context = context.with_cursor(cursor);
    }
    TransportClient::from_http(session.client, context)
}

// Recovery reads can straddle a rotation in another tab. Use the very
// transport whose returned grant was checked, without a second provider lookup.
pub(crate) async fn recovery_read_transport(
    base: &str,
    holder: &(crate::secure_key_store::ActiveDeviceSeedScope, u64),
    refresh: bool,
) -> Result<TransportClient, ApiCallError> {
    use crate::identity::session_refresh;
    use crate::secure_key_store::active_device_seed_scope_snapshot;

    let changed = || ApiCallError::Unavailable(anyhow::anyhow!("recovery holder changed"));
    ensure_self_path_auth_material_ready().await?;
    if active_device_seed_scope_snapshot().as_ref() != Some(holder) {
        return Err(changed());
    }
    let session = if refresh {
        session_refresh::refresh_authenticated_session_after_unauthorized(base).await
    } else {
        session_refresh::provide_authenticated_session(base).await
    };
    if active_device_seed_scope_snapshot().as_ref() != Some(holder) {
        return Err(changed());
    }
    let session = session.map_err(|error| {
        if refresh && crate::api_error::is_terminal_session_grant_refresh_error(&error) {
            ApiCallError::AuthExpired(error)
        } else {
            provider_error(error)
        }
    })?;
    if !session_refresh::grant_matches_station(&session.grant, base)
        || !recovery_holder_matches(
            &holder.0,
            &session.grant.account_id,
            &session.grant.device_id,
        )
    {
        return Err(changed());
    }
    Ok(session_transport(session, None))
}

pub(crate) fn recovery_holder_matches(
    holder: &crate::secure_key_store::ActiveDeviceSeedScope,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> bool {
    holder.authority == *account && holder.device_id == *device
}

/// Create an authenticated API client through the async session provider.
///
/// View tasks that are already async must use this entry instead of relying on
/// the opportunistic in-memory transport cache. The provider initializes or
/// refreshes the shared SDK client before returning it.
pub async fn authed_api_ready(
    base_url: &str,
    session_credential: String,
) -> anyhow::Result<TransportClient> {
    if session_credential.trim().is_empty() {
        anyhow::bail!("missing authenticated session");
    }
    #[cfg(target_arch = "wasm32")]
    crate::secure_key_store::ensure_wasm_secure_key_store_ready("inkson")
        .await
        .map(|_| ())
        .map_err(|error| {
            anyhow::anyhow!("secure key store is not ready for authenticated request: {error}")
        })?;
    let session = crate::identity::session_refresh::provide_authenticated_session(base_url).await?;
    Ok(session_transport(session, None))
}

/// Create an authenticated API client that also forwards the latest sync token
/// for read-your-writes consistency on subsequent reads.
///
/// ②(A+②): `session_credential` is the `ak.session.grant` JWT.
/// The client also binds the grant-binding (DPoP) key so every `/_arkret/self/*`
/// request carries a per-request `DPoP` proof bound to the grant
/// (api-conventions.md §3.3). This is the centralized self-path credential
/// builder used across views.
pub fn authed_api_with_sync(
    base_url: &str,
    session_credential: String,
    wait_for_sync_token: Option<String>,
) -> anyhow::Result<TransportClient> {
    authenticated_transport(base_url, session_credential, wait_for_sync_token)
}

fn provider_error(error: anyhow::Error) -> ApiCallError {
    if matches!(
        error.downcast_ref::<garth::Error>(),
        Some(garth::Error::SessionRefreshProofRejected(_))
    ) || is_terminal_session_grant_error(&error)
    {
        ApiCallError::AuthExpired(error)
    } else {
        ApiCallError::Unavailable(error)
    }
}

async fn ensure_self_path_auth_material_ready() -> Result<(), ApiCallError> {
    #[cfg(target_arch = "wasm32")]
    {
        crate::secure_key_store::ensure_wasm_secure_key_store_ready("inkson")
            .await
            .map(|_| ())
            .map_err(|error| {
                ApiCallError::Unavailable(anyhow::anyhow!(
                    "secure key store is not ready for authenticated self request: {error}"
                ))
            })?;
    }
    Ok(())
}

/// Reason a view-side API call failed. Roughly mirrors `connect()`'s
/// three-way error split:
///
/// * `Unavailable` — `TransportClient::new` rejected the base URL (bad scheme, parse error, etc.).
///   The session is intact; the user should fix the server URL.
/// * `AuthExpired` — the server returned a terminal session-grant code. The app-wide invalidator
///   has already cleared the session; callers should stop the current flow.
/// * `Failed` — every other error. Caller surfaces to status / last_error so the user sees a
///   retriable reason without losing the session.
#[derive(Debug)]
pub enum ApiCallError {
    Unavailable(anyhow::Error),
    AuthExpired(anyhow::Error),
    Failed(anyhow::Error),
}

impl ApiCallError {
    /// `true` when the error carries an explicit session-death signal
    /// from the server; the caller should wipe its session bundle.
    pub fn is_auth_expired(&self) -> bool {
        matches!(self, Self::AuthExpired(_))
    }

    /// The underlying error, regardless of classification, so callers can run
    /// wire-code predicates (e.g. [`crate::api_error::is_device_not_authorized_error`])
    /// against it.
    pub fn inner(&self) -> &anyhow::Error {
        match self {
            Self::Unavailable(err) | Self::AuthExpired(err) | Self::Failed(err) => err,
        }
    }

    pub fn into_inner(self) -> anyhow::Error {
        match self {
            Self::Unavailable(err) | Self::AuthExpired(err) | Self::Failed(err) => err,
        }
    }

    /// User-facing rendering for `status` / `last_error` signals:
    /// plain-language localized copy that never carries the raw server
    /// envelope or `(diagnostic: …)` payload. Use [`Self::display_diagnostic`]
    /// for logs and developer surfaces.
    pub fn display(&self) -> String {
        match self {
            Self::Unavailable(err) if crate::api_error::is_response_format_error(err) => {
                crate::api_error::display_user_facing(err)
            }
            Self::Unavailable(_) => {
                crate::api_error::localized_error_copy("error.server_unavailable")
            }
            Self::AuthExpired(_) => crate::api_error::localized_error_copy("error.session_expired"),
            Self::Failed(err) => crate::api_error::display_user_facing(err),
        }
    }

    /// Full diagnostic rendering for logs / developer surfaces: the raw
    /// error plus the server's `reason_detail` when one was returned.
    pub fn display_diagnostic(&self) -> String {
        match self {
            Self::Unavailable(err) => format!(
                "API unavailable: {}",
                crate::api_error::display_with_reason_detail(err)
            ),
            Self::AuthExpired(err) => format!(
                "Session expired: {}",
                crate::api_error::display_with_reason_detail(err)
            ),
            Self::Failed(err) => crate::api_error::display_with_reason_detail(err),
        }
    }
}

/// Build an authenticated [`TransportClient`] and pass it to the closure,
/// folding `TransportClient::new` errors + auth-expired errors + generic
/// API errors into a single [`ApiCallError`] so call sites can write:
///
/// ```ignore
/// match with_authed_api(&base, token, |api| async move {
///     api.list_key_backups().await
/// }).await {
///     Ok(value) => status.set(format!("{value}")),
///     Err(e) if e.is_auth_expired() => { /* stop current flow; invalidator owns cleanup */ }
///     Err(e) => last_error.set(Some(e.display())),
/// }
/// ```
///
/// instead of the three-deep nested `match`. Doesn't perform side
/// side effects of its own except terminal session invalidation through
/// `crate::runtime::session`, because lower-level helpers cannot own app signals.
pub async fn with_authed_api<F, Fut, T>(
    base_url: &str,
    session_credential: String,
    f: F,
) -> Result<T, ApiCallError>
where
    F: FnOnce(TransportClient) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    if session_credential.trim().is_empty() {
        return Err(ApiCallError::AuthExpired(anyhow::anyhow!(
            "missing authenticated session"
        )));
    }
    ensure_self_path_auth_material_ready().await?;
    let session = crate::identity::session_refresh::provide_authenticated_session(base_url)
        .await
        .map_err(|error| {
            tracing::warn!(
                target: "session_boot",
                server_url = %base_url,
                %error,
                "authenticated transport initialization failed"
            );
            provider_error(error)
        })?;
    let api = session_transport(session, None);
    match f(api).await {
        Ok(value) => Ok(value),
        Err(err) => Err(classify_api_call_error(err).await),
    }
}

/// Same as [`with_authed_api`] but also forwards a sync-cursor token to
/// the resulting `TransportClient` so any subsequent read is fenced behind
/// the latest write (read-your-writes consistency). Pass the result of
/// an explicitly returned write barrier as `wait_for_sync_token`.
pub async fn with_authed_api_with_sync<F, Fut, T>(
    base_url: &str,
    session_credential: String,
    wait_for_sync_token: Option<String>,
    f: F,
) -> Result<T, ApiCallError>
where
    F: FnOnce(TransportClient) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    if session_credential.trim().is_empty() {
        return Err(ApiCallError::AuthExpired(anyhow::anyhow!(
            "missing authenticated session"
        )));
    }
    ensure_self_path_auth_material_ready().await?;
    let session = crate::identity::session_refresh::provide_authenticated_session(base_url)
        .await
        .map_err(provider_error)?;
    let api = session_transport(session, wait_for_sync_token);
    match f(api).await {
        Ok(value) => Ok(value),
        Err(err) => Err(classify_api_call_error(err).await),
    }
}

/// Same three-way auth/refresh/classification contract as [`with_authed_api`],
/// but hands the closure the shared SDK `http-client::Client` instead of the
/// inkson [`TransportClient`] facade. This is the TransportClient-free transport exit that
/// migrated call sites use: they call the SDK endpoint method directly on the
/// client (`|http| async move { http.some_endpoint(&body).await.map_err(...) }`),
/// keeping the session-refresh + terminal-session-death handling identical to
/// the facade path while dropping the per-domain facade method.
pub async fn with_authed_sdk_client<F, Fut, T>(
    base_url: &str,
    session_credential: String,
    f: F,
) -> Result<T, ApiCallError>
where
    F: FnOnce(arkret_sdk::http_client::Client) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    if session_credential.trim().is_empty() {
        return Err(ApiCallError::AuthExpired(anyhow::anyhow!(
            "missing authenticated session"
        )));
    }
    ensure_self_path_auth_material_ready().await?;
    let http = crate::identity::session_refresh::provide_authenticated_sdk_client(base_url)
        .await
        .map_err(provider_error)?;
    match f(http).await {
        Ok(value) => Ok(value),
        Err(err) => Err(classify_api_call_error(err).await),
    }
}

/// Session-gated Directory exit backed by an explicit, independently verified
/// Directory route. The separate Principal grant is refreshed as a local
/// liveness prerequisite and is never attached to the public Directory client.
pub async fn with_directory_sdk_client<F, Fut, T>(
    principal_base_url: &str,
    directory_candidate_base_url: &str,
    session_credential: String,
    f: F,
) -> Result<T, ApiCallError>
where
    F: FnOnce(arkret_sdk::http_client::Client) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    if session_credential.trim().is_empty() {
        return Err(ApiCallError::AuthExpired(anyhow::anyhow!(
            "missing authenticated session"
        )));
    }
    ensure_self_path_auth_material_ready().await?;
    crate::identity::session_refresh::provide_authenticated_sdk_client(principal_base_url)
        .await
        .map_err(provider_error)?;
    let directory =
        crate::transport::directory::verified_directory_client(directory_candidate_base_url)
            .await
            .map_err(ApiCallError::Unavailable)?;
    f(directory).await.map_err(ApiCallError::Failed)
}

/// Authenticated domain endpoint-client exit. New account/directory call
/// sites use this typed boundary; remaining domains migrate here before the
/// `TransportClient` facade is deleted.
pub async fn with_endpoint_clients<F, Fut, T>(
    base_url: &str,
    session_credential: String,
    cursor: Option<String>,
    f: F,
) -> Result<T, ApiCallError>
where
    F: FnOnce(crate::transport::EndpointClients) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    if session_credential.trim().is_empty() {
        return Err(ApiCallError::AuthExpired(anyhow::anyhow!(
            "missing authenticated session"
        )));
    }
    ensure_self_path_auth_material_ready().await?;
    let session = crate::identity::session_refresh::provide_authenticated_session(base_url)
        .await
        .map_err(provider_error)?;
    let transport = session_transport(session, cursor);
    match f(crate::transport::EndpointClients::new(transport)).await {
        Ok(value) => Ok(value),
        Err(err) => Err(classify_api_call_error(err).await),
    }
}

/// Same auth/refresh/classification contract as [`with_authed_api`], but hands
/// the closure a [`crate::event_submit::EventSubmitter`] built from the shared
/// SDK http-client. This is the TransportClient-free durable/ephemeral event
/// submission exit; migrated call sites call `sub.submit_sdk_event(&event)`
/// etc. directly.
pub async fn with_event_submitter<F, Fut, T>(
    base_url: &str,
    session_credential: String,
    f: F,
) -> Result<T, ApiCallError>
where
    F: FnOnce(crate::event_submit::EventSubmitter) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    with_authed_sdk_client(base_url, session_credential, |http| async move {
        f(crate::app::runtime_adapter::event_submitter(http)).await
    })
    .await
}

fn authenticated_transport(
    base_url: &str,
    session_credential: String,
    cursor: Option<String>,
) -> anyhow::Result<crate::transport::TransportClient> {
    if session_credential.trim().is_empty() {
        anyhow::bail!("missing authenticated session");
    }
    let http = crate::identity::session_refresh::cached_authenticated_sdk_client(base_url)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "authenticated session transport is not initialized; use an async provider-aware API path"
            )
        })?;
    let mut context = crate::transport::RequestContext::new("");
    if let Some(cursor) = cursor {
        context = context.with_cursor(cursor);
    }
    Ok(crate::transport::TransportClient::from_http(http, context))
}

fn reqwest_read_transient(error: &reqwest::Error) -> bool {
    if error.is_timeout() {
        return true;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        error.is_connect()
    }
    #[cfg(target_arch = "wasm32")]
    {
        // Fetch promise rejection is typed as Request; Builder, Decode and
        // Status failures remain permanent rather than becoming transport retries.
        error.is_request()
    }
}

pub(crate) fn read_retry_hint(error: &anyhow::Error) -> Option<Option<std::time::Duration>> {
    if let Some((status, problem)) = crate::api_error::api_error_status_and_envelope(error) {
        if (status == reqwest::StatusCode::TOO_MANY_REQUESTS && problem.code() == "rate_limited")
            || (status == reqwest::StatusCode::SERVICE_UNAVAILABLE
                && problem.code() == "temporarily_unavailable")
        {
            use arkret_sdk::http_client::RetryHint;
            return match crate::api_error::retry_hint(error) {
                RetryHint::Absent => Some(None),
                RetryHint::FloorMs(ms) => Some(Some(std::time::Duration::from_millis(ms))),
                RetryHint::MalformedOrOverflow => None,
            };
        }
        return None;
    }
    error
        .chain()
        .any(|cause| {
            matches!(
                cause.downcast_ref::<arkret_sdk::http_client::Error>(),
                Some(arkret_sdk::http_client::Error::Http(_))
            ) || matches!(
                cause.downcast_ref::<arkret_sdk::Error>(),
                Some(arkret_sdk::Error::Http(_))
            ) || cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest_read_transient)
        })
        .then_some(None)
}

pub(crate) async fn classify_api_call_error(err: anyhow::Error) -> ApiCallError {
    if is_terminal_session_grant_error(&err) || is_auth_expired_error(&err) {
        ApiCallError::AuthExpired(err)
    } else {
        ApiCallError::Failed(err)
    }
}
