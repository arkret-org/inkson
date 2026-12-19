//! Background account subscribe sync loop.
//!
//! Background engine that keeps the local store + UI signals continuously
//! aligned with `/_arkret/self/account/subscribe` instead of refreshing only on
//! app boot, the Refresh button, or a server switch.
//!
//! Each validated frame commits its payload, baseline progress, demand filter,
//! and cursor atomically before product work or transport checkpointing.
//! Realm summaries arrive in explicit pages; detail is requested only for the
//! selected Realm. Partial pages never imply removal of unseen Realms.
//! Session and request coordinates fence late responses across navigation.
//! //! When an iteration hits `is_auth_expired_error`, the engine calls the
//! app-wide single-flight refresher and either continues with the refreshed
//! token, backs off on retryable restore failures, or exits after terminal
//! invalidation. This keeps refresh policy in one place without turning
//! auth failures into a spawn/exit/render loop.
//!
//! Garth owns the shared protocol types used by the synchronization loop.
//! `InksonAccountCommitter` atomically persists the typed raw step and cursor;
//! `InksonAccountPostCommit` retains product-only invite, MLS, call and
//! to-device work after that durability boundary.

#[cfg(test)]
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::Duration;

use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountFilter, AccountSubscribeBatch, AccountSubscribeDeviceListChanges, AccountSubscribeFrame,
    AccountSubscribeFrameKind, AccountSubscribeParameters,
};
use arkret_sdk::EventPayloadExt as _;
use arkret_wire::AccountDataKey;
use garth::subscription::{AccountBatchProjector, AccountSubscription, SubscriptionControl};
#[cfg(test)]
use garth::{ClientEvent, ClientProjector};
use garth::{RealmProjectionFrame, reconcile_realm_projection};
use serde::Serialize;
use serde_json::Value;

use crate::api_error::{is_auth_expired_error, is_terminal_session_grant_error};
use crate::models::AccountSyncStep;
use crate::runtime::projection::{ClientProjectionEvent, ProjectionSink, SyncStatusEvent};
use crate::state::{LocalStateStore, RawOperationRecord, RecipientJournalError};
use crate::sync_parse::{
    accepted_human_event_signing_device, collect_member_identity_proof_devices_from_value,
    realm_projection_is_durable, sync_realm_timeline_events,
};
use crate::transport::TransportClient;

/// Connection-status label surfaced to the app shell's status signal.
/// A pure sync-layer concept (no UI state, no rendering); the app views
/// consume it via the `crate::views::ConnectionState` re-export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Offline,
    Loading,
    Online,
    Reconnecting,
    Empty,
    Error,
}

impl ConnectionState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Offline => "Offline",
            Self::Loading => "Loading",
            Self::Online => "Online",
            Self::Reconnecting => "Reconnecting",
            Self::Empty => "Empty",
            Self::Error => "Error",
        }
    }
}

const TO_DEVICE_PAGE_LIMIT: u32 = 1000;
const MAX_TO_DEVICE_BACKFILL_PAGES: usize = 32;

/// Session snapshot plus the remaining app adapters needed while response
/// application migrates fully behind runtime traits. UI outputs are emitted
/// exclusively through `projection_sink`.
#[derive(Clone)]
pub struct SyncEngineContext {
    pub token: crate::runtime::input::ValueReader<String>,
    pub state_store: crate::runtime::input::StateStoreHandle,
    pub account: crate::config::ActiveAccountContext,
    pub principal_id: arkret_sdk::DidCoreId,
    /// `encryption-and-audit.md` §5.6 — the local device id, needed by the idle
    /// self-update driver to load the device snapshot secret and build the
    /// background `self_update_commit`. Sourced from the active profile config
    /// (same value the chat / realm-admin send paths use).
    pub device_id: String,
    /// Writable app-level device id. A sync response that revokes this local
    /// device rotates the live value before session invalidation persists the
    /// login form state, so the revoked id cannot be resurrected on re-login.
    pub live_device_id: crate::runtime::input::ValueCell<String>,
    pub selected_realm_id: crate::runtime::input::ValueReader<String>,
    /// The session's optional WebSocket. A live rail supplies the account
    /// channel; otherwise this engine stays on the canonical NDJSON binding.
    pub websocket_rail: crate::transport::websocket_rail::WebSocketRail,
    /// Monotonic UI projection revision for Realm-backed views. Account-sync
    /// ingestion bumps this even when cursor checkpointing is deliberately
    /// deferred by unacknowledged to-device key material.
    pub realm_live_epoch: crate::runtime::input::ValueCell<u64>,
    /// Session-scoped DID resolution cache handle, provided by `app.rs` via
    /// `use_context_provider`. Exact DID proof prefetches use this cache;
    /// lifecycle reset remains responsible for clearing it. Realm projections
    /// carrying only a principal core never select or invalidate an authority
    /// instance through this handle.
    pub session: crate::runtime::session::SessionCoordinator,
    pub client_runtime: crate::client_core::InksonClientRuntime,
    pub effect: crate::runtime::effects::EffectHandle,
    pub projection_sink: crate::runtime::projection::ProjectionRouter,
}

#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AccountClientEventReport {
    account_updates: usize,
    committed_events: usize,
    realm_projections: usize,
    realm_snapshots: usize,
    realm_invalidations: usize,
    decoded_messages: usize,
    decoded_events: usize,
    committed_event_kinds: Vec<String>,
    to_device: usize,
    mls_welcomes: usize,
    notifications: usize,
    unavailable_realm_ids: Vec<String>,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct AccountClientEventProjector {
    report: RefCell<AccountClientEventReport>,
}

#[cfg(test)]
impl AccountClientEventProjector {
    fn report(&self) -> AccountClientEventReport {
        self.report.borrow().clone()
    }

    fn record(&self, event: ClientEvent) {
        let mut report = self.report.borrow_mut();
        match event {
            ClientEvent::AccountUpdates(updates) => {
                report.account_updates += 1;
                report.unavailable_realm_ids.extend(
                    updates
                        .unavailable_realms
                        .into_iter()
                        .map(|realm_id| realm_id.to_string()),
                );
            }
            ClientEvent::Committed(delta) => {
                report.committed_events += 1;
                if let Some(event) = delta.event() {
                    report
                        .committed_event_kinds
                        .push(event.kind.as_str().to_owned());
                }
            }
            ClientEvent::Message(_) => {
                report.decoded_messages += 1;
            }
            ClientEvent::Event(_) => {
                report.decoded_events += 1;
            }
            ClientEvent::RealmProjection { .. } => {
                report.realm_projections += 1;
            }
            ClientEvent::RealmSnapshot(_) => {
                report.realm_snapshots += 1;
            }
            ClientEvent::RealmInvalidated { .. } => {
                report.realm_invalidations += 1;
            }
            ClientEvent::Notification(_) => {
                report.notifications += 1;
            }
            ClientEvent::ToDevice(_) => {
                report.to_device += 1;
            }
            ClientEvent::MlsWelcome(_) => {
                report.mls_welcomes += 1;
            }
        }
    }
}

#[cfg(test)]
impl ClientProjector for AccountClientEventProjector {
    async fn project(&self, batch: Vec<ClientEvent>) -> garth::Result<()> {
        {
            for event in batch {
                self.record(event);
            }
            Ok(())
        }
    }
}

/// Session transport factory for the account subscription.
///
/// The subscription driver is handed a ready transport per connection attempt,
/// so credential refresh is expressed by producing a new one rather than by
/// mutating a long-lived client.
struct AccountTransportProvider {
    ctx: SyncEngineContext,
    generation: crate::runtime::input::ValueReader<u64>,
    start_generation: u64,
    session_generation: u64,
}

impl AccountTransportProvider {
    /// The account aggregate demand this session currently wants.
    ///
    /// `after` is owned by [`AccountSubscription`], which loads it from the
    /// durable cursor store and advances it only after the projector committed.
    fn account_request(&self) -> AccountSubscribeParameters {
        let filter = selected_account_filter(&self.ctx);
        let replace_filter = self.ctx.state_store.read(|store| {
            store
                .should_replace_sync_demand_filter(&filter)
                .then_some(true)
        });
        AccountSubscribeParameters {
            after: None,
            catchup: Some(true),
            filter: Some(filter),
            realm_list_parameters: self
                .ctx
                .state_store
                .read(|store| store.sync_requested_realm_list_after())
                .map(|after| {
                    arkret_models_collaboration::sync_frames::account_subscribe::RealmListParameters {
                        after: Some(after),
                        limit: Some(20),
                    }
                }),
            replace_filter,
            include_authority_signatures: None,
        }
    }

    /// The canonical account binding for this attempt.
    ///
    /// A live WebSocket rail supplies the account channel; otherwise this stays
    /// on the canonical NDJSON binding. The choice is made per connection
    /// attempt rather than per session, and the cursor semantics are identical
    /// on either transport, so the resume point survives a switch.
    async fn provide(
        &self,
    ) -> garth::Result<
        crate::transport::websocket_rail::StreamRail<crate::client_core::InksonAccountTransport>,
    > {
        let session_generation = self.ctx.session.generation();
        let http = crate::identity::session_refresh::provide_own_station_sdk_client(
            self.ctx.account.server_url.as_str(),
        )
        .await
        .map_err(|error| {
            self.invalidate_terminal_refresh(session_generation, &error);
            crate::runtime_helpers::stream_error(error)
        })?;
        let selected_realm_id = self.ctx.selected_realm_id.get();
        if let Ok(realm_id) = arkret_sdk::RealmId::new(selected_realm_id.clone())
            && !self
                .ctx
                .state_store
                .read(|store| store.current_product_view_ready(&selected_realm_id))
            && let Err(error) = http
                .realm_state_snapshot_head(&arkret_sdk::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                })
                .await
        {
            // A new invite may be selected before membership is committed.
            // Keep the Account rail available, then retry on its next attempt.
            tracing::debug!(%realm_id, %error, "selected Realm snapshot head is not ready");
        }
        if self.ctx.session.generation() != session_generation || !self.is_active() {
            return Err(garth::Error::Protocol(
                "session changed while preparing account transport".to_owned(),
            ));
        }
        let transport = crate::transport::websocket_rail::StreamRail::select(
            &self.ctx.websocket_rail,
            crate::client_core::InksonAccountTransport::new(http),
        );
        Ok(transport)
    }

    async fn recover_unauthorized(&self) -> garth::Result<bool> {
        self.recover_unauthorized_with_refresh(|| async {
            crate::identity::session_refresh::refresh_authenticated_session_after_unauthorized(
                self.ctx.account.server_url.as_str(),
            )
            .await
            .map(|_| ())
        })
        .await
    }

    async fn recover_unauthorized_with_refresh<F, Fut>(&self, refresh: F) -> garth::Result<bool>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>>,
    {
        // The global provider reads the active secure account. Fence before
        // invoking it: a late 401 must not rotate a replacement holder's grant.
        if !self.is_active() || !self.owns_active_device_scope() {
            return Ok(false);
        }
        let result = refresh().await;
        if !self.is_active() || !self.owns_active_device_scope() {
            return Ok(false);
        }
        match result {
            Ok(_) => Ok(true),
            Err(error) if self.invalidate_terminal_refresh(self.session_generation, &error) => {
                Ok(false)
            }
            Err(error) => Err(garth::Error::Http(error.to_string())),
        }
    }

    fn owns_active_device_scope(&self) -> bool {
        crate::secure_key_store::active_device_seed_scope().is_some_and(|scope| {
            scope.authority == self.ctx.account.authority
                && scope.device_id == self.ctx.account.device_id
                && scope.device_id.as_str() == self.ctx.device_id
        })
    }

    fn invalidate_terminal_refresh(&self, session_generation: u64, error: &anyhow::Error) -> bool {
        if self.ctx.session.generation() != session_generation
            || !self.is_active()
            || !crate::api_error::is_terminal_session_grant_refresh_error(error)
        {
            return false;
        }
        self.ctx
            .session
            .invalidate_if_generation(session_generation, error.to_string())
    }

    fn is_active(&self) -> bool {
        !self.ctx.effect.is_cancelled()
            && self.ctx.session.generation() == self.session_generation
            && self.generation.get() == self.start_generation
            && !self.ctx.token.get().trim().is_empty()
    }
}

/// Durable fold of one delivered account-subscribe batch.
///
/// [`AccountSubscription`] passes the next Account checkpoint to this lane;
/// the final frame writes that checkpoint with its product state in one local
/// transaction before the resume point moves.
/// The frame is projected whole rather than through a lossy event fan-out: the
/// account aggregate carries typed Realm entries, holder-private to-device
/// deliveries and Station-CAS Account Data that inkson's product projections
/// read directly.
struct InksonAccountProjector {
    private_subscription: std::sync::Arc<()>,
    read_cursor_baseline: std::sync::atomic::AtomicBool,
    blocklist_catchup: crate::state::BlocklistCatchup,
    ctx: SyncEngineContext,
    generation: crate::runtime::input::ValueReader<u64>,
    start_generation: u64,
    session_generation: u64,
    /// The demand this run subscribed with. A navigation that changes it ends
    /// the run so the next attempt resubscribes with the current demand.
    request_filter: Option<AccountFilter>,
    selected_detail_invalidation_revision: u64,
    control: SubscriptionControl,
    current_index: tokio::sync::Mutex<Option<crate::state::CurrentIndex>>,
    station_cas_projection: std::sync::Arc<tokio::sync::Mutex<garth::StationCasProjection>>,
    pending_device_pull: std::sync::Arc<std::sync::atomic::AtomicBool>,
    removal_schedule: std::sync::Mutex<RemovalSchedule>,
    recovery_history:
        tokio::sync::Mutex<Option<(u64, crate::realm_events_engine::AccountRecoveryHistory)>>,
    transport:
        crate::transport::websocket_rail::StreamRail<crate::client_core::InksonAccountTransport>,
}

/// A native host for bounded account-aggregate synchronization. It uses the
/// same authenticated account boundary, projector, cursor adapter and driver
/// as the application. Keeping the host alive owns its account attempt;
/// dropping it returns privacy Signal freshness to unknown.
#[cfg(not(target_arch = "wasm32"))]
pub struct NativeAccountHost {
    http: arkret_sdk::http_client::Client,
    projector: InksonAccountProjector,
    store: std::sync::Arc<std::sync::Mutex<LocalStateStore>>,
    request: AccountSubscribeParameters,
}

#[cfg(not(target_arch = "wasm32"))]
impl NativeAccountHost {
    pub(crate) fn call_http_client(&self) -> arkret_sdk::http_client::Client {
        self.http.clone()
    }
    pub(crate) fn active_account_context(&self) -> crate::config::ActiveAccountContext {
        self.projector.ctx.account.clone()
    }

    /// Same production producer and nonce persistence as the app call flow.
    pub async fn send_call_invitation(
        &self,
        holder: arkret_sdk::AccountId,
        scope: arkret_sdk::ScopeRef,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
    ) -> anyhow::Result<arkret_sdk::CallInvitationSendResponseBody> {
        let request = self
            .prepare_call_invitation(holder, scope, material, payload)
            .await?;
        Ok(self.http.call_invitation_send(&request).await?)
    }

    /// Freeze a production envelope with the ordinary current source cut and
    /// durable nonce reservation; no receiver admission is cached here.
    pub async fn prepare_call_invitation(
        &self,
        holder: arkret_sdk::AccountId,
        scope: arkret_sdk::ScopeRef,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
    ) -> anyhow::Result<arkret_sdk::CallInvitationSendRequestBody> {
        crate::event_submit::EventSubmitter::new(self.http.clone())
            .prepare_call_invitation(
                scope,
                &self.projector.ctx.account.authority,
                &self.projector.ctx.account.device_id,
                holder,
                material,
                payload,
                &self.state_store_handle(),
            )
            .await
    }

    /// Freeze a production envelope with the ordinary current source cut and
    /// durable nonce reservation; no receiver admission is cached here.
    pub async fn prepare_signal_envelope(
        &self,
        scope: arkret_sdk::ScopeRef,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
    ) -> anyhow::Result<arkret_wire::SignalEnvelope> {
        crate::event_submit::EventSubmitter::new(self.http.clone())
            .prepare_signal_envelope(
                scope,
                &self.projector.ctx.account.authority,
                &self.projector.ctx.account.device_id,
                material,
                payload,
                &self.state_store_handle(),
            )
            .await
    }

    /// Refresh this host's active endpoint through the ordinary signed keys
    /// directory before rebuilding author-bound private projections.
    pub async fn refresh_authoring_authority(&self) -> anyhow::Result<()> {
        refresh_local_device_authoring_authority(&self.http, &self.projector.ctx).await
    }

    pub async fn new(
        http: arkret_sdk::http_client::Client,
        authority: arkret_sdk::AccountId,
        device_id: arkret_sdk::DeviceId,
        store: LocalStateStore,
    ) -> anyhow::Result<Self> {
        Self::new_with_selected_realm(http, authority, device_id, store, String::new()).await
    }

    /// Open the normal Account rail with a selected Realm detail demand, so
    /// its signed current baseline is installed by the production projector.
    pub async fn new_for_realm(
        http: arkret_sdk::http_client::Client,
        authority: arkret_sdk::AccountId,
        device_id: arkret_sdk::DeviceId,
        store: LocalStateStore,
        realm_id: arkret_sdk::RealmId,
    ) -> anyhow::Result<Self> {
        // Issue the registered signed head for this Account before its first
        // bounded detail request. The Account projector independently verifies
        // the resulting window basis; this response is never installed here.
        http.realm_state_snapshot_head(&arkret_sdk::StreamRef::Realm {
            realm_id: realm_id.clone(),
        })
        .await?;
        Self::new_with_selected_realm(http, authority, device_id, store, realm_id.to_string()).await
    }

    async fn new_with_selected_realm(
        http: arkret_sdk::http_client::Client,
        authority: arkret_sdk::AccountId,
        device_id: arkret_sdk::DeviceId,
        mut store: LocalStateStore,
        selected_realm_id: String,
    ) -> anyhow::Result<Self> {
        use crate::runtime::input::{StateStoreHandle, ValueCell, ValueReader};
        if let Some(own) = http.own_station_result_client()? {
            anyhow::ensure!(
                own.session()?.account_id() == &authority,
                "native Account host transport belongs to another Account"
            );
        }
        fn cell<T: Clone + 'static>(value: T) -> ValueCell<T> {
            let value = std::rc::Rc::new(std::cell::RefCell::new(value));
            let read = value.clone();
            let write = value.clone();
            ValueCell::new(
                move || read.borrow().clone(),
                move |next| *write.borrow_mut() = next,
                move |update| update(&mut value.borrow_mut()),
            )
        }
        let account = crate::transport::account::resolve_active_account_context(
            &http,
            "native-account-host".into(),
            authority.clone(),
            device_id.clone(),
            http.base_url().clone(),
        )
        .await?;
        store.switch_active_account(&account)?;
        let blocklist_catchup = store.begin_blocklist_catchup();
        let store = std::sync::Arc::new(std::sync::Mutex::new(store));
        let adapter =
            crate::client_core::InksonLocalStateStoreAdapter::from_shared_store(store.clone());
        let client_runtime = crate::client_core::InksonClientRuntime::from_state_adapter(adapter);
        let read = store.clone();
        let write = store.clone();
        let handle = StateStoreHandle::new(
            move |read_fn| read_fn(&read.lock().unwrap_or_else(|error| error.into_inner())),
            move |write_fn| write_fn(&mut write.lock().unwrap_or_else(|error| error.into_inner())),
        );
        let effect = crate::runtime::effects::EffectRegistry::default().register(
            crate::runtime::effects::EffectKey {
                owner: crate::runtime::effects::EffectOwner::Account(
                    arkret_sdk::ActorId::account(authority.clone()).to_string(),
                ),
                name: "native-account-sync".into(),
                generation: 1,
            },
        );
        let ctx = SyncEngineContext {
            token: ValueReader::new(String::new),
            state_store: handle,
            principal_id: authority.principal_id.clone(),
            account,
            device_id: device_id.to_string(),
            live_device_id: cell(device_id.to_string()),
            selected_realm_id: ValueReader::new(move || selected_realm_id.clone()),
            websocket_rail: crate::transport::websocket_rail::WebSocketRail::default(),
            realm_live_epoch: cell(0),
            session: crate::runtime::session::SessionCoordinator::new(|| {
                Box::pin(std::future::pending())
            }),
            client_runtime,
            effect,
            projection_sink: crate::runtime::projection::ProjectionRouter::default(),
        };
        let request = AccountSubscribeParameters {
            after: None,
            catchup: Some(true),
            filter: Some(selected_account_filter(&ctx)),
            realm_list_parameters: None,
            replace_filter: None,
            include_authority_signatures: None,
        };
        let selected_detail_invalidation_revision = ctx
            .state_store
            .read(|store| store.realm_detail_invalidation_revision(&ctx.selected_realm_id.get()));
        let projector = InksonAccountProjector {
            session_generation: ctx.session.generation(),
            blocklist_catchup,
            ctx,
            generation: ValueReader::new(|| 1),
            start_generation: 1,
            request_filter: request.filter.clone(),
            selected_detail_invalidation_revision,
            control: SubscriptionControl::default(),
            current_index: tokio::sync::Mutex::new(None),
            station_cas_projection: std::sync::Arc::new(tokio::sync::Mutex::new(
                garth::StationCasProjection::default(),
            )),
            pending_device_pull: Default::default(),
            removal_schedule: std::sync::Mutex::new(RemovalSchedule::default()),
            private_subscription: Default::default(),
            read_cursor_baseline: Default::default(),
            recovery_history: tokio::sync::Mutex::new(None),
            transport: crate::transport::websocket_rail::StreamRail::select(
                &crate::transport::websocket_rail::WebSocketRail::default(),
                crate::client_core::InksonAccountTransport::new(http.clone()),
            ),
        };
        Ok(Self {
            http,
            projector,
            store,
            request,
        })
    }

    pub fn state_store(&self) -> LocalStateStore {
        self.store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn state_store_handle(&self) -> crate::runtime::input::StateStoreHandle {
        self.projector.ctx.state_store.clone()
    }

    /// Read the same verified local candidates as the application search hook.
    /// The returned deadline bounds this read; a retained display also follows
    /// this host's current publication and session invalidations.
    pub async fn search_local_messages(
        &self,
        query: &str,
        realm_ids: &[String],
        limit: usize,
    ) -> anyhow::Result<(
        crate::models::IndexSearchView,
        Option<arkret_canonical::Timestamp>,
    )> {
        let account = &self.projector.ctx.account;
        let own = crate::identity::session_refresh::own_station_result_client_for_http(&self.http)
            .await?;
        let session = own.session()?;
        anyhow::ensure!(
            session.account_id() == &account.authority,
            "native search belongs to another Account"
        );
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        let grant = crate::identity::session_refresh::load_account_session_grant_with_secure_store(
            account,
            secure.as_ref(),
        )?;
        anyhow::ensure!(
            grant.account_id == account.authority && grant.grant_ref == *session.grant_ref(),
            "native search grant differs from its live SDK session"
        );
        let result = crate::views::global_search::search_native_index(
            self.state_store_handle(),
            &self.projector.ctx.account.authority,
            &self.projector.ctx.account.device_id,
            &grant,
            query,
            realm_ids,
            limit,
        )
        .await?;
        own.check_session()?;
        Ok(result)
    }

    /// Use the ordinary production Signal sender with this host's account
    /// attempt and durable privacy state; no UI context is required.
    pub async fn send_scope_signal(
        &self,
        scope: arkret_sdk::ScopeRef,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
    ) -> anyhow::Result<arkret_sdk::SignalSubmitResponseBody> {
        self.send_scope_signal_with_transport_observation(scope, material, payload)
            .await
            .map(|(outcome, _observation)| outcome)
    }

    /// The ordinary Native sender plus metadata from its actual Signal HTTP
    /// request. The observation contains no ciphertext or credentials.
    pub async fn send_scope_signal_with_transport_observation(
        &self,
        scope: arkret_sdk::ScopeRef,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
    ) -> anyhow::Result<(
        arkret_sdk::SignalSubmitResponseBody,
        arkret_sdk::http_client::SignalSendTransportObservation,
    )> {
        crate::event_submit::EventSubmitter::new(self.http.clone())
            .send_scope_signal_with_transport_observation(
                scope,
                &self.projector.ctx.account.authority,
                &self.projector.ctx.account.device_id,
                material,
                payload,
                &self.projector.ctx.state_store,
            )
            .await
    }

    /// Use the same retained-message, visibility and disclosure decision as
    /// the chat surface before invoking the ordinary encrypted Signal sender.
    pub async fn send_automatic_read_receipt(
        &self,
        realm: &str,
        strand: &str,
        latest_cursor: &str,
    ) -> anyhow::Result<Option<arkret_sdk::SignalSubmitResponseBody>> {
        self.send_automatic_read_receipt_using(
            &crate::event_submit::EventSubmitter::new(self.http.clone()),
            realm,
            strand,
            latest_cursor,
        )
        .await
    }

    pub(crate) async fn send_automatic_read_receipt_using(
        &self,
        submitter: &crate::event_submit::EventSubmitter,
        realm: &str,
        strand: &str,
        latest_cursor: &str,
    ) -> anyhow::Result<Option<arkret_sdk::SignalSubmitResponseBody>> {
        let account = &self.projector.ctx.account.authority;
        let device = &self.projector.ctx.account.device_id;
        let actor = arkret_sdk::ActorId::account(account.clone()).to_string();
        let plan = self.state_store_handle().read(|store| {
            let messages =
                crate::views::chat::model::chat_messages_from_local_state_for_realm_with_sidecar(
                    &store.load(),
                    realm,
                    Some(store),
                    Some((account, &actor, device)),
                );
            crate::views::chat::model::automatic_read_receipt_plan(
                store,
                &messages,
                realm,
                strand,
                latest_cursor,
            )
        });
        let Some(plan) = plan else {
            return Ok(None);
        };
        let Some(material) = plan.material else {
            return Ok(None);
        };
        submitter
            .send_scope_signal(
                plan.scope
                    .ok_or_else(|| anyhow::anyhow!("receipt scope is unavailable"))?,
                account,
                device,
                &material,
                &crate::signal::SignalPayload::ReadReceipt {
                    strand_id: arkret_sdk::StrandId::new(strand)?,
                    event_id: arkret_sdk::EventId::new(plan.event_id)?,
                },
                &self.state_store_handle(),
            )
            .await
            .map(Some)
    }

    /// Synchronize one validated and durably projected bounded window. The
    /// ordinary account driver owns resume / Station-CAS trace semantics.
    pub async fn catch_up(&self) -> garth::Result<()> {
        self.catch_up_with_request(self.request.clone()).await
    }

    async fn catch_up_with_request(
        &self,
        request: AccountSubscribeParameters,
    ) -> garth::Result<()> {
        self.catch_up_with_transport(request, &self.projector.transport)
            .await
    }

    /// Exercise the ordinary driver and projector with an independently
    /// controlled subscription rail; all own-Station reads retain this host's
    /// original session capability.
    #[cfg(feature = "spec-conformance")]
    pub async fn catch_up_with_conformance_transport<T: garth::AccountSubscribeTransport>(
        &self,
        transport: &T,
    ) -> garth::Result<()> {
        self.catch_up_with_transport(self.request.clone(), transport)
            .await
    }

    async fn catch_up_with_transport<T: garth::AccountSubscribeTransport>(
        &self,
        request: AccountSubscribeParameters,
        transport: &T,
    ) -> garth::Result<()> {
        struct OneWindow<'a> {
            projector: &'a InksonAccountProjector,
            control: SubscriptionControl,
        }
        impl AccountBatchProjector for OneWindow<'_> {
            async fn invalidate_sidecar_access(&self) -> garth::Result<()> {
                self.projector.invalidate_sidecar_access().await
            }

            async fn reset_baseline(&self) -> garth::Result<()> {
                self.projector.reset_baseline().await
            }

            async fn project(&self, batch: &AccountSubscribeBatch) -> garth::Result<()> {
                self.projector.project(batch).await
            }
            async fn project_and_checkpoint<C: garth::CursorStore>(
                &self,
                batch: &AccountSubscribeBatch,
                scope: garth::CursorScope,
                checkpoint: garth::AccountCursorCheckpoint,
                cursors: &C,
            ) -> garth::Result<()> {
                self.projector
                    .project_and_checkpoint(batch, scope, checkpoint, cursors)
                    .await?;
                self.control.cancel();
                Ok(())
            }
        }
        let subscription = AccountSubscription::new(
            self.projector.ctx.client_runtime.executor(),
            self.projector.ctx.client_runtime.cursors(),
        );
        let projector = OneWindow {
            projector: &self.projector,
            control: subscription.control(),
        };
        let result = subscription
            .run(
                transport,
                &projector,
                None,
                arkret_sdk::ActorId::account(self.projector.ctx.account.authority.clone()),
                self.projector.ctx.account.device_id.clone(),
                request,
            )
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(error) => {
                self.projector
                    .blocklist_catchup
                    .finish_checkpoint(Err(error), false, false)
            }
        }
    }

    /// Consume bounded production Account windows until the selected Realm's
    /// signed current index covers every authorized stream. A completed
    /// Account window alone is not evidence that Realm detail is complete.
    pub async fn catch_up_selected_realm_until_complete(
        &self,
        realm_id: &arkret_sdk::RealmId,
    ) -> garth::Result<()> {
        const MAX_WINDOWS: usize = 32;
        if self.projector.ctx.selected_realm_id.get() != realm_id.as_str() {
            return Err(garth::Error::Protocol(
                "selected Realm catch-up was requested for another Realm".to_owned(),
            ));
        }
        for window in 0..MAX_WINDOWS {
            // Bound a stalled rail as well as a sequence of incomplete but
            // durable windows; this is an operational catch-up limit, not a
            // Signal privacy or latency oracle.
            let mut request = self.request.clone();
            if window > 0 {
                // The saved detail cursor may already name the head while
                // its preview-only cut remains unverified. Registered demand
                // replacement clears detail_positions and refreezes a window.
                request.replace_filter = Some(true);
            }
            tokio::time::timeout(
                std::time::Duration::from_secs(45),
                self.catch_up_with_request(request),
            )
            .await
            .map_err(|_| {
                garth::Error::Protocol(
                    "selected Realm Account window did not finish within 45 seconds".to_owned(),
                )
            })??;
            let index = self.projector.current_index().await?;
            if index
                .read_complete_cut(realm_id.as_str())
                .await
                .map_err(|error| garth::Error::Protocol(error.to_string()))?
                .is_some()
                && !self
                    .projector
                    .ctx
                    .state_store
                    .read(LocalStateStore::current_reset_required)
            {
                return Ok(());
            }
        }
        Err(garth::Error::Protocol(format!(
            "selected Realm current cut stayed incomplete after {MAX_WINDOWS} durable Account windows"
        )))
    }
}

/// One committed frame: the Station's batch containers plus the decoded Realm
/// step the product projections read.
pub(crate) struct AccountFrameStep {
    frame: AccountSubscribeFrame,
    pub(crate) step: AccountSyncStep,
}

impl AccountFrameStep {
    fn new(frame: AccountSubscribeFrame, cursor: String) -> anyhow::Result<Self> {
        let step = AccountSyncStep::from_frame(cursor, &frame)?;
        Ok(Self { frame, step })
    }

    fn device_lists(&self) -> AccountSubscribeDeviceListChanges {
        self.frame.device_lists.clone().unwrap_or_default()
    }

    fn to_device(&self) -> &[arkret_models_kernel::device_messages::RecipientDelivery] {
        self.frame
            .to_device
            .as_ref()
            .map_or(&[][..], |container| container.deliveries.as_slice())
    }

    /// `(lost, limited)` of the delivered to-device window, when there was one.
    fn to_device_window(&self) -> Option<(bool, bool)> {
        self.frame
            .to_device
            .as_ref()
            .map(|container| (container.lost.unwrap_or(false), container.has_more))
    }

    fn to_device_ack_token(&self) -> Option<&str> {
        self.frame
            .to_device
            .as_ref()
            .and_then(|container| container.acknowledgement_token.as_deref())
    }

    /// The continuation cursor of a truncated or lost to-device window.
    ///
    /// A lost window has no resumable prefix, so it is drained from the start
    /// rather than from the cursor the Station offered.
    fn to_device_backfill_cursor(&self) -> Option<String> {
        let container = self.frame.to_device.as_ref()?;
        if container.lost.unwrap_or(false) {
            return Some(String::new());
        }
        if container.has_more {
            return container.next_cursor.clone();
        }
        None
    }

    fn account_data(&self) -> &[arkret_sdk::Event] {
        self.frame
            .account_data
            .as_ref()
            .map_or(&[][..], |container| container.events.as_slice())
    }

    fn station_cas_account_data(
        &self,
    ) -> Vec<
        arkret_models_collaboration::sync_frames::account_subscribe::StationCasAccountDataContainer,
    > {
        self.frame
            .account_data
            .as_ref()
            .and_then(|container| container.station_cas.clone())
            .into_iter()
            .collect()
    }

    fn notifications(
        &self,
    ) -> &[arkret_models_collaboration::sync_frames::account_subscribe::NotificationDelta] {
        self.frame
            .notifications
            .as_ref()
            .map_or(&[][..], |container| container.items.as_slice())
    }

    /// Whether this frame carried nothing a product projection would fold.
    fn is_empty(&self) -> bool {
        self.step.realm_projections.is_empty()
            && self.to_device().is_empty()
            && self.to_device_backfill_cursor().is_none()
            && self.account_data().is_empty()
            && self.notifications().is_empty()
            && self.frame.device_lists.is_none()
            && self.frame.realm_list.is_none()
            && self.frame.realm_list_changes.is_none()
    }
}

/// A to-device window may be acknowledged only when every delivery in it was
/// ingested. A lost or truncated window is drained first, so acknowledging it
/// would drop material this client never stored.
fn to_device_window_safe_for_ingest_ack(window: Option<(bool, bool)>) -> bool {
    window.is_some_and(|(lost, limited)| !lost && !limited)
}

impl InksonAccountProjector {
    // Run only after the authenticated subscription is attached. Collect one
    // complete cut before exposing any row, then merge concurrent deliveries.
    async fn refresh_read_cursors(&self) -> garth::Result<()> {
        if self
            .read_cursor_baseline
            .load(std::sync::atomic::Ordering::Acquire)
            && !self
                .ctx
                .state_store
                .read(|store| store.read_cursor_refresh_requested)
        {
            return Ok(());
        }
        let mut query = arkret_wire::cursor::PageQuery {
            cursor: None,
            limit: Some(200),
        };
        let mut markers = Vec::new();
        let mut previous = None;
        let mut seen = std::collections::BTreeSet::new();
        let mut restarted = false;
        loop {
            if !self.fence() {
                return Ok(());
            }
            let page = match self
                .transport
                .http()
                .http()
                .read_cursor_list(None, &query)
                .await
            {
                Ok(page) => page,
                Err(error)
                    if !restarted
                        && query.cursor.is_some()
                        && error.error_code() == Some(arkret_wire::ErrorCode::CursorExpired) =>
                {
                    // Never splice two frozen cuts. Bound immediate retries if the
                    // service repeatedly expires pages before the cut is complete.
                    restarted = true;
                    query.cursor = None;
                    markers.clear();
                    previous = None;
                    seen.clear();
                    continue;
                }
                Err(error) => return Err(garth::Error::Http(error.to_string())),
            };
            for marker in page.markers {
                let key = marker
                    .sort_key()
                    .map_err(|error| garth::Error::Protocol(error.to_string()))?;
                if previous.as_ref().is_some_and(|last| last >= &key) {
                    return Err(garth::Error::Protocol("read cursor pages overlap".into()));
                }
                previous = Some(key);
                markers.push(marker);
            }
            let Some(cursor) = page.next_cursor else {
                break;
            };
            if !seen.insert(cursor.clone()) {
                return Err(garth::Error::Protocol("read cursor page cycle".into()));
            }
            query.cursor = Some(cursor);
        }
        if !self.fence() {
            return Ok(());
        }
        let actor = arkret_sdk::ActorId::account(self.ctx.account.authority.clone());
        self.ctx
            .state_store
            .write(|store| {
                store.verified_projection_transaction(|store| {
                    for marker in markers {
                        store
                            .apply_read_cursor_outcome((actor.clone(), marker))
                            .map_err(|error| error.to_string())?;
                    }
                    store.read_cursor_refresh_requested = false;
                    Ok(())
                })
            })
            .map_err(garth::Error::Protocol)?;
        self.read_cursor_baseline
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn active(&self) -> bool {
        !self.ctx.effect.is_cancelled()
            && self.ctx.session.generation() == self.session_generation
            && self.generation.get() == self.start_generation
    }

    /// Stop the run when the session, the account, or the subscribed demand is
    /// no longer the one this run belongs to.
    fn fence(&self) -> bool {
        if !self.active()
            || self.request_filter != Some(selected_account_filter(&self.ctx))
            || !self
                .ctx
                .state_store
                .read(|store| store.active_authority() == Some(self.ctx.account.authority.clone()))
        {
            self.control.cancel();
            return false;
        }
        true
    }

    /// Install the selected Realm's product view from what the durable index
    /// already holds, before the first frame of this run arrives. A reload or a
    /// Realm switch thereby shows the committed current rows at once instead of
    /// waiting for the Station to send a delta.
    async fn prime_current_product_view(&self) {
        let index = match self.current_index().await {
            Ok(index) => index,
            Err(error) => {
                tracing::debug!(%error, "current index is not available for the product view yet");
                return;
            }
        };
        if let Err(error) = refresh_current_product_view(&index, &self.ctx).await {
            tracing::warn!(%error, "current product view remains pending");
        }
    }

    async fn current_index(&self) -> garth::Result<crate::state::CurrentIndex> {
        let mut cached = self.current_index.lock().await;
        let location = self
            .ctx
            .state_store
            .read(LocalStateStore::current_index_location);
        let index = match cached.as_ref() {
            Some(index) => index.clone(),
            None => crate::state::CurrentIndex::open_committed(
                &self.ctx.account.authority,
                location,
                || {
                    Ok(self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation))
                },
            )
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?,
        };
        let generation = self
            .ctx
            .state_store
            .read(LocalStateStore::current_generation);
        if index.is_poisoned() {
            self.confirm_current_pointer_durable(&index, generation)
                .await?;
        }
        if self
            .ctx
            .state_store
            .read(LocalStateStore::current_reset_required)
        {
            self.reset_account_context().await?;
        }
        *cached = Some(index.clone());
        Ok(index)
    }

    async fn confirm_current_pointer_durable(
        &self,
        index: &crate::state::CurrentIndex,
        generation: u64,
    ) -> garth::Result<()> {
        let barrier = self
            .ctx
            .state_store
            .read(|store| -> anyhow::Result<_> {
                anyhow::ensure!(
                    store.active_authority() == Some(self.ctx.account.authority.clone())
                        && store.current_generation() == generation,
                    "account changed before confirming current pointer"
                );
                store.begin_durable_flush()
            })
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        barrier
            .wait()
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        index
            .confirm_durable_pointer(generation)
            .map_err(|error| garth::Error::Protocol(error.to_string()))
    }

    async fn rollback_current_pointer(
        &self,
        index: &crate::state::CurrentIndex,
        generation: u64,
    ) -> garth::Result<()> {
        index.poison();
        let restored = self.ctx.state_store.write(|store| {
            if store.active_authority() != Some(self.ctx.account.authority.clone()) {
                return false;
            }
            store.batch(|store| store.abort_account_demand_frame(generation));
            true
        });
        if !restored {
            return Err(garth::Error::Protocol(
                "account changed during current rollback".into(),
            ));
        }
        self.confirm_current_pointer_durable(index, generation)
            .await
    }

    /// Answer a `resync_required` control frame: the durable baseline and the
    /// resume cursor are both dropped so the next attempt starts a fresh
    /// catch-up. The subscription driver clears its own cursor for the same
    /// frame, so the two never disagree.
    async fn reset_account_context(&self) -> garth::Result<()> {
        self.invalidate_sidecar_access().await?;
        self.ctx
            .state_store
            .read(LocalStateStore::invalidate_blocklist_freshness);
        let location = self
            .ctx
            .state_store
            .read(LocalStateStore::current_index_location);
        let index = crate::state::CurrentIndex::open_committed(
            &self.ctx.account.authority,
            location,
            || {
                Ok(self
                    .ctx
                    .state_store
                    .read(LocalStateStore::current_generation))
            },
        )
        .await
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let reset_frame: AccountSubscribeFrame =
            serde_json::from_value(serde_json::json!({"kind":"resync_required"}))
                .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let mut stage = index
            .stage_committed_frame_with_snapshots(
                || {
                    Ok(self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation))
                },
                &reset_frame,
                &Default::default(),
                &Default::default(),
                None,
                None,
            )
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        let generation = stage.previous_generation();
        stage.arm_account_commit();
        self.ctx.state_store.write(|store| -> garth::Result<()> {
            if store.active_authority() != Some(self.ctx.account.authority.clone()) {
                return Err(garth::Error::Protocol(
                    "account changed during current reset".into(),
                ));
            }
            store.batch(|store| {
                store.reset_account_demand_progress();
                store.set_current_generation(stage.generation());
                store.set_current_reset_required(false);
                store.clear_sync_cursor();
                let _ = store.save_sync_demand_filter(None);
            });
            Ok(())
        })?;
        if let Err(error) =
            await_account_state_durable(&self.ctx, "account cursor and baseline reset").await
        {
            self.rollback_current_pointer(&index, generation).await?;
            return Err(garth::Error::Protocol(error.to_string()));
        }
        stage.finish();
        Ok(())
    }

    /// Run the batch through Garth's single Station-CAS revision authority
    /// before any Inkson product reducer observes it. A rollback, same-revision
    /// conflict, or broken baseline generation clears the durable cursor and
    /// account baseline together; reconnect then requests a fresh initial
    /// snapshot. Inkson deliberately does not duplicate those revision rules.
    async fn validate_station_cas_batch(&self, batch: &AccountSubscribeBatch) -> garth::Result<()> {
        let mut projection = self.station_cas_projection.lock().await;
        if batch
            .frames
            .iter()
            .any(|frame| frame.kind == AccountSubscribeFrameKind::ResyncRequired)
        {
            projection.reset_for_initial_sync();
            return Ok(());
        }
        let mut staged = projection.clone();
        for frame in &batch.frames {
            if let Err(error) = staged.apply_frame(frame) {
                projection.reset_for_initial_sync();
                drop(projection);
                self.reset_account_context().await?;
                return Err(garth::Error::Http(format!(
                    "Station-CAS integrity reset: {error}"
                )));
            }
        }
        *projection = staged;
        Ok(())
    }

    /// Durably fold one frame, then run the product work that is allowed to
    /// fail without un-committing it.
    async fn project_frame(
        &self,
        frame: &AccountSubscribeFrame,
        cursor: &str,
        verified: &crate::realm_events_engine::VerifiedAccountFrame,
        next_checkpoint: Option<&(garth::CursorScope, garth::AccountCursorCheckpoint)>,
        publish_private: bool,
    ) -> garth::Result<()> {
        if frame.kind == AccountSubscribeFrameKind::ResyncRequired {
            return self.reset_account_context().await;
        }
        if !self.fence() {
            return Ok(());
        }
        // Preview committed rows stay display-only. Current can cross this
        // boundary only with an independently verified signed Snapshot.
        let frame = &verified.product_frame(frame);
        if !verified.preview_streams().is_empty() {
            tracing::info!(
                streams = verified.preview_streams().len(),
                "Account stream windows stay preview only until a verified basis exists"
            );
        }
        let current_index = self.current_index().await?;
        let mut current_stage = current_index
            .stage_committed_frame_with_snapshots(
                || {
                    Ok(self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation))
                },
                frame,
                verified.resolved_preview_streams(),
                verified.current_snapshots(),
                Some(&|| {
                    self.ctx
                        .state_store
                        .read(|store| store.account_scope_resets(frame))
                }),
                Some(verified),
            )
            .await
            .map_err(crate::state::current_index::current_stage_error)?;
        let previous_generation = current_stage.previous_generation();
        let response = AccountFrameStep::new(
            current_stage
                .filtered_frame()
                .map_err(crate::state::current_index::current_stage_error)?
                .clone(),
            cursor.to_owned(),
        )
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        if !self.fence() {
            return Ok(());
        }
        self.ctx
            .state_store
            .write(|store| -> anyhow::Result<()> {
                verified.require_current_own_checkpoints(store, false)?;
                for snapshot in verified.private_snapshots.values() {
                    store.require_sidecar_current_not_superseded(snapshot.snapshot())?;
                }
                Ok(())
            })
            .map_err(crate::state::current_index::current_stage_error)?;
        current_stage.arm_account_commit();
        let local_account = self.ctx.account.authority.clone();
        let mut journal_failure = None;
        let installed = self.ctx.state_store.write(|store| {
            verified.project_transaction(store, |store| {
                verified
                    .check_session()
                    .map_err(|error| error.to_string())?;
                for page in verified.own_pages() {
                    store.ingest_verified_message_history(page)?;
                    crate::identity::agent_signer_evidence::index_verified_committed_page(
                        store, page,
                    )?;
                }
                verified.stage_own_checkpoints(store)?;
                if frame.kind == arkret_sdk::sync::AccountSubscribeFrameKind::ResyncRequired {
                    store.invalidate_sidecar_current(None);
                }
                for admission in frame.sidecar_admissions.iter().flatten() {
                    store.invalidate_sidecar_current(Some(admission.realm_id.as_str()));
                }
                for (realm, role) in verified.genesis_roles() {
                    store.save_realm_collaboration_role(realm.clone(), *role);
                }
                for snapshot in verified.private_snapshots.values() {
                    // Retain the highest observed signed cut even when its
                    // history is pending. Private fold remains fail-closed
                    // until the exact prefix is complete; no older cut can
                    // replace this watermark during recovery.
                    store.install_verified_sidecar_current(snapshot)?;
                }
                if let Some(proof) = &verified.private_audience {
                    store.stage_sidecar_audience(proof)?;
                }
                let staged = store
                    .prepare_account_demand_frame(
                        current_stage
                            .filtered_frame()
                            .map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())?;
                let effects =
                    apply_account_frame_payload(store, &response, &self.ctx).map_err(|error| {
                        let detail = format!("{error:#}");
                        journal_failure = error.downcast::<RecipientJournalError>().ok();
                        detail
                    })?;
                if changed_device_accounts(&response.device_lists()).contains(&local_account) {
                    store.set_local_device_refresh_pending(true);
                }
                store
                    .finish_account_demand_frame(&staged)
                    .map_err(|error| error.to_string())?;
                store.set_current_generation(current_stage.generation());
                store
                    .save_sync_demand_filter(self.request_filter.clone())
                    .map_err(|error| error.to_string())?;
                if let Some((scope, checkpoint)) = next_checkpoint {
                    store
                        .save_account_checkpoint(scope, checkpoint.clone())
                        .map_err(|error| error.to_string())?;
                }
                Ok(effects)
            })
        });
        let (theme, changed) = match installed {
            Ok(effects) => effects,
            Err(error) => {
                // The synchronous transaction restored the previous account.
                // Re-prove its durable root before disarming this publication;
                // a failed or ambiguous confirmation still poisons it on Drop.
                self.confirm_current_pointer_durable(&current_index, previous_generation)
                    .await?;
                if let Some(failure) = journal_failure {
                    return Err(self.delivery_failure(failure));
                }
                return Err(garth::Error::Protocol(error.to_string()));
            }
        };
        if let Err(error) = await_account_state_durable(&self.ctx, "account frame").await {
            self.rollback_current_pointer(&current_index, previous_generation)
                .await?;
            return Err(garth::Error::Storage(error.to_string()));
        }
        current_stage.finish();
        if !self.active() {
            return Ok(());
        }
        if let Err(error) = refresh_current_product_view(&current_index, &self.ctx).await {
            // The authoritative current transaction is already durable. Product
            // cache failure must not turn it into an uncommitted frame.
            tracing::warn!(%error, "current product view remains pending");
        }
        if publish_private
            && let Some(proof) = &verified.private_audience
            && let Some(entry) = frame.sidecar_windows.iter().flatten().next()
            && self.fence()
        {
            self.ctx.state_store.write(|store| {
                // An empty or preview window can refresh only an independently
                // installed complete cut at the identical private head.
                let window = &entry.window;
                let id = proof.state().realm_id.as_str();
                if let Ok((snapshot, _)) = store.verified_sidecar_inputs(id)
                    && matches!(snapshot.visible_stream_heads.as_slice(), [head]
                        if head.stream_ref == window.stream_ref
                        && head.commit_id == window.head_commit_ref
                        && head.stream_position.checked_add(1) == Some(window.next_position))
                {
                    store.publish_sidecar_audience(
                        proof,
                        &local_account,
                        &self.private_subscription,
                    );
                }
            });
        }
        if publish_private
            || changed
            || frame.realm_list.is_some()
            || frame.realm_list_changes.is_some()
        {
            self.ctx
                .realm_live_epoch
                .update(|epoch| *epoch = epoch.wrapping_add(1));
        }
        if let Some(value) = theme {
            self.ctx
                .projection_sink
                .projection(ClientProjectionEvent::Theme { value });
        }
        self.ctx
            .projection_sink
            .sync_status(SyncStatusEvent::Online);
        refresh_projection_events_from_sync_response(&response, &self.ctx);
        invalidate_projected_device_directories(&response, &self.ctx);
        self.ctx
            .projection_sink
            .projection(ClientProjectionEvent::CursorCheckpoint {
                scope: "account".into(),
                cursor: cursor.to_owned(),
            });
        self.post_commit(&response).await
    }

    /// Product work that runs after the frame is durable.
    ///
    /// Invite-delivery recovery, MLS reconciliation, calls and to-device
    /// acknowledgement are not covered WebSocket operations, so they always use
    /// the canonical HTTPS client the rail keeps.
    fn post_commit<'a>(
        &'a self,
        response: &'a AccountFrameStep,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = garth::Result<()>> + 'a>> {
        crate::runtime::boxed_future_from(|| async move {
            let http = self.transport.http().http();
            if !self
                .drain_durable_outbound(
                    changed_device_accounts(&response.device_lists())
                        .contains(&self.ctx.account.authority),
                )
                .await?
            {
                return Ok(());
            }

            let agent_evidence_changed =
                crate::identity::agent_signer_evidence::prefetch_durable_historical_agent_keys(
                    http,
                    &self.ctx.state_store,
                )
                .await;

            // A durable frame can contain only batch context. Product projection
            // remains delta-driven after the outbound retry pass above.
            if response.is_empty() {
                crate::runtime::boxed_future_from(|| self.reconcile_mls_scopes(response)).await;
                if agent_evidence_changed {
                    refresh_projection_events_from_sync_response(response, &self.ctx);
                }
                return Ok(());
            }
            let api = TransportClient::from_http(
                http.clone(),
                crate::transport::RequestContext::new(self.ctx.token.get()),
            );
            if agent_evidence_changed {
                refresh_projection_events_from_sync_response(response, &self.ctx);
            }
            crate::runtime::boxed_future_from(|| {
                prefetch_member_identity_proof_keys(&api, response, self.ctx.state_store.clone())
            })
            .await;
            crate::runtime::boxed_future_from(|| self.process_device_queue(&api, Some(response)))
                .await?;

            crate::runtime::boxed_future_from(|| self.reconcile_mls_scopes(response)).await;
            Ok(())
        })
    }

    fn notify_device_consumers(&self) {
        if self.fence() {
            self.ctx
                .projection_sink
                .projection(ClientProjectionEvent::DeviceQueue {
                    pending: self
                        .ctx
                        .state_store
                        .read(|store| store.load().to_device_inbox.len()),
                });
        }
    }

    fn delivery_failure(&self, failure: RecipientJournalError) -> garth::Error {
        match failure {
            RecipientJournalError::Full(_) => {
                self.notify_device_consumers();
                garth::Error::Storage(failure.to_string())
            }
            RecipientJournalError::Storage(_) => garth::Error::Storage(failure.to_string()),
            RecipientJournalError::Conflict(_) | RecipientJournalError::Invalid(_) => {
                garth::Error::Protocol(failure.to_string())
            }
        }
    }

    async fn process_device_queue(
        &self,
        api: &TransportClient,
        response: Option<&AccountFrameStep>,
    ) -> garth::Result<()> {
        use std::sync::atomic::Ordering;
        self.pending_device_pull.store(true, Ordering::Relaxed);
        let result = process_to_device_delivery(api, response, self).await;
        match result {
            Ok(()) => {
                self.pending_device_pull.store(false, Ordering::Relaxed);
                self.notify_device_consumers();
                Ok(())
            }
            Err(error) => match error.downcast::<RecipientJournalError>() {
                Ok(failure) => Err(self.delivery_failure(failure)),
                Err(error) => {
                    let detail = error.to_string();
                    self.defer(error)?;
                    Err(garth::Error::Http(detail))
                }
            },
        }
    }

    /// Retry durable sends only while the account and local device remain current.
    async fn drain_durable_outbound(&self, device_view_changed: bool) -> garth::Result<bool> {
        let http = self.transport.http().http();
        if !self.fence() {
            return Ok(false);
        }
        if self
            .ctx
            .state_store
            .read(LocalStateStore::local_device_refresh_pending)
            || device_view_changed
        {
            match self.refresh_local_device_view(http).await {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(error) => {
                    self.defer(error)?;
                    return Ok(false);
                }
            }
        }
        let submitter = crate::event_submit::EventSubmitter::new(http.clone())
            .with_state_store(self.ctx.state_store.clone());
        if let Err(error) = crate::runtime::boxed_future_from(|| submitter.drain_outbound()).await {
            tracing::debug!(?error, "account checkpoint deferred durable outbound drain");
        }
        if let Err(error) =
            crate::runtime::boxed_future_from(|| submitter.drain_mls_outbound()).await
        {
            tracing::debug!(?error, "account checkpoint deferred MLS outbound drain");
        }

        Ok(true)
    }

    async fn reconcile_mls_scopes(&self, response: &AccountFrameStep) {
        // Momentary Signal deltas cannot create MLS removal obligations. A
        // previously discovered PendingMlsBinding does need a retry on a later
        // bounded poll, however, even when that poll carries no new durable
        // Realm delta (for example after a transient proof fetch failure).
        let realm_ids = self
            .ctx
            .state_store
            .read(|store| scope_rotate_realm_ids(response, store));
        if !realm_ids.is_empty()
            || removal_schedule_lock(&self.removal_schedule)
                .is_some_and(|schedule| schedule.has_pending())
        {
            crate::runtime::boxed_future_from(|| {
                run_realm_membership_removal_pass(
                    self.transport.http().http(),
                    self.start_generation,
                    self.generation.clone(),
                    &self.ctx,
                    &realm_ids,
                    &self.removal_schedule,
                )
            })
            .await;
            // This remains an opportunistic durability pass, driven by new
            // durable Realm work or an explicit pending reconciliation.
            crate::runtime::boxed_future_from(|| {
                run_idle_self_update_pass(self.start_generation, self.generation.clone(), &self.ctx)
            })
            .await;
        }
    }

    /// `Ok(false)` means the run is no longer current and the caller returns.
    async fn refresh_local_device_view(
        &self,
        http: &arkret_sdk::http_client::Client,
    ) -> anyhow::Result<bool> {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        self.rotate_captured_transport_for_test(http).await?;
        let viewer = http.account_viewer().await?;
        if !self.fence() {
            return Ok(false);
        }
        anyhow::ensure!(
            viewer.principal_id == self.ctx.principal_id,
            "account viewer principal mismatch"
        );
        for device in &viewer.devices {
            device.validate()?;
        }
        if device_summary_revokes_local_device(
            &viewer,
            &self.ctx.account.authority,
            &self.ctx.device_id,
        ) {
            self.ctx
                .state_store
                .write(LocalStateStore::clear_device_scoped);
            rotate_live_device_id_after_revocation(&self.ctx.live_device_id);
            self.ctx
                .session
                .invalidate("this device was revoked by its Station");
            self.control.cancel();
            return Ok(false);
        }
        refresh_local_device_authoring_authority(http, &self.ctx).await?;
        self.ctx
            .state_store
            .write(|store| store.set_local_device_refresh_pending(false));
        Ok(true)
    }

    /// Only the explicitly opted-in joint bundle contains this one-shot fault.
    /// Pause after capturing `http`, before its request/DPoP is constructed; the
    /// old transport then receives a genuine issuer-backed 401 after rotation.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    async fn rotate_captured_transport_for_test(
        &self,
        http: &arkret_sdk::http_client::Client,
    ) -> anyhow::Result<()> {
        const HOOK: &str = "__inkson_captured_transport_rotation_v1";
        let Some(window) = web_sys::window() else {
            return Ok(());
        };
        if js_sys::Reflect::get(&window, &HOOK.into()).ok().as_ref()
            != Some(&wasm_bindgen::JsValue::TRUE)
        {
            return Ok(());
        }
        // Consume synchronously so concurrent readers cannot rotate twice.
        js_sys::Reflect::set(&window, &HOOK.into(), &wasm_bindgen::JsValue::FALSE)
            .map_err(|_| anyhow::anyhow!("could not consume the transport scheduling fault"))?;
        let generation = self.ctx.session.generation();
        let device = arkret_sdk::DeviceId::new(self.ctx.device_id.clone())?;
        let result = crate::identity::session_refresh::rotate_captured_transport_for_test(
            http.base_url().as_str(),
            &self.ctx.account.authority,
            &device,
        )
        .await;
        let evidence = match &result {
            Ok((previous, successor)) => serde_json::json!({
                "phase": "rotated_before_request",
                "predecessor_grant_id": previous,
                "successor_grant_id": successor,
                "account_id": self.ctx.account.authority,
                "device_id": device,
                "session_generation_before": generation,
                "session_generation_after": self.ctx.session.generation(),
            }),
            Err(_) => serde_json::json!({"phase": "rotation_failed"}),
        };
        js_sys::Reflect::set(
            &window,
            &HOOK.into(),
            &wasm_bindgen::JsValue::from_str(&evidence.to_string()),
        )
        .map_err(|_| anyhow::anyhow!("could not record the transport scheduling fault"))?;
        result?;
        anyhow::ensure!(
            self.active() && self.ctx.session.generation() == generation,
            "captured transport test outlived its account session"
        );
        Ok(())
    }

    /// Post-commit work is retried on the next bounded poll. A 401 retires
    /// this transport attempt so the outer runner can reacquire the shared
    /// session grant. Other typed terminal failures retain their existing gate.
    fn defer(&self, error: anyhow::Error) -> garth::Result<()> {
        if let Some((status, envelope)) = crate::api_error::api_error_status_and_envelope(&error)
            && status == reqwest::StatusCode::UNAUTHORIZED
        {
            // Another task may have refreshed the grant after this transport
            // was created. Preserve the original typed denial for the outer
            // Unauthorized recovery path instead of clearing its successor.
            self.control.cancel();
            return Err(garth::Error::Api {
                status: status.as_u16(),
                error: Box::new(envelope.clone()),
                retry_after: None,
            });
        }
        if is_auth_expired_error(&error) || is_terminal_session_grant_error(&error) {
            self.ctx
                .session
                .invalidate_if_generation(self.session_generation, error.to_string());
            self.control.cancel();
            return Err(garth::Error::Http(error.to_string()));
        }
        tracing::debug!(error = %error, "account post-commit work deferred");
        Ok(())
    }
}

impl AccountBatchProjector for InksonAccountProjector {
    async fn invalidate_sidecar_access(&self) -> garth::Result<()> {
        if let Some(id) = self
            .selected_private_stream()
            .and_then(|stream| stream.realm_id())
            && self.active()
        {
            self.ctx
                .state_store
                .write(|store| store.suspend_sidecar_audience(Some(id.as_str())));
        }
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.active()
            && !self.ctx.token.get().trim().is_empty()
            && self.request_filter == Some(selected_account_filter(&self.ctx))
    }

    async fn reset_baseline(&self) -> garth::Result<()> {
        self.reset_account_context().await
    }

    async fn project(&self, batch: &AccountSubscribeBatch) -> garth::Result<()> {
        self.project_verified_batch(batch, None).await
    }

    async fn project_and_checkpoint<C: garth::CursorStore>(
        &self,
        batch: &AccountSubscribeBatch,
        scope: garth::CursorScope,
        checkpoint: garth::AccountCursorCheckpoint,
        cursors: &C,
    ) -> garth::Result<()> {
        let reset = batch
            .frames
            .iter()
            .any(|frame| frame.kind == AccountSubscribeFrameKind::ResyncRequired);
        let durable = async {
            if reset {
                // `ResyncRequired` resets the account cursor inside `project`; never
                // write the pre-batch checkpoint back over the cleared cursor state.
                self.project(batch).await?;
            } else if batch.frames.is_empty() {
                self.project(batch).await?;
                garth::CursorStore::save_account_checkpoint(cursors, scope, checkpoint).await?;
            } else {
                self.project_verified_batch(batch, Some((scope, checkpoint)))
                    .await?;
            }
            Ok(())
        }
        .await;
        if reset {
            self.read_cursor_baseline
                .store(false, std::sync::atomic::Ordering::Release);
        } else if durable.is_ok() {
            self.refresh_read_cursors().await?;
        }
        // The SDK consumes catchup_complete/checkpoint control frames. The
        // validated batch reaches this boundary after its checkpoint is durable.
        let result = self
            .blocklist_catchup
            .finish_checkpoint(durable, reset, self.fence());
        // Catch-up/checkpoint control frames need no fabricated account delta.
        // Their successful durable checkpoint is still the retry clock for
        // queued work after a transient submission failure or a client restart.
        if result.is_ok() && !reset && batch.frames.is_empty() {
            if self.fence() {
                self.ctx
                    .projection_sink
                    .sync_status(SyncStatusEvent::Online);
                self.ctx
                    .projection_sink
                    .projection(ClientProjectionEvent::CursorCheckpoint {
                        scope: "account".into(),
                        cursor: batch.cursor.clone(),
                    });
            }
            self.drain_durable_outbound(false).await?;
        }
        // Garth keeps the request's demand fixed for this subscription. Once
        // a newly invalidated detail frame is durable, the next request must
        // replace that detail baseline; the current long-poll cannot do it.
        if result.is_ok()
            && self
                .request_filter
                .as_ref()
                .and_then(|filter| filter.realm_ids.as_ref())
                .and_then(|realms| realms.first())
                .is_some_and(|realm_id| {
                    self.ctx.state_store.read(|store| {
                        store.realm_detail_requires_replacement(realm_id.as_str())
                            && store.realm_detail_invalidation_revision(realm_id.as_str())
                                > self.selected_detail_invalidation_revision
                    })
                })
        {
            self.control.cancel();
        }
        result
    }
}

impl InksonAccountProjector {
    // selected_account_filter includes at most one private stream alongside
    // its source Realm. The public id is never a valid audience subject.
    fn selected_private_stream(&self) -> Option<&arkret_sdk::StreamRef> {
        let filter = self.request_filter.as_ref()?;
        let sources = filter.realm_ids.as_deref()?;
        filter.stream_refs.as_deref()?.iter().find(|stream| {
            matches!(stream, arkret_sdk::StreamRef::Realm { realm_id } if !sources.contains(realm_id))
        })
    }

    fn project_verified_batch<'a>(
        &'a self,
        batch: &'a AccountSubscribeBatch,
        next_checkpoint: Option<(garth::CursorScope, garth::AccountCursorCheckpoint)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = garth::Result<()>> + 'a>> {
        crate::runtime::boxed_future_from(|| async move {
            let http = self.transport.http().http();
            // Verification performs independent reads. A live Realm publisher can
            // advance the shared pointer while those reads await their responses.
            // Restart from the durable Account cursor instead of installing an old
            // cut or classifying this local race as a Station protocol violation.
            let mut generation = self
                .ctx
                .state_store
                .read(LocalStateStore::current_generation);
            let mut recovery = self
                .recovery_history
                .lock()
                .await
                .take()
                .filter(|(saved_generation, _)| *saved_generation == generation)
                .map(|(_, history)| history)
                .unwrap_or_default();
            let mut verified = Vec::with_capacity(batch.frames.len());
            let private = self.selected_private_stream();
            let last_private = batch.frames.iter().rposition(|frame| {
                frame.sidecar_windows.iter().flatten().next().is_some()
                    || frame.sidecar_admissions.iter().flatten().next().is_some()
                    || frame.kind == AccountSubscribeFrameKind::ResyncRequired
            });
            if last_private.is_some() {
                self.invalidate_sidecar_access().await?;
            }
            let mut previous = private.and_then(|stream| stream.realm_id()).and_then(|id| {
                self.ctx
                    .state_store
                    .read(|store| store.observed_sidecar_audience(id.as_str()))
            });
            for frame in &batch.frames {
                let mut incoming = None;
                for (index, entry) in frame.sidecar_windows.iter().flatten().enumerate() {
                    let stream = &entry.window.stream_ref;
                    if Some(stream) != private || index != 0 {
                        return Err(garth::Error::Protocol(
                            "unexpected private stream in account window".to_owned(),
                        ));
                    }
                    // History-only access may survive loss of project authority.
                    // Keep the high-water mark but publish no sending capability.
                    let Some(state) = entry.audience_state.as_ref() else {
                        continue;
                    };
                    incoming = Some(
                        crate::sidecar::VerifiedAudience::window(
                            http,
                            &self.ctx.account.authority,
                            stream,
                            state,
                            previous.as_ref(),
                        )
                        .await
                        .map_err(|error| match error {
                            // Do not advance the cursor or keep collaborating on
                            // unverified data. Rejoin from the durable cursor.
                            garth::Error::Protocol(_) => garth::Error::AuthorityCutBehind,
                            other => other,
                        })?,
                    );
                    previous = Some(state.clone());
                }
                let mut proof = crate::runtime::boxed_future_from(|| {
                    crate::realm_events_engine::verify_account_frame_recovering(
                        http,
                        frame,
                        &mut recovery,
                    )
                })
                .await?;
                proof.private_audience = incoming;
                verified.push(proof);
            }
            if self
                .ctx
                .state_store
                .read(LocalStateStore::current_generation)
                != generation
            {
                return Err(garth::Error::AuthorityCutBehind);
            }
            self.validate_station_cas_batch(batch).await?;
            let interruption = verified
                .iter_mut()
                .find_map(|proof| proof.take_stream_interruption());
            if let Some(error) = interruption {
                // Each independent verified prefix can advance its history without
                // claiming a complete Account cut. Keep current, Account cursor,
                // Station CAS and recipient ACK untouched until refetch succeeds.
                if !self.fence() {
                    return Err(garth::Error::AuthorityCutBehind);
                }
                self.ctx
                    .state_store
                    .write(|store| -> anyhow::Result<()> {
                        for proof in &verified {
                            proof.require_current_own_checkpoints(store, true)?;
                        }
                        Ok(())
                    })
                    .map_err(crate::state::current_index::current_stage_error)?;
                self.ctx
                    .state_store
                    .write(|store| {
                        verified[0].project_transaction(store, |store| {
                            if store.current_generation() != generation {
                                return Err(
                                    "current generation changed during stream recovery".into()
                                );
                            }
                            for proof in &verified {
                                proof.stage_independent_public_history(store)?;
                            }
                            Ok(())
                        })
                    })
                    .map_err(garth::Error::Storage)?;
                await_account_state_durable(&self.ctx, "independent stream history")
                    .await
                    .map_err(|error| garth::Error::Storage(error.to_string()))?;
                if !self.fence()
                    || self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation)
                        != generation
                {
                    return Err(garth::Error::AuthorityCutBehind);
                }
                let mut history = crate::realm_events_engine::AccountRecoveryHistory::default();
                let historical_content = self
                    .ctx
                    .state_store
                    .read(|store| store.historical_content_rosters.clone());
                let historical_revision = historical_content.revision();
                for proof in &verified {
                    for page in proof.own_pages() {
                        crate::mls::historical_content::prepare_accepted_page_for_http(
                            self.transport.http().http(),
                            &self.ctx.state_store,
                            page,
                        )
                        .await;
                    }
                }
                self.ctx
                    .state_store
                    .read(|store| {
                        for proof in &verified {
                            for page in proof.own_pages() {
                                crate::identity::metadata::retain_accepted_page_encrypted_originals(
                                    store, page,
                                )?;
                            }
                        }
                        Ok::<_, String>(())
                    })
                    .map_err(garth::Error::Storage)?;
                for proof in &mut verified {
                    history.retain(proof)?;
                }
                *self.recovery_history.lock().await = Some((generation, history));
                if historical_content.revision() != historical_revision
                    && self.fence()
                    && self
                        .ctx
                        .state_store
                        .read(LocalStateStore::current_generation)
                        == generation
                {
                    self.ctx
                        .realm_live_epoch
                        .update(|epoch| *epoch = epoch.wrapping_add(1));
                }
                return Err(error);
            }
            for (index, (frame, proof)) in batch.frames.iter().zip(verified.iter()).enumerate() {
                let final_checkpoint = (index + 1 == batch.frames.len())
                    .then_some(next_checkpoint.as_ref())
                    .flatten();
                self.project_frame(
                    frame,
                    &batch.cursor,
                    proof,
                    final_checkpoint,
                    last_private == Some(index),
                )
                .await?;
                generation = generation
                    .checked_add(1)
                    .ok_or_else(|| garth::Error::Protocol("current generation exhausted".into()))?;
            }
            recovery.retain_complete_cuts();
            *self.recovery_history.lock().await = Some((generation, recovery));
            Ok(())
        })
    }
}

/// Main entry point. Spawn this once per "session generation" — see the
/// module-level doc for what bumps the generation.
///
/// The engine returns when the generation moves past `start_generation`
/// (signal that a new engine should be spawned with the next number) or
/// when an unrecoverable error fires (auth-expired, missing config).
///
/// One attempt = one subscribed demand. A navigation that changes the account
/// filter cancels the run, and the next attempt resubscribes with the demand
/// that is current then; the durable cursor is unaffected, so nothing is
/// redelivered or skipped across the switch.
pub async fn run_sync_engine(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: SyncEngineContext,
) {
    let provider = AccountTransportProvider {
        session_generation: ctx.session.generation(),
        ctx: ctx.clone(),
        generation: generation.clone(),
        start_generation,
    };
    if !provider.is_active() {
        return;
    }
    ctx.state_store.write(|store| {
        store.restore_contact_remarks_from_retained_account_data(&ctx.account.authority);
    });
    ctx.projection_sink.sync_status(SyncStatusEvent::Connecting);
    let actor_id = arkret_sdk::ActorId::account(ctx.account.authority.clone());
    let device_id = match arkret_sdk::DeviceId::new(ctx.device_id.trim().to_owned()) {
        Ok(device_id) => device_id,
        Err(error) => {
            ctx.projection_sink.sync_status(SyncStatusEvent::Terminal {
                reason: format!("invalid device id: {error}"),
            });
            return;
        }
    };
    let mut backoff = garth::ReconnectScope::Account(&device_id).schedule();
    let mut terminal: Option<SyncStatusEvent> = None;
    let station_cas_projection = std::sync::Arc::new(tokio::sync::Mutex::new(
        garth::StationCasProjection::default(),
    ));

    let pending_device_pull = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    while provider.is_active() {
        let blocklist_catchup = ctx
            .state_store
            .read(LocalStateStore::begin_blocklist_catchup);
        let transport = match provider.provide().await {
            Ok(transport) => transport,
            Err(error) => {
                if !reconnect_after(&provider, &mut backoff, &error).await {
                    break;
                }
                continue;
            }
        };
        let request = provider.account_request();
        let selected_detail_invalidation_revision = request
            .filter
            .as_ref()
            .and_then(|filter| filter.realm_ids.as_ref())
            .and_then(|realms| realms.first())
            .map_or(0, |realm_id| {
                ctx.state_store
                    .read(|store| store.realm_detail_invalidation_revision(realm_id.as_str()))
            });
        let subscription =
            AccountSubscription::new(ctx.client_runtime.executor(), ctx.client_runtime.cursors());
        let projector = InksonAccountProjector {
            session_generation: ctx.session.generation(),
            blocklist_catchup,
            ctx: ctx.clone(),
            generation: generation.clone(),
            start_generation,
            request_filter: request.filter.clone(),
            selected_detail_invalidation_revision,
            control: subscription.control(),
            current_index: tokio::sync::Mutex::new(None),
            station_cas_projection: station_cas_projection.clone(),
            pending_device_pull: pending_device_pull.clone(),
            removal_schedule: std::sync::Mutex::new(RemovalSchedule::default()),
            private_subscription: Default::default(),
            read_cursor_baseline: Default::default(),
            recovery_history: tokio::sync::Mutex::new(None),
            transport,
        };
        let result = {
            let run = async {
                projector.prime_current_product_view().await;
                // A frame checkpoint can precede a failed device pull. Start a
                // new chain at the first unacknowledged row, never after the gap.
                if pending_device_pull.load(std::sync::atomic::Ordering::Relaxed) {
                    let api = TransportClient::from_http(
                        projector.transport.http().http().clone(),
                        crate::transport::RequestContext::new(ctx.token.get()),
                    );
                    crate::runtime::boxed_future_from(|| {
                        projector.process_device_queue(&api, None)
                    })
                    .await?;
                }
                subscription
                    .run(
                        &projector.transport,
                        &projector,
                        None,
                        actor_id.clone(),
                        device_id.clone(),
                        request,
                    )
                    .await
            };
            let maintenance = current_index_maintenance(&provider, &projector);
            futures_util::pin_mut!(run, maintenance);
            match futures_util::future::select(run, maintenance).await {
                futures_util::future::Either::Left((result, _)) => result,
                futures_util::future::Either::Right(((), _)) => {
                    if provider.is_active() {
                        backoff.reset();
                        continue;
                    }
                    break;
                }
            }
        };
        drop(projector);
        match result {
            Ok(garth::SubscriptionStopReason::Cancelled) => {
                backoff.reset();
                if !provider.is_active() {
                    break;
                }
            }
            Err(error) => {
                let class = garth::classify_error(&error);
                if class == garth::RunErrorClass::Unauthorized {
                    match provider.recover_unauthorized().await {
                        Ok(true) => {
                            backoff.reset();
                            continue;
                        }
                        Ok(false) => {
                            terminal = Some(SyncStatusEvent::NeedsSignIn {
                                reason: "session grant is no longer active".to_owned(),
                            });
                            break;
                        }
                        Err(refresh_error) => {
                            terminal = Some(SyncStatusEvent::Terminal {
                                reason: refresh_error.to_string(),
                            });
                            break;
                        }
                    }
                }
                if matches!(
                    class,
                    garth::RunErrorClass::InvalidConfiguration
                        | garth::RunErrorClass::ProtocolViolation
                ) {
                    terminal = Some(SyncStatusEvent::Terminal {
                        reason: error.to_string(),
                    });
                    break;
                }
                if !reconnect_after(&provider, &mut backoff, &error).await {
                    break;
                }
            }
        }
    }
    let Some(status) = sync_exit_status(provider.is_active(), terminal) else {
        return;
    };
    if let SyncStatusEvent::Terminal { reason } = &status {
        tracing::warn!(reason, "account subscription stopped at a terminal error");
    }
    ctx.projection_sink.sync_status(status);
}

fn sync_exit_status(active: bool, terminal: Option<SyncStatusEvent>) -> Option<SyncStatusEvent> {
    // Cancellation and generation replacement are lifecycle transitions, not
    // evidence that the Station is offline. A retired run must not overwrite
    // the connection state owned by its replacement.
    active.then_some(terminal).flatten()
}

async fn reconnect_after(
    provider: &AccountTransportProvider,
    backoff: &mut garth::RetrySchedule,
    error: &garth::Error,
) -> bool {
    if !provider.is_active() {
        return false;
    }
    let delay = backoff.next_delay_with_hint(error.reconnect_hint());
    let reason = error.to_string();
    provider
        .ctx
        .projection_sink
        .sync_status(SyncStatusEvent::Retryable {
            reason: reason.clone(),
        });
    tracing::warn!(
        reason,
        retry_delay_ms = delay.as_millis(),
        "account subscription interrupted; reconnecting"
    );
    crate::runtime_helpers::wait_for_reconnect(delay, || provider.is_active()).await
}

/// Background compaction of the durable current index, paced by how much work
/// it reports still pending.
async fn current_index_maintenance(
    provider: &AccountTransportProvider,
    projector: &InksonAccountProjector,
) {
    let mut delay = Duration::from_secs(1);
    loop {
        crate::runtime_helpers::sleep_for(delay).await;
        // Navigation can change the demand while the old subscription is
        // idle. Fence it here instead of waiting for another server frame;
        // dropping the run lets the outer loop subscribe with the new filter.
        if !provider.is_active() || !projector.fence() {
            break;
        }
        let index = projector.current_index.lock().await.clone();
        let Some(index) = index else { continue };
        delay = match index.maintain().await {
            Ok(true) => Duration::from_millis(250),
            Ok(false) => Duration::from_secs(1),
            Err(error) => {
                tracing::debug!(%error, "current index maintenance deferred");
                Duration::from_secs(5)
            }
        };
    }
}

fn selected_account_filter(ctx: &SyncEngineContext) -> AccountFilter {
    let realm = ctx.selected_realm_id.get();
    let selected = arkret_sdk::RealmId::new(realm.trim().to_owned()).ok();
    // A Realm detail selector never implicitly subscribes to an owner's
    // private history. Add only the stream proven by the admitted creation.
    let stream_refs = selected.as_ref().and_then(|realm_id| {
        let private = ctx
            .state_store
            .read(|store| {
                store.private_stream_for_project(&ctx.account.authority, realm_id.as_str())
            })
            .ok()
            .flatten()?;
        let sidecar_id = arkret_sdk::RealmId::new(private).ok()?;
        Some(vec![
            arkret_sdk::StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
            arkret_sdk::StreamRef::Realm {
                realm_id: sidecar_id,
            },
        ])
    });
    AccountFilter {
        realm_ids: Some(selected.into_iter().collect()),
        stream_refs,
        max_window_event_count: Some(20),
        lazy_load_members: Some(true),
        ..Default::default()
    }
}

/// Install the selected Realm's product view from the durable current index.
///
/// A current result is authority-signed: the Station computed it and named the
/// exact `StreamCommit` revision it holds at, so nothing here re-runs a reducer,
/// replays Event order, or reads a Cell projection. The rows are read in
/// bounded pages of the index the frame was just committed to and held only in
/// memory; account records carry no copy of them.
async fn refresh_current_product_view(
    index: &crate::state::CurrentIndex,
    ctx: &SyncEngineContext,
) -> anyhow::Result<()> {
    let realm_id = ctx.selected_realm_id.get();
    if arkret_sdk::RealmId::new(realm_id.clone()).is_err() {
        let session_generation = ctx.session.generation();
        let guard = || -> anyhow::Result<()> {
            anyhow::ensure!(
                !ctx.effect.is_cancelled() && ctx.session.generation() == session_generation,
                "Realm security publication session changed"
            );
            Ok(())
        };
        publish_realm_security_view(index, &ctx.state_store, &ctx.account.authority, &guard)
            .await?;
        ctx.realm_live_epoch
            .update(|epoch| *epoch = epoch.wrapping_add(1));
        return Ok(());
    }
    let session_generation = ctx.session.generation();
    let guard = || -> anyhow::Result<()> {
        anyhow::ensure!(
            !ctx.effect.is_cancelled()
                && ctx.session.generation() == session_generation
                && ctx.selected_realm_id.get() == realm_id,
            "current product publication scope changed"
        );
        Ok(())
    };
    publish_current_product_view(
        index,
        &ctx.state_store,
        &ctx.account.authority,
        &realm_id,
        &guard,
    )
    .await?;
    ctx.realm_live_epoch
        .update(|epoch| *epoch = epoch.wrapping_add(1));
    Ok(())
}

/// Account and live current publish the same exact durable index rows.
pub(crate) async fn publish_current_product_view(
    index: &crate::state::CurrentIndex,
    state_store: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    realm_id: &str,
    guard: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(stage = "entered", "joint current product publication");
    // Freeze the local row versions and their progress with the existing
    // publication lease. Live service heads may advance while this read runs.
    guard()?;
    let mut cut = index.read_realm_cut(realm_id).await?;
    guard()?;
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(
        stage = "cut_read",
        cut_present = cut.complete,
        "joint current product publication"
    );
    let entries = std::mem::take(&mut cut.entries);
    let complete_cut = cut.complete;
    let read_generation = cut.generation;
    let realm_stream_position = cut.realm_stream_position;
    let since_join_floor = cut.since_join_floor;
    // Product summary persistence takes the same cross-process publication
    // lock. Release the read lease first and retain its exact generation fence.
    let read_grants = if complete_cut {
        match index
            .search_grant_cut(&arkret_sdk::RealmId::new(realm_id)?, read_generation)
            .await
        {
            Ok(grants) => Some(std::sync::Arc::new(grants)),
            Err(error) => {
                tracing::debug!(%error, "member plaintext grant inventory unavailable");
                None
            }
        }
    } else {
        None
    };
    drop(cut);
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(
        stage = "rows_read",
        entry_count = entries.len(),
        complete_cut,
        "joint current product publication"
    );
    let mut view =
        crate::current_projection::RealmCurrentView::new(realm_id, entries, complete_cut)?;
    view.realm_stream_position = realm_stream_position;
    view.since_join_floor = since_join_floor;
    guard()?;
    state_store.write(|store| {
        guard()?;
        if store.active_authority().as_ref() != Some(account) {
            anyhow::bail!("current product account changed");
        }
        if read_generation != store.current_generation() {
            anyhow::bail!("current product generation changed before publication");
        }
        store.install_product_view_with_read_grants(view, read_grants)
    })?;
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(stage = "installed", "joint current product publication");
    publish_realm_security_view(index, state_store, account, guard).await?;
    Ok(())
}

async fn publish_realm_security_view(
    index: &crate::state::CurrentIndex,
    state_store: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    guard: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    guard()?;
    let realms = state_store.read(|store| {
        store
            .load()
            .realm_tree_projections
            .keys()
            .filter(|id| arkret_sdk::RealmId::new((*id).clone()).is_ok())
            .cloned()
            .collect::<Vec<_>>()
    });
    let (generation, states) = index.read_realm_mls_activations(account, &realms).await?;
    guard()?;
    state_store.write(|store| {
        guard()?;
        store.install_realm_security_view(account, generation, states)
    })?;
    Ok(())
}

/// Rows per bounded index read while installing the product view.
fn scope_rotate_realm_ids(
    response: &AccountFrameStep,
    state_store: &LocalStateStore,
) -> Vec<String> {
    let mut realm_ids = response
        .step
        .realm_projections
        .iter()
        .filter(|(_, body)| realm_projection_is_durable(body))
        .map(|(realm_id, _)| realm_id.clone())
        .collect::<BTreeSet<_>>();
    realm_ids.extend(
        state_store
            .all_move_submissions()
            .into_iter()
            .filter(|record| {
                record.kind == "mls_member_remove"
                    && record.state == crate::state::MoveSubmissionState::PendingMlsBinding
            })
            .map(|record| record.realm_id),
    );
    realm_ids.into_iter().collect()
}

async fn refresh_local_device_authoring_authority(
    http: &arkret_sdk::http_client::Client,
    ctx: &SyncEngineContext,
) -> anyhow::Result<()> {
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("active device signer is unavailable during refresh"))?;
    anyhow::ensure!(
        signer.device_id() == Some(ctx.device_id.as_str()),
        "active signer device differs from the account-sync device"
    );
    let signer_did = arkret_sdk::Did::new(signer.signer_did().to_owned())?;
    anyhow::ensure!(
        arkret_sdk::project_did_to_core_id(&signer_did)? == ctx.principal_id,
        "active signer principal differs from the account-sync principal"
    );
    let public_key = signer
        .public_key_multibase()
        .ok_or_else(|| anyhow::anyhow!("active endpoint signer has no public key"))?;
    let expected_key = format!("did:key:{public_key}");

    // A device-list notification fences retained authoring evidence before
    // the next exact keys/query refresh installs the current device root.
    let session_epoch = crate::identity::device_directory::session_cache_epoch();
    crate::identity::device_directory::fence_device_refresh();
    crate::identity::authoring_generation::reset_verified_authoring_generations();
    ctx.state_store
        .write(|store| store.set_device_authoring_authority(None));
    let device_cache_epoch = crate::identity::device_directory::cache_epoch();
    let outcome =
        crate::transport::keys::query_keys(http, &ctx.account.authority, ctx.device_id.as_str())
            .await?;
    let device_id = arkret_sdk::DeviceId::new(ctx.device_id.clone())?;
    anyhow::ensure!(
        crate::identity::device_directory::session_cache_epoch() == session_epoch
            && crate::event_signer::active_signer()
                .is_some_and(|active| std::sync::Arc::ptr_eq(&active, &signer))
            && crate::secure_key_store::active_device_seed_scope().is_some_and(|scope| {
                scope.authority == ctx.account.authority && scope.device_id == device_id
            })
            && ctx
                .state_store
                .read(|store| store.active_authority() == Some(ctx.account.authority.clone())),
        "device-list refresh crossed its session or authority fence"
    );
    anyhow::ensure!(
        outcome
            .devices_for(&ctx.account.authority)
            .and_then(|devices| devices.get(&device_id))
            .map(|record| record.device_projection.device_signing_key_did.as_str())
            == Some(expected_key.as_str()),
        "refreshed device projection does not match the active signer"
    );
    let generation =
        crate::identity::authoring_generation::principal_authoring_generation_from_keys(
            &outcome,
            &ctx.account.authority,
            ctx.device_id.as_str(),
        )?
        .ok_or_else(|| {
            anyhow::anyhow!("refreshed device projection has no active authoring generation")
        })?;
    let persisted =
        crate::identity::device_directory::persisted_device_authoring_authority_from_outcome(
            &outcome,
            &ctx.account.authority,
            &device_id,
            generation,
        )
        .ok_or_else(|| anyhow::anyhow!("refreshed device authoring evidence is unavailable"))?;
    anyhow::ensure!(
        crate::identity::device_directory::restore_persisted_device_authoring_authority(
            device_cache_epoch,
            &ctx.account.authority,
            &device_id,
            &persisted,
        ),
        "refreshed device authoring evidence lost its cache epoch"
    );
    ctx.state_store
        .write(|store| store.set_device_authoring_authority(Some(persisted)));
    Ok(())
}

const REMOVAL_SCOPES_PER_PASS: usize = 4;

/// Session-local scheduling coordinates, never reusable authorization.
#[derive(Default)]
struct RemovalSchedule {
    pending: BTreeSet<arkret_sdk::RealmId>,
    last_realm: Option<arkret_sdk::RealmId>,
    scopes: std::collections::BTreeMap<arkret_sdk::RealmId, RemovalScopeRound>,
}
#[derive(Default)]
struct RemovalScopeRound {
    next: usize,
    empty: std::collections::BTreeMap<String, String>,
}
impl RemovalSchedule {
    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
    fn next_realm(&mut self, ids: &[String]) -> Option<arkret_sdk::RealmId> {
        self.pending.extend(
            ids.iter()
                .filter_map(|id| arkret_sdk::RealmId::new(id.clone()).ok()),
        );
        let next = self
            .pending
            .iter()
            .find(|id| self.last_realm.as_ref().is_none_or(|last| *id > last))
            .or_else(|| self.pending.first())
            .cloned()?;
        self.last_realm = Some(next.clone());
        Some(next)
    }
}

fn removal_scope_stamp(
    store: &LocalStateStore,
    scope: &arkret_sdk::ScopeRef,
    desired_members: &BTreeSet<arkret_sdk::ActorId>,
) -> Option<String> {
    let checkpoint = store.mls_checkpoint_for_scope(scope)?;
    let base =
        match store.mls_group_state_ref_for_scope(scope, &checkpoint.group_id, checkpoint.epoch) {
            Ok(base) => base,
            Err(_) => {
                tracing::warn!(
                    "MLS reconciliation checkpoint has no accepted group-state reference"
                );
                return None;
            }
        };
    let Some(current) = store.current_mls_group_for_scope(scope) else {
        tracing::warn!("MLS reconciliation verified current group result is unavailable");
        return None;
    };
    if current.effective_scope != *scope
        || current.epoch != checkpoint.epoch
        || current.current_mls_commit_event_ref != base
        || current.current_key_access_revision != current.covered_key_access_revision
    {
        tracing::warn!(
            scope_matches = current.effective_scope == *scope,
            epoch_matches = current.epoch == checkpoint.epoch,
            commit_matches = current.current_mls_commit_event_ref == base,
            key_access_covered =
                current.current_key_access_revision == current.covered_key_access_revision,
            "MLS reconciliation current result does not match local checkpoint"
        );
        return None;
    }
    arkret_sdk::canonical::canonical_sha256(&(
        checkpoint,
        base,
        current.current_key_access_revision,
        desired_members,
    ))
    .ok()
}

/// Compute the actors that still occupy verified MLS leaves but no longer
/// belong to the complete Station-projected desired roster.  The desired
/// roster is only a reconciliation trigger: the MLS runtime derives the exact
/// leaves from the restored group's verified bindings and the governing
/// Station validates the resulting public tree on submission.
fn removal_targets(
    group_members: impl IntoIterator<Item = arkret_sdk::ActorId>,
    desired_members: &BTreeSet<arkret_sdk::ActorId>,
) -> Vec<arkret_sdk::ActorId> {
    let mut targets = group_members
        .into_iter()
        .filter(|actor| !desired_members.contains(actor))
        .collect::<Vec<_>>();
    targets.sort();
    targets.dedup();
    targets
}

#[cfg(test)]
mod removal_schedule_tests {
    use super::*;

    const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

    fn pending_schedule(realm: &arkret_sdk::RealmId) -> RemovalSchedule {
        let mut schedule = RemovalSchedule::default();
        schedule.pending.insert(realm.clone());
        schedule
    }

    #[test]
    fn incomplete_scope_inventory_does_not_create_removal_gate() {
        let realm = arkret_sdk::RealmId::new(REALM).unwrap();
        let mut store = crate::state::isolated_store_for_tests("incomplete-removal-inventory");
        let mut schedule = pending_schedule(&realm);
        finish_removal_scope_round(&mut store, &realm, &[], &mut schedule, false);
        assert!(
            schedule.has_pending(),
            "incomplete discovery still needs a retry"
        );
        assert!(
            !store.realm_has_pending_mls_binding(REALM),
            "incomplete inventory is not evidence of a member-removal obligation"
        );
        assert!(store.all_move_submissions().is_empty());
    }

    #[test]
    fn incomplete_scope_inventory_preserves_existing_member_removal_gate() {
        let realm = arkret_sdk::RealmId::new(REALM).unwrap();
        let mut store = crate::state::isolated_store_for_tests("existing-removal-inventory");
        let original = store.record_move_submission(
            "actual-remove",
            REALM,
            "mls_member_remove",
            crate::state::MoveSubmissionState::PendingMlsBinding,
            Some("accepted membership removal still needs its MLS transition".into()),
            None,
        );
        let mut schedule = pending_schedule(&realm);
        finish_removal_scope_round(&mut store, &realm, &[], &mut schedule, false);
        assert!(schedule.has_pending());
        assert!(store.realm_has_pending_mls_binding(REALM));
        assert_eq!(
            store.all_move_submissions(),
            vec![original],
            "discovery neither clears the real gate nor manufactures another removal"
        );
    }

    #[test]
    fn removal_round_requires_every_exact_covered_stamp_before_clearing_real_gate() {
        let realm = arkret_sdk::RealmId::new(REALM).unwrap();
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let group = scope.canonical_mls_group_id().unwrap();
        let base =
            arkret_sdk::EventId::new("ak:event:AZEvldDJcWI9IRHqP2BMibDDfc59Ax_LwrbsrQmeD6Ml")
                .unwrap();
        let mut store = crate::state::isolated_store_for_tests("covered-removal-inventory");
        // Local bookkeeping fixture, not a claim of cryptographic admission.
        store
            .save_mls_checkpoint_for_scope(
                &scope,
                garth::mls::checkpoint::encrypt_state(
                    REALM,
                    &group,
                    1,
                    b"snapshot-bytes",
                    "secret",
                    &[1; 16],
                ),
            )
            .unwrap();
        store
            .record_mls_group_state_ref_for_scope(&scope, &group, 1, base)
            .unwrap();
        crate::test_support::install_accepted_mls_group_at_epoch(&mut store, &scope, 1, 7);
        let desired = BTreeSet::new();
        let stamp = removal_scope_stamp(&store, &scope, &desired).unwrap();
        let mut schedule = pending_schedule(&realm);
        schedule
            .scopes
            .entry(realm.clone())
            .or_default()
            .empty
            .insert(group.to_string(), stamp);
        store.record_move_submission(
            "actual-remove",
            REALM,
            "mls_member_remove",
            crate::state::MoveSubmissionState::PendingMlsBinding,
            None,
            None,
        );
        let scopes = vec![(scope.clone(), desired)];
        let mut entries = store.realm_current_state_entries(REALM);
        let arkret_wire::CurrentState::Value { value, .. } = &mut entries[0];
        value["covered_key_access_revision"] = serde_json::json!("6");
        crate::test_support::install_current_entries(&mut store, REALM, entries);
        finish_removal_scope_round(&mut store, &realm, &scopes, &mut schedule, true);
        assert!(
            store.realm_has_pending_mls_binding(REALM),
            "a stale empty stamp cannot clear the gate"
        );
        assert!(schedule.has_pending());
        crate::test_support::install_accepted_mls_group_at_epoch(&mut store, &scope, 1, 7);
        finish_removal_scope_round(&mut store, &realm, &scopes, &mut schedule, true);
        assert!(!store.realm_has_pending_mls_binding(REALM));
        assert!(!schedule.has_pending());
    }

    #[test]
    fn pending_realm_round_robin_does_not_starve_later_realms() {
        let first = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned();
        let second = "ak:realm:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1".to_owned();
        let mut schedule = RemovalSchedule::default();
        let a = schedule.next_realm(&[first, second]).unwrap();
        let b = schedule.next_realm(&[]).unwrap();
        assert_ne!(a, b);
        assert_eq!(schedule.next_realm(&[]), Some(a.clone()));
        schedule.pending.remove(&a);
        assert_eq!(schedule.next_realm(&[]), Some(b));
    }

    #[test]
    fn removal_targets_keep_complete_actor_ids_and_remove_only_extras() {
        let station =
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap();
        let kept = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:kept.example".to_owned()).unwrap(),
            station.clone(),
        ));
        let removed = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:removed.example".to_owned()).unwrap(),
            station,
        ));
        let desired = BTreeSet::from([kept.clone()]);

        assert_eq!(
            removal_targets([removed.clone(), kept, removed.clone()], &desired,),
            vec![removed]
        );
    }

    #[test]
    fn empty_removal_stamp_requires_exact_covered_station_current() {
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
        };
        let group_id = scope.canonical_mls_group_id().unwrap();
        let base =
            arkret_sdk::EventId::new("ak:event:AZEvldDJcWI9IRHqP2BMibDDfc59Ax_LwrbsrQmeD6Ml")
                .unwrap();
        let mut store = crate::state::isolated_store_for_tests("removal-empty-stamp");
        let checkpoint = garth::mls::checkpoint::encrypt_state(
            REALM,
            &group_id,
            1,
            b"snapshot-bytes",
            "secret",
            &[1; 16],
        );
        store
            .save_mls_checkpoint_for_scope(&scope, checkpoint)
            .unwrap();
        store
            .record_mls_group_state_ref_for_scope(&scope, &group_id, 1, base)
            .unwrap();
        let desired = BTreeSet::new();

        assert!(removal_scope_stamp(&store, &scope, &desired).is_none());
        crate::test_support::install_accepted_mls_group_at_epoch(&mut store, &scope, 1, 7);
        assert!(removal_scope_stamp(&store, &scope, &desired).is_some());

        let mut entries = store.realm_current_state_entries(REALM);
        let arkret_wire::CurrentState::Value { value, .. } = &mut entries[0];
        value["covered_key_access_revision"] = serde_json::json!(6);
        crate::test_support::install_current_entries(&mut store, REALM, entries);
        assert!(removal_scope_stamp(&store, &scope, &desired).is_none());
    }
}

fn finish_removal_scope_round(
    store: &mut LocalStateStore,
    realm: &arkret_sdk::RealmId,
    relevant_scopes: &[(arkret_sdk::ScopeRef, BTreeSet<arkret_sdk::ActorId>)],
    scheduling: &mut RemovalSchedule,
    all_reconciled: bool,
) {
    let round = scheduling.scopes.entry(realm.clone()).or_default();
    let complete = all_reconciled
        && relevant_scopes.iter().all(|(scope, desired_members)| {
            let Ok(group) = scope.canonical_mls_group_id() else {
                return false;
            };
            removal_scope_stamp(store, scope, desired_members)
                .is_some_and(|stamp| round.empty.get(group.as_str()) == Some(&stamp))
        });
    if complete {
        store.resolve_member_remove_mls_bindings(realm.as_str());
        scheduling.pending.remove(realm);
        scheduling.scopes.remove(realm);
    } else {
        // Discovery may be incomplete while an Add or a private epoch catches
        // up. Keep the scheduled retry without inventing a member Remove.
        // Existing membership gates are cleared only by the exact stamps above.
        tracing::debug!(%realm, "MLS scope inventory remains pending; existing membership gates unchanged");
    }
}

/// Fence every asynchronous reconciliation boundary, including local installation.
fn removal_session_current(
    start_generation: u64,
    generation: &crate::runtime::input::ValueReader<u64>,
    ctx: &SyncEngineContext,
) -> bool {
    generation.get() == start_generation
        && ctx
            .state_store
            .read(|store| store.active_authority())
            .as_ref()
            == Some(&ctx.account.authority)
        && crate::secure_key_store::active_device_seed_scope().is_some_and(|scope| {
            scope.authority == ctx.account.authority && scope.device_id == ctx.account.device_id
        })
}

/// Reconcile occupied RFC MLS leaves with the authenticated Station. Local
/// membership projections are never negative authority for an MLS Remove.
fn removal_schedule_lock(
    schedule: &std::sync::Mutex<RemovalSchedule>,
) -> Option<std::sync::MutexGuard<'_, RemovalSchedule>> {
    match schedule.lock() {
        Ok(guard) => Some(guard),
        Err(error) => {
            tracing::error!(%error, "MLS removal schedule is poisoned; reconciliation remains pending");
            None
        }
    }
}

async fn run_realm_membership_removal_pass(
    http: &arkret_sdk::http_client::Client,
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: &SyncEngineContext,
    realm_ids: &[String],
    schedule: &std::sync::Mutex<RemovalSchedule>,
) {
    if !removal_session_current(start_generation, &generation, ctx) {
        return;
    }
    let api = TransportClient::from_http(
        http.clone(),
        crate::transport::RequestContext::new(ctx.token.get()),
    );
    let authority = &ctx.account.authority;
    let device = &ctx.account.device_id;
    let Some(realm) =
        removal_schedule_lock(schedule).and_then(|mut schedule| schedule.next_realm(realm_ids))
    else {
        return;
    };
    {
        if !removal_session_current(start_generation, &generation, ctx) {
            return;
        }
        let realm_desired_members = ctx
            .state_store
            .read(|store| store.complete_joined_member_hint_for_realm(realm.as_str()));
        if !matches!(realm_desired_members, Ok(Some(_))) {
            tracing::warn!("MLS reconciliation requires a complete verified membership cut");
        }
        let mut scopes = Vec::new();
        if let Ok(Some(desired_members)) = realm_desired_members.as_ref() {
            scopes.push((
                arkret_sdk::ScopeRef::Realm {
                    realm_id: realm.clone(),
                },
                desired_members.clone(),
            ));
        }
        let mut all_reconciled = matches!(realm_desired_members, Ok(Some(_)));
        let relevant_scopes = scopes
            .into_iter()
            .filter(|(scope, _)| {
                ctx.state_store
                    .read(|store| store.mls_checkpoint_for_scope(scope).is_some())
            })
            .collect::<Vec<_>>();
        let selected_scopes = {
            let Some(mut scheduling) = removal_schedule_lock(schedule) else {
                return;
            };
            let round = scheduling.scopes.entry(realm.clone()).or_default();
            let count = relevant_scopes.len();
            if count == 0 {
                Vec::new()
            } else {
                let start = round.next % count;
                let selected = (0..count.min(REMOVAL_SCOPES_PER_PASS))
                    .map(|offset| relevant_scopes[(start + offset) % count].clone())
                    .collect::<Vec<_>>();
                round.next = (start + selected.len()) % count;
                selected
            }
        };
        for scope in selected_scopes {
            if !removal_session_current(start_generation, &generation, ctx) {
                return;
            }
            let (scope, desired_members) = scope;
            if ctx
                .state_store
                .read(|store| store.mls_checkpoint_for_scope(&scope).is_none())
            {
                continue;
            }
            let secure = crate::secure_key_store::default_secure_key_store("inkson");
            let Some(group_members) = ctx.state_store.read(|store| {
                crate::mls::runtime::mls_group_member_actor_ids_for_effective_scope(
                    store,
                    secure.as_ref(),
                    realm.as_str(),
                    authority,
                    device,
                )
            }) else {
                all_reconciled = false;
                tracing::debug!(%realm, "verified MLS roster is not ready for removal reconciliation");
                continue;
            };
            let targets = removal_targets(group_members, &desired_members);
            if targets.is_empty() {
                let stamp = ctx
                    .state_store
                    .read(|store| removal_scope_stamp(store, &scope, &desired_members));
                if let Some(stamp) = stamp {
                    let Ok(group) = scope.canonical_mls_group_id() else {
                        all_reconciled = false;
                        continue;
                    };
                    let Some(mut scheduling) = removal_schedule_lock(schedule) else {
                        return;
                    };
                    scheduling
                        .scopes
                        .entry(realm.clone())
                        .or_default()
                        .empty
                        .insert(group.to_string(), stamp);
                } else {
                    all_reconciled = false;
                }
                continue;
            }
            let frozen = match ctx.state_store.read(|store| {
                crate::mls::membership_removal::MembershipRemovalSnapshot::capture(
                    store,
                    scope.clone(),
                    targets,
                )
            }) {
                Ok(value) => value,
                Err(error) => {
                    all_reconciled = false;
                    tracing::debug!(%realm, %error, "MLS removal snapshot is not ready");
                    continue;
                }
            };
            let submitted = async {
                let fence = || -> anyhow::Result<()> {
                    anyhow::ensure!(
                        removal_session_current(start_generation, &generation, ctx),
                        "MLS removal account session changed"
                    );
                    ctx.state_store
                        .read(|store| frozen.ensure_current(store))
                        .map_err(anyhow::Error::msg)
                };
                fence()?;
                let local = ctx.state_store.read(Clone::clone);
                let draft = crate::mls::membership_removal::build_remove_scope_rotate_draft(
                    &local,
                    secure.as_ref(),
                    authority,
                    device,
                    &frozen,
                )
                .map_err(anyhow::Error::msg)?;
                fence()?;
                let submitter = api
                    .event_submitter()?
                    .with_authority(authority.clone())
                    .with_state_store(ctx.state_store.clone());
                let authored = submitter
                    .author_for_direct_submission(&draft.commit_event)
                    .await?;
                fence()?;
                submitter
                    .submit_mls_commit(
                        authored,
                        Vec::new(),
                        device.clone(),
                        Vec::new(),
                        &ctx.state_store,
                        draft.public_material,
                        draft.staged_checkpoint,
                    )
                    .await?;
                Ok::<_, anyhow::Error>(draft.removed_actors.len())
            }
            .await;
            match submitted {
                Ok(removed_count) => {
                    tracing::info!(%realm, ?scope, removed_count, "MLS member-removal commit accepted");
                    // Preserve the existing one-Commit-per-pass write bound.
                    return;
                }
                Err(error) => {
                    all_reconciled = false;
                    if !removal_session_current(start_generation, &generation, ctx) {
                        return;
                    }
                    ctx.state_store.write(|store| {
                        store.record_move_submission(
                            format!("mls-removal:{}:{}", realm, frozen.mls_group_id),
                            realm.to_string(),
                            "mls_member_remove",
                            crate::state::MoveSubmissionState::PendingMlsBinding,
                            Some(
                                "MLS membership reconciliation is unavailable; retry required"
                                    .to_owned(),
                            ),
                            None,
                        );
                    });
                    let error = crate::transport::auth::classify_api_call_error(error).await;
                    tracing::debug!(%realm, error = %error.display_diagnostic(), "MLS removal remains pending");
                }
            }
        }
        if removal_session_current(start_generation, &generation, ctx) {
            let Some(mut scheduling) = removal_schedule_lock(schedule) else {
                return;
            };
            ctx.state_store.write(|store| {
                finish_removal_scope_round(
                    store,
                    &realm,
                    &relevant_scopes,
                    &mut scheduling,
                    all_reconciled,
                );
            });
        }
    }
}

/// Background idle self-preservation commit driver.
///
/// Walks persisted MLS Realm snapshots and submits at most one due
/// self-update commit per pass. The snapshot is persisted only after
/// server acceptance, matching the send path and epoch-rotation button.
async fn run_idle_self_update_pass(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: &SyncEngineContext,
) {
    if generation.get() != start_generation {
        return;
    }
    let base = ctx.account.server_url.as_str().to_owned();
    let token = ctx.token.get();
    let actor_id = ctx.account.principal_id().to_string();
    let authority = ctx.account.authority.clone();
    let device_id = ctx.account.device_id.clone();
    if base.trim().is_empty()
        || token.trim().is_empty()
        || actor_id.is_empty()
        || device_id.as_str().is_empty()
    {
        return;
    }
    let now = crate::clock::now_utc();
    let realm_ids: Vec<String> = ctx
        .state_store
        .read(|store| store.mls_local_checkpoints().into_keys().collect());
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    for realm_id in realm_ids {
        // Re-check cancellation between Realms: a logout / profile rotation
        // mid-pass must not keep minting commits under the dead generation.
        if generation.get() != start_generation {
            return;
        }
        // Build the gated idle commit under a read borrow. `Ok(None)` is the
        // overwhelmingly common case (Realm not yet due / before this member's
        // jitter slot / a pending commit already suppresses it).
        let built = ctx.state_store.read(|store| {
            crate::mls::runtime::build_idle_self_update_commit(
                store,
                secure_store.as_ref(),
                &realm_id,
                &authority,
                &actor_id,
                &device_id,
                now,
            )
            .map_err(|err| err.user_message())
        });
        let built = match built {
            Ok(None) => Ok(None),
            Ok(Some(staged)) => {
                let local_state = ctx.state_store.read(Clone::clone);
                crate::mls::group_events::mls_commit_event_from_store(
                    &local_state,
                    &realm_id,
                    &ctx.account.authority,
                    &staged,
                )
                .map(|event| {
                    Some((
                        event,
                        staged.envelope.epoch,
                        staged.public_material,
                        staged.staged_checkpoint,
                    ))
                })
            }
            Err(error) => Err(error),
        };
        let (commit_event, next_epoch, public_material, snapshot) = match built {
            Ok(Some(parts)) => parts,
            Ok(None) => continue,
            Err(err) => {
                // Soft failure (missing secret, build error): log once and move
                // on. Local state is untouched; the next pass retries.
                tracing::debug!(
                    %realm_id,
                    error = %err,
                    "sync_engine: idle §5.6 self-update build skipped",
                );
                continue;
            }
        };
        // Freeze the exact signed Commit and private candidate atomically,
        // then install only its verified acceptance through the MLS lane.
        let submit_token = token.clone();
        let device = device_id.clone();
        let state = ctx.state_store.clone();
        let result =
            crate::transport::auth::with_authed_api(&base, submit_token, |api| async move {
                let submitter = api.event_submitter()?;
                let authored = submitter
                    .author_for_direct_submission(&commit_event)
                    .await?;
                anyhow::ensure!(
                    generation.get() == start_generation,
                    "idle MLS account session changed"
                );
                submitter
                    .submit_mls_commit(
                        authored,
                        Vec::new(),
                        device,
                        Vec::new(),
                        &state,
                        public_material,
                        snapshot,
                    )
                    .await
            })
            .await;
        match result {
            Ok(_) => {
                tracing::info!(%realm_id, epoch = next_epoch,
                    "sync_engine: idle MLS self-update accepted and installed");
                return;
            }
            Err(err) => {
                tracing::debug!(%realm_id, error = %err.display_diagnostic(),
                    "sync_engine: idle MLS submission remains subject to exact recovery");
                // The lane owns the frozen unit, including transient failures.
                // Never author a replacement while that transition is pending.
                return;
            }
        }
    }
}

/// MID-5: resolve the authoritative device signing key for every
/// `ak.member.identity.update` asserter referenced by this sync response, so the
/// synchronous [`crate::identity::member_identity_store::MemberIdentityStore`] proof
/// verifier (which is cache-only and fail-closed) can validate the proofs. The
/// `(actor, device)` pair is derived from each proof's `verification_method`
/// (`did:method:identifier#device`); the controller MUST be the asserting actor.
/// Only keys missing from the cache are fetched from the authenticated account
/// Station.
async fn prefetch_member_identity_proof_keys<
    S: crate::mls::governance_proof::GovernanceProofStateStore,
>(
    api: &TransportClient,
    response: &AccountFrameStep,
    state_store: S,
) {
    let mut pairs = BTreeSet::<(String, String)>::new();
    for body in response.step.realm_projections.values() {
        collect_member_identity_proof_devices_from_value(body, 0, &mut pairs);
    }
    pairs.retain(|(actor, device)| {
        !matches!(
            crate::identity::device_directory::cached_device_signing_key(actor, device),
            crate::identity::device_directory::CacheLookup::Hit(_)
        )
    });
    if pairs.is_empty() {
        return;
    }
    let Some(authority) = state_store.with_read(|store| store.active_authority()) else {
        return;
    };
    for (actor, device) in pairs {
        if state_store
            .with_read(|store| store.active_authority())
            .as_ref()
            != Some(&authority)
        {
            return;
        }
        let _ = crate::identity::device_directory::resolve_device_signing_key(api, &actor, &device)
            .await;
    }
}

fn refresh_projection_events_from_sync_response(
    response: &AccountFrameStep,
    ctx: &SyncEngineContext,
) {
    let state_store = ctx.state_store.clone();
    let synced_projection_events = state_store.read(|store| {
        crate::state::projection::projection_events_from_sync_realms(
            &response.step.realm_projections,
            Some(store),
            Some((&ctx.account.authority, &ctx.account.device_id)),
        )
    });
    for event in synced_projection_events {
        ctx.projection_sink
            .projection(ClientProjectionEvent::Account(event));
    }
}

fn rotate_live_device_id_after_revocation(
    live_device_id: &crate::runtime::input::ValueCell<String>,
) {
    live_device_id.set(crate::config::new_device_id());
}

/// Freeze the current account state and wait until IndexedDB confirms the
/// corresponding queue sequence before performing a destructive remote ACK.
async fn await_account_state_durable(
    ctx: &SyncEngineContext,
    operation: &str,
) -> anyhow::Result<()> {
    let barrier = ctx
        .state_store
        .read(|store| store.begin_durable_flush())
        .map_err(|error| anyhow::anyhow!("begin durable {operation}: {error}"))?;
    barrier
        .wait()
        .await
        .map_err(|error| anyhow::anyhow!("persist {operation}: {error}"))
}

async fn process_to_device_delivery(
    api: &TransportClient,
    response: Option<&AccountFrameStep>,
    projector: &InksonAccountProjector,
) -> anyhow::Result<()> {
    let ctx = &projector.ctx;
    let key_clients = crate::transport::EndpointClients::from_http(api.sdk_http_client()?);
    let keys = key_clients.keys();
    let check_session = || -> anyhow::Result<()> {
        anyhow::ensure!(
            projector.fence(),
            "device pull outlived the active Account session"
        );
        Ok(())
    };
    let cursor = if let Some(response) = response {
        if !response.to_device().is_empty()
            && to_device_window_safe_for_ingest_ack(response.to_device_window())
            && let Some(token) = response.to_device_ack_token()
        {
            // project_frame has already awaited this frame's durable write.
            check_session()?;
            keys.ack_device_messages(token).await?;
        }
        response.to_device_backfill_cursor()
    } else {
        Some(String::new())
    };
    drain_device_pages(
        cursor,
        async |after| {
            check_session()?;
            keys.receive_device_messages_page(after, Some(TO_DEVICE_PAGE_LIMIT))
                .await
        },
        async |deliveries| {
            check_session()?;
            crate::mls::welcome_delivery::journal_recipient_batch(&ctx.state_store, deliveries)
                .await?;
            Ok(())
        },
        async |token| {
            check_session()?;
            keys.ack_device_messages(token).await?;
            Ok(())
        },
    )
    .await
}

async fn drain_device_pages(
    mut next: Option<String>,
    fetch: impl AsyncFn(Option<&str>) -> anyhow::Result<crate::models::DeviceMessagesGetResponseBody>,
    persist: impl AsyncFn(
        &[arkret_models_kernel::device_messages::RecipientDelivery],
    ) -> anyhow::Result<()>,
    ack: impl AsyncFn(&str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    for _ in 0..MAX_TO_DEVICE_BACKFILL_PAGES {
        let Some(cursor) = next.take() else {
            return Ok(());
        };
        let page = fetch((!cursor.is_empty()).then_some(cursor.as_str())).await?;
        persist(&page.deliveries).await?;
        if !page.deliveries.is_empty()
            && !page.lost.unwrap_or(false)
            && let Some(token) = page.acknowledgement_token.as_deref()
        {
            ack(token).await?;
        }
        if !page.has_more {
            return Ok(());
        }
        next = Some(
            page.next_cursor
                .filter(|cursor| !cursor.is_empty())
                .ok_or_else(|| {
                    RecipientJournalError::Invalid("missing to-device next_cursor".into())
                })?,
        );
    }
    anyhow::bail!(
        "to-device backfill exceeded {MAX_TO_DEVICE_BACKFILL_PAGES} pages without finishing"
    )
}

/// Fold the realm's discussion timeline into the shared `raw_operations` log so
/// the Discussion tab projects local-first — no per-open realm backfill /
/// redecrypt — mirroring [`ingest_kanban_events`].
/// Returns the number of newly inserted / changed records. Stores only
/// ciphertext envelopes / tombstones (never decrypted plaintext); dedup is by
/// the message event id via `upsert_raw_operation`.
fn ingest_message_events_from_projection(
    store: &mut LocalStateStore,
    realm_id: &str,
    body: &Value,
) -> usize {
    ingest_message_projection_events(store, realm_id, &sync_realm_timeline_events(body))
}

pub(crate) fn ingest_moderation_events(
    store: &mut LocalStateStore,
    events: &[garth::ClientEvent],
) -> usize {
    let records =
        crate::state::projection::moderation_ops::moderation_operations_from_client_events(events);
    let mut changed = 0;
    for record in records {
        if store.upsert_raw_operation(record.operation_id, record.realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

/// Fold a batch of discussion message events into `raw_operations`. Shared by
/// the account-aggregate sync path (above) and the per-realm `events/subscribe`
/// engine ([`crate::realm_events_engine`]). A cross-member message omitted from
/// the account aggregate still lands locally through the Realm's durable event
/// stream; both paths dedupe by message Event id.
pub(crate) fn ingest_message_projection_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[Value],
) -> usize {
    if events.is_empty() {
        return 0;
    }
    let records =
        crate::state::projection::message_ops::message_operations_from_events(realm_id, events);
    let mut changed = 0;
    for record in records {
        if store.upsert_raw_operation(record.operation_id, record.realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

pub(crate) fn ingest_message_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[garth::ClientEvent],
) -> usize {
    let records = crate::state::projection::message_ops::message_operations_from_client_events(
        realm_id, events,
    );
    let mut changed = 0;
    for record in records {
        if store.upsert_raw_operation(record.operation_id, record.realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

/// Fold a batch of realm events into the local kanban `raw_operations` overlay,
/// returning the number of records that were newly inserted / changed. Shared
/// by the account-aggregate sync path (above) and the per-realm
/// `events/subscribe` engine ([`crate::realm_events_engine`]) so both sources
/// dedupe through the same `operation_id` upsert. Events are the projection
/// event JSON shape (`event_kind` / `payload` / `operation_id`), matching both
/// `account.subscribe` `state.events[]` and `events/subscribe` Event frames.
#[cfg(test)]
pub(crate) fn ingest_kanban_projection_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[arkret_sdk::Event],
) -> usize {
    if events.is_empty() {
        return 0;
    }
    // Single ingest funnel: fold EVERY kanban-relevant kind (space.create,
    // strand.create, strand.update, strand.move/reorder, strand.archive/restore,
    // relation.*) into `raw_operations` so the event-sourced `project_board`
    // sees the full log. The prior code ingested only strand.update +
    // space.create, which silently dropped remote `ak.strand.create` — the
    // root cause of cross-member cards never appearing.
    let records = crate::state::projection::kanban_ops::kanban_operations_from_events(events);
    let mut changed = 0;
    for record in records {
        let operation_id = record.operation_id;
        let record_realm_id = record.realm_id.or_else(|| Some(realm_id.to_owned()));
        if store.upsert_raw_operation(operation_id, record_realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

pub(crate) fn ingest_kanban_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[garth::ClientEvent],
) -> usize {
    let records =
        crate::state::projection::kanban_ops::kanban_operations_from_client_events(events);
    let mut changed = 0;
    for record in records {
        let operation_id = record.operation_id;
        let record_realm_id = record.realm_id.or_else(|| Some(realm_id.to_owned()));
        if store.upsert_raw_operation(operation_id, record_realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

// Internal ingest-dispatch enum: each value is constructed from one Event and
// consumed immediately, so boxing the larger variant would only add an
// allocation per membership Event without changing layout anywhere durable.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
enum LocalMembershipEvent {
    MemberState(arkret_sdk::MembershipPayload),
    InviteCreate(arkret_sdk::InviteCreatePayload),
    InviteAccept(arkret_sdk::InviteAcceptPayload),
    RealmInviteLinkAccept(arkret_sdk::RealmInviteLinkAcceptPayload),
}

impl LocalMembershipEvent {
    fn from_sdk_event(event: &arkret_sdk::Event) -> Option<Self> {
        Some(match &event.kind {
            arkret_sdk::EventKind::MemberState => Self::MemberState(
                event
                    .typed_payload::<arkret_wire::event_spec::MemberState>()
                    .ok()?,
            ),
            arkret_sdk::EventKind::InviteAccept => Self::InviteAccept(
                event
                    .typed_payload::<arkret_wire::event_spec::InviteAccept>()
                    .ok()?,
            ),
            arkret_sdk::EventKind::RealmInviteLinkAccept => Self::RealmInviteLinkAccept(
                event
                    .typed_payload::<arkret_wire::event_spec::RealmInviteLinkAccept>()
                    .ok()?,
            ),
            arkret_sdk::EventKind::InviteCreate => Self::InviteCreate(
                event
                    .typed_payload::<arkret_wire::event_spec::InviteCreate>()
                    .ok()?,
            ),
            _ => return None,
        })
    }

    fn record_value(&self, metadata: &LocalMembershipMetadata) -> Option<Value> {
        macro_rules! serialize_record {
            ($kind:ident, $payload:expr) => {
                serde_json::to_value(LocalMembershipRecord {
                    kind: arkret_sdk::EventKind::$kind,
                    operation_id: &metadata.operation_id,
                    event_id: &metadata.event_id,
                    invite_id: match self {
                        Self::InviteCreate(_) => Some(arkret_sdk::InviteId::from_event_id(
                            &arkret_sdk::EventId::new(metadata.event_id.clone()).ok()?,
                        )),
                        _ => None,
                    },
                    actor_id: &metadata.actor_id,
                    signing_device_id: metadata.signing_device_id.as_ref(),
                    created_at: &metadata.created_at,
                    write_state: "synced",
                    body: $payload,
                })
                .ok()
            };
        }
        match self {
            Self::MemberState(payload) => serialize_record!(MemberState, payload),
            Self::InviteCreate(payload) => serialize_record!(InviteCreate, payload),
            Self::InviteAccept(payload) => serialize_record!(InviteAccept, payload),
            Self::RealmInviteLinkAccept(payload) => {
                serialize_record!(RealmInviteLinkAccept, payload)
            }
        }
    }
}

#[derive(Serialize)]
struct LocalMembershipRecord<'a, T> {
    kind: arkret_sdk::EventKind,
    operation_id: &'a str,
    event_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    invite_id: Option<arkret_sdk::InviteId>,
    actor_id: &'a arkret_sdk::ActorId,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_device_id: Option<&'a arkret_sdk::DeviceId>,
    created_at: &'a str,
    write_state: &'static str,
    body: &'a T,
}

struct LocalMembershipMetadata {
    operation_id: String,
    event_id: String,
    actor_id: arkret_sdk::ActorId,
    signing_device_id: Option<arkret_sdk::DeviceId>,
    created_at: String,
}

fn membership_operation_from_event(event: &arkret_sdk::Event) -> Option<RawOperationRecord> {
    let local_event = LocalMembershipEvent::from_sdk_event(event)?;
    let operation_id = event.event_id.as_str().to_owned();
    let metadata = LocalMembershipMetadata {
        operation_id: operation_id.clone(),
        event_id: operation_id.clone(),
        // Keep the complete Account/Service actor. Reducing it to a principal
        // string loses the Station and cannot match the accepted invite route.
        actor_id: event.actor_id.clone(),
        signing_device_id: accepted_human_event_signing_device(event),
        created_at: arkret_sdk::canonical::format_timestamp_canonical(event.created_at),
    };
    let payload = local_event.record_value(&metadata)?;

    Some(RawOperationRecord {
        operation_id,
        realm_id: Some(event.realm_id()?.to_string()),
        received_at: event.created_at,
        payload,
    })
}

fn membership_operation_from_client_event(
    client_event: &garth::ClientEvent,
) -> Option<RawOperationRecord> {
    let event = match client_event {
        garth::ClientEvent::Message(message) => &message.event,
        garth::ClientEvent::Event(event) => event,
        _ => return None,
    };
    membership_operation_from_event(event)
}

pub(crate) fn ingest_membership_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[garth::ClientEvent],
) -> usize {
    let mut changed = 0;
    for record in events
        .iter()
        .filter_map(membership_operation_from_client_event)
    {
        let operation_id = record.operation_id;
        let record_realm_id = record.realm_id.or_else(|| Some(realm_id.to_owned()));
        if store.upsert_raw_operation(operation_id, record_realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

fn ingest_member_identity_events_from_projection(
    store: &mut LocalStateStore,
    realm_id: &str,
    body: &Value,
) {
    for source in [body.get("member_roster_entries")].into_iter().flatten() {
        let Some(items) = source.as_array() else {
            continue;
        };
        for entry in items {
            let Some(map) = entry.as_object() else {
                continue;
            };
            let Some(actor_id) = map.get("actor_id").and_then(|value| {
                serde_json::from_value::<arkret_sdk::ActorId>(value.clone()).ok()
            }) else {
                continue;
            };
            // Inline events have priority — they're complete envelopes.
            if let Some(events) = map.get("identity_events").and_then(Value::as_array) {
                store.ingest_member_identity_events(realm_id, &actor_id, events);
            }
        }
    }
}

/// Device authority invalidation preserves each account's Station binding.
fn invalidate_projected_device_directories(response: &AccountFrameStep, ctx: &SyncEngineContext) {
    let accounts = changed_device_accounts(&response.device_lists());
    if accounts.is_empty() {
        return;
    }
    for account in accounts {
        crate::identity::device_directory::invalidate_actor(&account.to_string());
    }
    // Publish after the durable frame and cache invalidation. New endpoints
    // need admission even when they do not change Realm membership.
    ctx.projection_sink
        .projection(ClientProjectionEvent::DeviceDirectoryChanged);
}

fn changed_device_accounts(
    changes: &AccountSubscribeDeviceListChanges,
) -> BTreeSet<arkret_sdk::AccountId> {
    changes
        .changed_ids
        .iter()
        .chain(&changes.left_ids)
        .filter_map(|actor| actor.as_account_id().cloned())
        .collect()
}

fn device_summary_revokes_local_device(
    viewer: &arkret_sdk::AccountView,
    account_id: &arkret_sdk::AccountId,
    device_id: &str,
) -> bool {
    if viewer.principal_id != account_id.principal_id {
        return false;
    }
    let mut matches = viewer
        .devices
        .iter()
        .filter(|device| device.device_id.as_str() == device_id);
    let Some(device) = matches.next() else {
        return false;
    };
    let exact_committed_revocation = device.revocation_states.as_ref().is_some_and(|states| {
        states.iter().any(|state| {
            let arkret_wire::AccountDeviceRevocationGateRecord::Revoked(revoked) = state else {
                return false;
            };
            revoked.account_id == *account_id
                && revoked.device_id == device.device_id
                && device.authorized_event_ref.as_ref()
                    == Some(&revoked.target_device_authorize_event_id)
        })
    });
    matches.next().is_none()
        && device.validate().is_ok()
        && device.status == arkret_sdk::DeviceSummaryStatus::Revoked
        && exact_committed_revocation
}

fn apply_notification_projection(
    store: &mut LocalStateStore,
    response: &AccountFrameStep,
    account_actor: &arkret_sdk::ActorId,
) -> anyhow::Result<()> {
    let joined = crate::state::projection::notifications::JoinedRealmIds::from_realm_entries(
        &response.step.realm_entries,
        account_actor,
    );
    store.apply_notification_frame(&response.frame, account_actor, &joined)
}

fn apply_account_data(
    store: &mut LocalStateStore,
    response: &AccountFrameStep,
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<Option<String>> {
    apply_account_data_entries(store, response.account_data(), authority)
}

pub(crate) fn apply_account_data_entries(
    store: &mut LocalStateStore,
    entries: &[arkret_sdk::Event],
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<Option<String>> {
    garth::validate_account_data_updates(
        entries,
        &arkret_sdk::ActorId::account(authority.clone()),
    )?;
    let mut synced_theme = None;
    for entry in entries {
        let Some(account_data_key) = entry.payload.get("key").and_then(Value::as_str) else {
            continue;
        };
        if arkret_sdk::notification_inbox_account_data_key_notification_id(account_data_key)
            .is_some()
        {
            store.apply_notification_inbox_event(authority, entry)?;
            continue;
        }
        match crate::sidecar::ingest_sidecar_view_state_account_data(
            store,
            authority,
            account_data_key,
            &entry.payload,
        ) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    "sync engine: ignoring malformed Sidecar view-state account_data: {error}"
                );
                continue;
            }
        }
        // Ak.client.ui_state — theme + avatar pointer.
        if account_data_key == AccountDataKey::CLIENT_UI_STATE {
            if entry.payload.get("tombstone").and_then(Value::as_bool) == Some(true) {
                if let Some(revision) = entry
                    .payload
                    .get("expected_server_revision")
                    .and_then(Value::as_u64)
                    .and_then(|revision| revision.checked_add(1))
                {
                    crate::account_data::install_navigation_preferences(
                        store,
                        &serde_json::json!({}),
                        revision,
                    );
                }
                continue;
            }
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            ) {
                Ok(content) => {
                    if let Some(revision) = entry
                        .payload
                        .get("expected_server_revision")
                        .and_then(Value::as_u64)
                        .and_then(|revision| revision.checked_add(1))
                    {
                        crate::account_data::install_navigation_preferences(
                            store, &content, revision,
                        );
                    }
                    let local_theme = store
                        .load_plain_local_data("theme")
                        .unwrap_or_else(|| "system".to_owned());
                    if let Some(remote_theme) =
                        crate::account_data::merge_client_ui_theme(&local_theme, &content)
                    {
                        store.save_plain_local_data("theme", remote_theme.clone());
                        synced_theme = Some(remote_theme);
                    }
                    if let Some(avatar_blob_ref) =
                        crate::account_data::avatar_blob_ref_from_client_ui(&content)
                    {
                        store.save_plain_local_data("avatar_blob_ref", avatar_blob_ref);
                    } else if crate::account_data::avatar_blob_ref_tombstoned_from_client_ui(
                        &content,
                    ) {
                        store.save_plain_local_data("avatar_blob_ref", "");
                    }
                }
                Err(error) => tracing::warn!(
                    "sync engine: ignoring undecryptable ak.client.ui_state: {error}"
                ),
            }
            continue;
        }
        // Ak.account.blocklist — personal block list.
        if account_data_key == AccountDataKey::PRESENCE_VISIBILITY {
            let Some(visibility) = crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .ok()
            .as_ref()
            .and_then(|content| content.get("presence_visibility"))
            .and_then(Value::as_str)
            .and_then(crate::state::PresenceVisibility::parse_wire) else {
                tracing::warn!(
                    "sync engine: ignoring malformed ak.presence.visibility account_data"
                );
                continue;
            };
            store.set_presence_visibility(visibility);
            continue;
        }
        // Ak.presence.preference — manual presence preference
        // (profiles-presence.md §3.6). The server stores only the standard
        // account-data AEAD envelope; decrypt before applying it locally.
        if account_data_key == AccountDataKey::PRESENCE_PREFERENCE {
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .and_then(|content| serde_json::from_value(content).map_err(Into::into))
            {
                Ok(preference) => store.set_presence_preference(preference),
                Err(error) => tracing::warn!(
                    "sync engine: ignoring undecryptable ak.presence.preference: {error}"
                ),
            }
            continue;
        }
        if account_data_key == AccountDataKey::PUSH_RULES {
            if entry.payload.get("tombstone").and_then(Value::as_bool) == Some(true) {
                store.install_verified_push_rules(None)?;
            } else if let Some(rules) = crate::notification_rules::verified_push_rules_update(
                authority,
                std::slice::from_ref(entry),
            ) {
                store.install_verified_push_rules(Some(rules))?;
            }
            continue;
        }
        if account_data_key == AccountDataKey::DND_SCHEDULE {
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            ) {
                Ok(content) => {
                    let mut current = store.notification_dnd_settings();
                    match chime::apply_dnd_update(&mut current, &content) {
                        Ok(()) => store.set_notification_dnd_settings(current),
                        Err(rejection) => tracing::warn!(
                            code = rejection.wire_code(),
                            reason = %rejection.reason,
                            "sync engine: ignoring invalid ak.dnd_schedule; retaining the last valid setting"
                        ),
                    }
                }
                Err(error) => {
                    tracing::warn!("sync engine: ignoring undecryptable ak.dnd_schedule: {error}")
                }
            }
            continue;
        }
        if account_data_key == AccountDataKey::ACCOUNT_BLOCKLIST {
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .and_then(|content| {
                let payload = crate::account_data::blocklist_payload_from_account_data(&content)
                    .map_err(anyhow::Error::msg)?;
                let accepted: arkret_sdk::AccountDataSetPayload =
                    serde_json::from_value(serde_json::to_value(&entry.payload)?)?;
                accepted.validate().map_err(anyhow::Error::msg)?;
                let revision = accepted
                    .expected_server_revision
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("blocklist accepted revision overflow"))?;
                Ok((revision, payload.entries))
            }) {
                Ok((revision, entries)) => {
                    store.set_client_blocklist(revision, entries);
                }
                Err(error) => {
                    store.invalidate_blocklist_freshness();
                    return Err(
                        error.context("blocklist catch-up cannot commit an undecryptable revision")
                    );
                }
            }
            continue;
        }
        // Ak.contacts.actor.<principal_key> — holder-private global petnames.
        if crate::account_data::principal_key_from_contact_remark_key(account_data_key).is_some() {
            if entry.payload.get("tombstone").and_then(Value::as_bool) == Some(true) {
                match crate::account_data::account_data_namespace_key(authority) {
                    Ok(namespace_key) => {
                        store
                            .remove_contact_remark_by_storage_key(&namespace_key, account_data_key);
                    }
                    Err(error) => tracing::warn!(
                        key = %account_data_key,
                        "sync engine: Contact petname tombstone cannot be applied: {error}",
                    ),
                }
                continue;
            }
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .and_then(|content| {
                let remark: crate::account_data::ContactRemark = serde_json::from_value(content)?;
                let namespace_key = crate::account_data::account_data_namespace_key(authority)?;
                remark
                    .validate_for_account_data_key(&namespace_key, account_data_key)
                    .map_err(anyhow::Error::msg)?;
                Ok(remark)
            }) {
                Ok(remark) => {
                    let principal_id = remark.subject.principal_id.to_string();
                    store.set_contact_remark(principal_id, remark);
                }
                Err(error) => {
                    tracing::warn!(
                        key = %account_data_key,
                        "sync engine: ignoring malformed Contact petname: {error}",
                    );
                }
            }
            continue;
        }
        // Ak.contacts.realm.<realm_id> — actor-private Realm remarks.
        let Some(realm_id) = crate::account_data::realm_id_from_realm_remark_key(account_data_key)
        else {
            continue;
        };
        match crate::account_data::decrypt_account_data_entry(
            authority,
            account_data_key,
            &entry.payload,
        )
        .and_then(|content| serde_json::from_value(content).map_err(Into::into))
        {
            Ok(remark) => store.set_realm_remark(realm_id.to_owned(), remark),
            Err(error) => {
                tracing::warn!(
                    "sync engine: ignoring malformed Realm remark for {realm_id}: {error}",
                );
            }
        }
    }
    Ok(synced_theme)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use serde_json::json;

    use super::*;

    fn test_delivery(page: usize) -> arkret_models_kernel::device_messages::RecipientDelivery {
        let device_message = serde_json::from_value(json!({
            "device_message_id": format!("ak:device_message:0196419b-0000-7000-8000-{page:012}"),

        "kind": "ak.secret.request",
        "sender_account_id": {
            "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
            "station_id": "ak:did_core:webvh:z6mkfixture:station.example"
        },
        "sender_device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
        "recipient_account_id": {
            "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
            "station_id": "ak:did_core:webvh:z6mkfixture:station.example"
        },
        "recipient_device_id": "ak:device:0196419b-0000-7000-8000-000000000002",
        "sent_at": "2026-07-17T00:00:00.000Z",
        "expires_at": "2099-07-17T00:10:00.000Z",
        "content": {
            "request_id": "txn-device-message-dedup",
            "secret_id": "example_mls_account_secret",
            "from_device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
            "recipient_hpke_public_key": "9CKz3Ai9iQz0kHhZcH0H2jqvS-LcQ0YjvKq3aH9mQ0U"
        }
            }))
        .unwrap();
        arkret_models_kernel::device_messages::RecipientDelivery::DeviceMessage { device_message }
    }

    #[tokio::test]
    async fn device_backfill_stops_at_first_failure_and_replays_without_duplicates() {
        use std::cell::Cell;
        for failure in [
            RecipientJournalError::Full("inbox"),
            RecipientJournalError::Conflict("message".into()),
            RecipientJournalError::Storage("disk".into()),
        ] {
            let failure = RefCell::new(Some(failure));
            let store = RefCell::new(temp_store("device-pages"));
            let page = Cell::new(0);
            let acknowledged = RefCell::new(Vec::new());
            for retry in [false, true] {
                page.set(0);
                let result = drain_device_pages(
                    Some(String::new()),
                    async |cursor| {
                        let number = page.get() + 1;
                        page.set(number);
                        assert_eq!(
                            cursor,
                            match number {
                                1 => None,
                                2 => Some("2"),
                                3 => Some("3"),
                                _ => panic!(),
                            }
                        );
                        Ok(crate::models::DeviceMessagesGetResponseBody {
                            deliveries: vec![test_delivery(number)],
                            acknowledgement_token: Some(format!("ack-{number}")),
                            next_cursor: (number < 3).then(|| (number + 1).to_string()),
                            has_more: number < 3,
                            lost: None,
                        })
                    },
                    async |items| {
                        if page.get() == 2
                            && let Some(err) = failure.borrow_mut().take()
                        {
                            return Err(err.into());
                        }
                        let barrier = {
                            let mut store = store.borrow_mut();
                            store.ingest_recipient_deliveries(items)?;
                            store.begin_durable_flush()?
                        };
                        barrier.wait().await?;
                        Ok(())
                    },
                    async |token: &str| {
                        acknowledged.borrow_mut().push(token.to_owned());
                        Ok(())
                    },
                )
                .await;
                if !retry {
                    assert!(result.unwrap_err().is::<RecipientJournalError>());
                    assert_eq!(page.get(), 2);
                    assert_eq!(*acknowledged.borrow(), ["ack-1"]);
                    assert_eq!(store.borrow().to_device_inbox().len(), 1);
                } else {
                    result.unwrap();
                    assert_eq!(*acknowledged.borrow(), ["ack-1", "ack-1", "ack-2", "ack-3"]);
                    assert_eq!(store.borrow().to_device_inbox().len(), 3);
                }
            }
        }
    }

    #[test]
    fn device_backfill_capacity_never_evicts_unprocessed_inbox_rows() {
        let mut store = temp_store("device-capacity");
        let mut state = store.load();
        state.to_device_inbox = vec![json!({"retained":true}); 512].into();
        store.save(state);
        assert!(matches!(
            store.ingest_recipient_deliveries(&[test_delivery(1)]),
            Err(RecipientJournalError::Full(_))
        ));
        assert_eq!(store.to_device_inbox().len(), 512);
        assert!(store.load().to_device_receipts.is_empty());
    }

    fn retired_account_attempt() -> (InksonAccountProjector, AccountTransportProvider) {
        use crate::runtime::input::{StateStoreHandle, ValueCell, ValueReader};
        let store = crate::state::isolated_store_for_tests("retired-account-attempt");
        let blocklist_catchup = store.begin_blocklist_catchup();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
        let read = shared.clone();
        let write = shared.clone();
        let state_store = StateStoreHandle::new(
            move |read_fn| read_fn(&read.lock().unwrap()),
            move |write_fn| write_fn(&mut write.lock().unwrap()),
        );
        let account =
            crate::test_support::AccountFixture::new("ak:did_core:web:retired-sync.example")
                .build();
        let session =
            crate::runtime::session::SessionCoordinator::new(|| Box::pin(std::future::pending()));
        let effect = crate::runtime::effects::EffectRegistry::default().register(
            crate::runtime::effects::EffectKey {
                owner: crate::runtime::effects::EffectOwner::Session,
                name: "retired-sync-reader".into(),
                generation: 1,
            },
        );
        let ctx = SyncEngineContext {
            token: ValueReader::new(|| panic!("retired token reader was evaluated")),
            state_store,
            principal_id: account.principal_id().clone(),
            device_id: account.device_id.to_string(),
            account,
            live_device_id: ValueCell::new(|| panic!("retired device"), |_| {}, |_| {}),
            selected_realm_id: ValueReader::new(|| panic!("retired Realm")),
            websocket_rail: Default::default(),
            realm_live_epoch: ValueCell::new(|| panic!("retired epoch"), |_| {}, |_| {}),
            session,
            client_runtime: crate::client_core::InksonClientRuntime::from_state_adapter(
                crate::client_core::InksonLocalStateStoreAdapter::from_shared_store(shared),
            ),
            effect,
            projection_sink: Default::default(),
        };
        let provider = AccountTransportProvider {
            session_generation: ctx.session.generation(),
            ctx: ctx.clone(),
            generation: ValueReader::new(|| panic!("disposed generation reader")),
            start_generation: 1,
        };
        let http = TransportClient::unauthenticated("https://retired-sync.example")
            .unwrap()
            .sdk_http_client()
            .unwrap();
        let projector = InksonAccountProjector {
            blocklist_catchup,
            session_generation: ctx.session.generation(),
            ctx,
            generation: ValueReader::new(|| panic!("disposed generation reader")),
            start_generation: 1,
            request_filter: None,
            selected_detail_invalidation_revision: 0,
            control: SubscriptionControl::default(),
            current_index: tokio::sync::Mutex::new(None),
            station_cas_projection: std::sync::Arc::new(
                tokio::sync::Mutex::new(Default::default()),
            ),
            pending_device_pull: Default::default(),
            removal_schedule: std::sync::Mutex::new(Default::default()),
            private_subscription: Default::default(),
            read_cursor_baseline: Default::default(),
            recovery_history: tokio::sync::Mutex::new(None),
            transport: crate::transport::websocket_rail::StreamRail::select(
                &crate::transport::websocket_rail::WebSocketRail::default(),
                crate::client_core::InksonAccountTransport::new(http),
            ),
        };
        (projector, provider)
    }

    #[test]
    fn sidecar_subscription_excludes_its_public_project_and_control_stream() {
        let (mut projector, _) = retired_account_attempt();
        let realm = |byte| {
            arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [byte; 32],
            ))
        };
        let source = realm(1);
        let private = arkret_sdk::StreamRef::Realm { realm_id: realm(2) };
        projector.request_filter = Some(AccountFilter {
            realm_ids: Some(vec![source.clone()]),
            stream_refs: Some(vec![
                arkret_sdk::StreamRef::Realm { realm_id: source },
                arkret_sdk::StreamRef::RealmControl { realm_id: realm(2) },
                private.clone(),
            ]),
            ..Default::default()
        });
        assert_eq!(projector.selected_private_stream(), Some(&private));
        projector
            .request_filter
            .as_mut()
            .unwrap()
            .stream_refs
            .as_mut()
            .unwrap()
            .pop();
        assert!(projector.selected_private_stream().is_none());
    }

    #[test]
    fn cancelled_account_attempt_never_reads_disposed_view_signals() {
        let (projector, provider) = retired_account_attempt();
        projector.ctx.effect.cancel();
        assert!(!projector.active());
        assert!(!provider.is_active());
    }

    #[derive(Clone)]
    struct PausedCheckpointStore {
        inner: crate::client_core::InksonLocalStateStoreAdapter,
        saved: std::sync::Arc<tokio::sync::Notify>,
        resume: std::sync::Arc<tokio::sync::Notify>,
        fail: bool,
    }

    impl garth::CursorStore for PausedCheckpointStore {
        async fn load(&self, scope: garth::CursorScope) -> garth::Result<Option<String>> {
            garth::CursorStore::load(&self.inner, scope).await
        }
        async fn save(&self, scope: garth::CursorScope, cursor: String) -> garth::Result<()> {
            garth::CursorStore::save(&self.inner, scope, cursor).await
        }
        async fn clear(&self, scope: garth::CursorScope) -> garth::Result<()> {
            garth::CursorStore::clear(&self.inner, scope).await
        }
        async fn load_account_checkpoint(
            &self,
            scope: garth::CursorScope,
        ) -> garth::Result<Option<garth::AccountCursorCheckpoint>> {
            garth::CursorStore::load_account_checkpoint(&self.inner, scope).await
        }
        async fn save_account_checkpoint(
            &self,
            scope: garth::CursorScope,
            checkpoint: garth::AccountCursorCheckpoint,
        ) -> garth::Result<()> {
            if !self.fail {
                // Retain the real adapter's filesystem write and flush barrier.
                garth::CursorStore::save_account_checkpoint(&self.inner, scope, checkpoint).await?;
            }
            self.saved.notify_one();
            self.resume.notified().await;
            if self.fail {
                return Err(garth::Error::Storage(
                    "injected checkpoint save failure".into(),
                ));
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct CheckpointProjectionProbe {
        status: RefCell<Vec<SyncStatusEvent>>,
        events: RefCell<Vec<ClientProjectionEvent>>,
    }

    impl ProjectionSink for CheckpointProjectionProbe {
        fn sync_status(&self, event: SyncStatusEvent) {
            self.status.borrow_mut().push(event);
        }
        fn projection(&self, event: ClientProjectionEvent) {
            self.events.borrow_mut().push(event);
        }
    }

    #[test]
    fn only_projected_device_list_changes_wake_endpoint_admission() {
        let (projector, _) = retired_account_attempt();
        let probe = Rc::new(CheckpointProjectionProbe::default());
        projector.ctx.projection_sink.install(probe.clone());
        let mut response = empty_response("ak:cursor:account-only");
        invalidate_projected_device_directories(&response, &projector.ctx);
        assert!(probe.events.borrow().is_empty());
        let account = arkret_sdk::ActorId::account(projector.ctx.account.authority.clone());
        for (changed_ids, left_ids) in [(vec![account.clone()], vec![]), (vec![], vec![account])] {
            response.frame.device_lists = Some(AccountSubscribeDeviceListChanges {
                changed_ids,
                left_ids,
            });
            invalidate_projected_device_directories(&response, &projector.ctx);
        }
        assert_eq!(
            *probe.events.borrow(),
            vec![ClientProjectionEvent::DeviceDirectoryChanged; 2]
        );
        response.frame.device_lists = Some(Default::default());
        invalidate_projected_device_directories(&response, &projector.ctx);
        assert_eq!(probe.events.borrow().len(), 2);
    }

    #[tokio::test]
    async fn empty_checkpoint_publishes_connection_only_after_durable_save_under_original_fence() {
        use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeReadAction;
        use garth::CursorStore;

        use crate::runtime::input::ValueReader;

        // Normal completion, failed storage, or a session/effect/demand/account
        // replacement while the checkpoint future is pending.
        for variant in 0..7 {
            let (mut projector, _) = retired_account_attempt();
            // This checkpoint follows a completed cursor bootstrap. The offline
            // projection fixture has no Station to serve an initial cursor list.
            projector
                .read_cursor_baseline
                .store(true, std::sync::atomic::Ordering::Release);
            let generation = Rc::new(std::cell::Cell::new(1));
            let read_generation = generation.clone();
            projector.generation = ValueReader::new(move || read_generation.get());
            let selected = Rc::new(RefCell::new(String::new()));
            let read_selected = selected.clone();
            projector.ctx.selected_realm_id =
                ValueReader::new(move || read_selected.borrow().clone());
            projector.ctx.state_store.write(|store| {
                store.switch_active_account(&projector.ctx.account).unwrap();
            });
            projector.blocklist_catchup = projector
                .ctx
                .state_store
                .read(LocalStateStore::begin_blocklist_catchup);
            projector.request_filter = Some(selected_account_filter(&projector.ctx));
            assert!(projector.fence());
            let probe = Rc::new(CheckpointProjectionProbe::default());
            projector.ctx.projection_sink.install(probe.clone());
            let scope = garth::CursorScope::Account {
                service_id: None,
                actor_id: arkret_sdk::ActorId::account(projector.ctx.account.authority.clone()),
                device_id: projector.ctx.account.device_id.clone(),
            };
            let request = AccountSubscribeParameters {
                after: Some("ak:cursor:YmVmb3JlLWVtcHR5LWNoZWNrcG9pbnQ".into()),
                catchup: Some(false),
                filter: projector.request_filter.clone(),
                realm_list_parameters: None,
                replace_filter: None,
                include_authority_signatures: None,
            };
            let mut folder = arkret_sdk::AccountSubscribeFolder::for_request(&request);
            folder
                .push(
                    serde_json::from_value(json!({
                        "kind": "checkpoint", "cursor": "ak:cursor:durable-empty-checkpoint"
                    }))
                    .unwrap(),
                )
                .unwrap();
            let AccountSubscribeReadAction::Batch(batch) = folder.finish().unwrap() else {
                panic!("validated checkpoint batch required")
            };
            assert!(batch.frames.is_empty());
            let checkpoint = garth::AccountCursorCheckpoint {
                cursor: batch.cursor.clone(),
                station_cas: Default::default(),
            };
            let cursors = PausedCheckpointStore {
                inner: projector.ctx.client_runtime.cursors(),
                saved: Default::default(),
                resume: Default::default(),
                fail: variant == 1,
            };
            let replace_while_pending = async {
                cursors.saved.notified().await;
                assert!(probe.status.borrow().is_empty());
                assert!(probe.events.borrow().is_empty());
                match variant {
                    2 => {
                        projector.ctx.session.replace("replacement");
                    }
                    3 => projector.ctx.effect.cancel(),
                    4 => generation.set(2),
                    5 => *selected.borrow_mut() = sdk_realm_id().to_string(),
                    6 => projector.ctx.state_store.write(|store| {
                        store
                            .switch_saved_account(
                                &crate::test_support::AccountFixture::new(
                                    "ak:did_core:web:retired-sync.example",
                                )
                                .station("ak:did_core:web:replacement-station.example")
                                .profile_id("replacement-station".into())
                                .build(),
                            )
                            .unwrap();
                    }),
                    _ => {}
                }
                cursors.resume.notify_one();
            };
            let (result, ()) = tokio::join!(
                projector.project_and_checkpoint(
                    &batch,
                    scope.clone(),
                    checkpoint.clone(),
                    &cursors
                ),
                replace_while_pending
            );
            assert_eq!(
                result.is_err(),
                variant == 1,
                "variant {variant}: {result:?}"
            );
            if variant == 0 {
                assert_eq!(*probe.status.borrow(), vec![SyncStatusEvent::Online]);
                assert_eq!(
                    *probe.events.borrow(),
                    vec![ClientProjectionEvent::CursorCheckpoint {
                        scope: "account".into(),
                        cursor: batch.cursor.clone()
                    }]
                );
                assert_eq!(
                    cursors.load_account_checkpoint(scope).await.unwrap(),
                    Some(checkpoint)
                );
            } else {
                assert!(probe.status.borrow().is_empty(), "variant {variant}");
                assert!(probe.events.borrow().is_empty(), "variant {variant}");
            }
        }
    }

    fn terminal_refresh_refusal() -> anyhow::Error {
        let mut problem = arkret_sdk::Problem::from_code(
            arkret_sdk::error_codes::ErrorCode::SESSION_GRANT_REPLAY_TERMINAL,
            "refresh refused",
        );
        problem.extensions.insert(
            "session_grant_id".into(),
            json!("ak:session_grant:019a0000-0000-7000-8000-000000000001"),
        );
        problem.extensions.insert("state".into(), json!("revoked"));
        anyhow::Error::new(garth::Error::Api {
            status: 409,
            error: Box::new(problem),
            retry_after: None,
        })
        .context("session grant refresh")
    }

    fn active_refresh_test_provider() -> AccountTransportProvider {
        let (_, mut provider) = retired_account_attempt();
        provider.ctx.token = crate::runtime::input::ValueReader::new(|| "live".to_owned());
        provider.generation = crate::runtime::input::ValueReader::new(|| 1);
        provider.session_generation = provider.ctx.session.replace("live");
        provider
    }

    #[tokio::test]
    async fn retired_account_provider_never_invokes_the_refresh_exchange() {
        for cancel_effect in [true, false] {
            let provider = active_refresh_test_provider();
            let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
                &provider.ctx.account.authority,
                &provider.ctx.account.device_id,
            )));
            if cancel_effect {
                provider.ctx.effect.cancel();
            } else {
                // The outer UI generation has not propagated yet. The
                // coordinator itself already belongs to another login.
                provider.ctx.session.replace("replacement");
            }
            let calls = std::cell::Cell::new(0);
            assert!(
                !provider
                    .recover_unauthorized_with_refresh(|| async {
                        calls.set(calls.get() + 1);
                        Ok(())
                    })
                    .await
                    .unwrap()
            );
            assert_eq!(calls.get(), 0, "a retired attempt reached the issuer");
        }
    }

    #[tokio::test]
    async fn old_account_provider_cannot_refresh_the_new_same_station_holder() {
        let provider = active_refresh_test_provider();
        let replacement =
            crate::test_support::AccountFixture::new("ak:did_core:web:replacement.example").build();
        assert_eq!(
            replacement.authority.station_id,
            provider.ctx.account.authority.station_id
        );
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
            &replacement.authority,
            &replacement.device_id,
        )));
        let calls = std::cell::Cell::new(0);
        assert!(
            !provider
                .recover_unauthorized_with_refresh(|| async {
                    calls.set(calls.get() + 1);
                    Ok(())
                })
                .await
                .unwrap()
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(provider.ctx.session.credential().as_deref(), Some("live"));
    }

    #[tokio::test]
    async fn account_refresh_still_fences_replacement_after_the_exchange() {
        let provider = active_refresh_test_provider();
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
            &provider.ctx.account.authority,
            &provider.ctx.account.device_id,
        )));
        let calls = std::cell::Cell::new(0);
        assert!(
            !provider
                .recover_unauthorized_with_refresh(|| async {
                    calls.set(calls.get() + 1);
                    provider.ctx.session.replace("replacement");
                    Err(terminal_refresh_refusal())
                })
                .await
                .unwrap()
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(
            provider.ctx.session.credential().as_deref(),
            Some("replacement")
        );
    }

    #[test]
    fn active_account_refresh_retires_its_credential_only_for_a_typed_termination() {
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let (_, mut provider) = retired_account_attempt();
        provider.ctx.token = crate::runtime::input::ValueReader::new(|| "live".to_owned());
        provider.generation = crate::runtime::input::ValueReader::new(|| 1);
        let session = provider.ctx.session.clone();
        let generation = session.replace("live");
        provider.session_generation = generation;
        let unavailable = anyhow::Error::new(garth::Error::Http("session grant revoked".into()));
        assert!(!provider.invalidate_terminal_refresh(generation, &unavailable));
        assert_eq!(session.credential().as_deref(), Some("live"));
        assert!(provider.invalidate_terminal_refresh(generation, &terminal_refresh_refusal()));
        assert_eq!(session.credential(), None);
        assert_ne!(session.generation(), generation);
    }

    #[test]
    fn late_or_cancelled_account_refresh_cannot_retire_the_replacement() {
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let (_, provider) = retired_account_attempt();
        let session = provider.ctx.session.clone();
        let previous = session.generation();
        let replacement = session.replace("replacement");
        assert!(!provider.invalidate_terminal_refresh(previous, &terminal_refresh_refusal()));
        provider.ctx.effect.cancel();
        assert!(!provider.invalidate_terminal_refresh(replacement, &terminal_refresh_refusal()));
        assert_eq!(session.credential().as_deref(), Some("replacement"));
    }

    #[test]
    fn post_commit_unauthorized_retires_only_the_captured_transport() {
        let (mut projector, _) = retired_account_attempt();
        let session = projector.ctx.session.clone();
        let generation = session.replace("current-session");
        projector.session_generation = generation;
        let original =
            arkret_sdk::Problem::from_code("unauthenticated", "session grant is not active");
        let error = anyhow::Error::new(arkret_sdk::http_client::Error::Api {
            status: 401,
            error: Box::new(original.clone()),
            retry_after: None,
        })
        .context("refresh local device view after durable Account checkpoint");

        let error = projector.defer(error).unwrap_err();
        assert_eq!(
            garth::classify_error(&error),
            garth::RunErrorClass::Unauthorized
        );
        let garth::Error::Api { status, error, .. } = error else {
            panic!("the original structured denial was discarded");
        };
        assert_eq!(status, 401);
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            serde_json::to_value(original).unwrap()
        );
        assert!(projector.control.is_cancelled());
        assert_eq!(session.generation(), generation);
        assert_eq!(session.credential().as_deref(), Some("current-session"));
    }

    #[test]
    fn wrapped_account_rail_unauthorized_keeps_the_same_session_generation() {
        let (mut projector, _) = retired_account_attempt();
        let session = projector.ctx.session.clone();
        let generation = session.replace("current-session");
        projector.session_generation = generation;
        let error = anyhow::Error::new(garth::Error::Api {
            status: 401,
            error: Box::new(arkret_sdk::Problem::from_code(
                "auth_expired",
                "captured old grant",
            )),
            retry_after: None,
        })
        .context("post-commit Account work");

        let error = projector.defer(error).unwrap_err();
        assert_eq!(
            garth::classify_error(&error),
            garth::RunErrorClass::Unauthorized
        );
        assert!(projector.control.is_cancelled());
        assert_eq!(session.generation(), generation);
        assert_eq!(session.credential().as_deref(), Some("current-session"));
    }

    #[test]
    fn delayed_post_commit_denial_cannot_invalidate_a_replacement_session() {
        let (projector, _) = retired_account_attempt();
        let session = projector.ctx.session.clone();
        session.replace("replacement");
        let error = anyhow::Error::new(arkret_sdk::http_client::Error::Api {
            status: 401,
            error: Box::new(arkret_sdk::Problem::from_code(
                "auth_expired",
                "old account denial",
            )),
            retry_after: None,
        });
        assert!(projector.defer(error).is_err());
        assert_eq!(session.credential().as_deref(), Some("replacement"));
        assert!(!projector.active());
    }

    #[test]
    fn cancelled_sync_run_never_overwrites_the_replacement_connection_status() {
        assert_eq!(sync_exit_status(false, None), None);
        assert_eq!(sync_exit_status(true, None), None);
        assert_eq!(
            sync_exit_status(
                false,
                Some(SyncStatusEvent::Terminal {
                    reason: "old run".to_owned()
                })
            ),
            None
        );
        let terminal = SyncStatusEvent::Terminal {
            reason: "active run".to_owned(),
        };
        assert_eq!(
            sync_exit_status(true, Some(terminal.clone())),
            Some(terminal)
        );
    }

    #[test]
    fn local_device_revocation_rotates_the_live_device_id() {
        let revoked = "ak:device:0196419b-0000-7000-8000-000000000001".to_owned();
        let value = Rc::new(RefCell::new(revoked.clone()));
        let read_value = value.clone();
        let write_value = value.clone();
        let update_value = value.clone();
        let live_device_id = crate::runtime::input::ValueCell::new(
            move || read_value.borrow().clone(),
            move |replacement| *write_value.borrow_mut() = replacement,
            move |update| update(&mut update_value.borrow_mut()),
        );

        rotate_live_device_id_after_revocation(&live_device_id);

        let replacement = live_device_id.get();
        assert_ne!(replacement, revoked);
        assert!(crate::config::is_valid_device_id(&replacement));
    }

    #[test]
    fn pending_mls_binding_retries_on_empty_account_poll_until_resolved() {
        let realm_id = "ak:realm:AfbvDP-Jqz3hzfK3cKfuiVdW52Ok5br5hib19xfECd7t";
        let response = empty_response("ak:cursor:bWxzLXJldHJ5");
        let mut store = temp_store("mls-remove-empty-poll-retry");

        assert!(scope_rotate_realm_ids(&response, &store).is_empty());
        store.record_move_submission(
            "ak:event:AeoKZ3s6w5QgkoSbU4vsBE4Rqrgcl-BmQy4Nb6pqIjVf",
            realm_id,
            "mls_member_remove",
            crate::state::MoveSubmissionState::PendingMlsBinding,
            Some("epoch_update_required".to_owned()),
            None,
        );

        assert_eq!(
            scope_rotate_realm_ids(&response, &store),
            vec![realm_id.to_owned()]
        );
        assert_eq!(store.resolve_member_remove_mls_bindings(realm_id), 1);
        assert!(scope_rotate_realm_ids(&response, &store).is_empty());
    }

    fn empty_response(cursor: &str) -> AccountFrameStep {
        let frame: AccountSubscribeFrame = serde_json::from_value(json!({
            "kind": "delta",
            "cursor": cursor,
        }))
        .expect("account delta frame");
        frame.validate().expect("valid account delta frame");
        AccountFrameStep::new(frame, cursor.to_owned()).expect("account frame step")
    }

    fn temp_store(tag: &str) -> LocalStateStore {
        let path = std::env::temp_dir().join(format!(
            "inkson-engine-{tag}-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        LocalStateStore::with_path(path)
    }

    #[test]
    fn blocklist_folder_checkpoint_requires_durable_valid_batch() {
        use arkret_models_collaboration::sync_frames::account_subscribe::{
            AccountSubscribeParameters, AccountSubscribeReadAction,
        };
        let request = AccountSubscribeParameters {
            after: None,
            catchup: Some(true),
            filter: None,
            realm_list_parameters: None,
            replace_filter: None,
            include_authority_signatures: None,
        };
        let mut folder = arkret_sdk::AccountSubscribeFolder::for_request(&request);
        folder
            .push(
                serde_json::from_value(
                    json!({"kind":"delta","cursor":"ak:cursor:YmxvY2tsaXN0LWRlbHRh"}),
                )
                .unwrap(),
            )
            .unwrap();
        folder
            .push(
                serde_json::from_value(
                    json!({"kind":"catchup_complete","cursor":"ak:cursor:YmxvY2tsaXN0LWNvbXBsZXRl"}),
                )
                .unwrap(),
            )
            .unwrap();
        let AccountSubscribeReadAction::Batch(batch) = folder.finish().unwrap() else {
            panic!("validated batch required")
        };
        assert_eq!(batch.frames.len(), 1);
        assert!(
            batch
                .frames
                .iter()
                .all(|frame| frame.kind == AccountSubscribeFrameKind::Delta)
        );
        let path = std::env::temp_dir().join(format!(
            "blocklist-folder-{}.json",
            crate::operation::uuid_v7()
        ));
        let mut store = LocalStateStore::with_path(&path);
        let scope = garth::CursorScope::Account {
            service_id: None,
            actor_id: crate::test_support::account_actor("did:web:blocklist-holder.example"),
            device_id: arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")
                .unwrap(),
        };
        let checkpoint = garth::AccountCursorCheckpoint {
            cursor: batch.cursor.clone(),
            station_cas: garth::StationCasProjection::default(),
        };
        let catchup = store.begin_blocklist_catchup();
        assert!(!store.blocklist_freshness_known());
        let durable = store
            .verified_projection_transaction(|store| {
                store
                    .save_account_checkpoint(&scope, checkpoint.clone())
                    .map_err(|error| error.to_string())
            })
            .map_err(garth::Error::Protocol);
        catchup.finish_checkpoint(durable, false, true).unwrap();
        assert!(store.blocklist_freshness_known());
        assert_eq!(
            LocalStateStore::with_path(&path)
                .load_account_checkpoint(&scope)
                .unwrap(),
            Some(checkpoint.clone())
        );
        drop(catchup);
        assert!(!store.blocklist_freshness_known());
        let old = store.begin_blocklist_catchup();
        let current = store.begin_blocklist_catchup();
        old.finish_checkpoint(Ok(()), false, true).unwrap();
        assert!(!store.blocklist_freshness_known());
        current.finish_checkpoint(Ok(()), true, true).unwrap();
        assert!(!store.blocklist_freshness_known());
        let blocked_path = std::env::temp_dir().join(format!(
            "blocklist-unwritable-{}",
            crate::operation::uuid_v7()
        ));
        std::fs::write(&blocked_path, b"not a directory").unwrap();
        let mut unwritable = LocalStateStore::with_path(blocked_path.join("state.json"));
        let failed = unwritable.begin_blocklist_catchup();
        let persisted = unwritable
            .verified_projection_transaction(|store| {
                store
                    .save_account_checkpoint(&scope, checkpoint.clone())
                    .map_err(|error| error.to_string())
            })
            .map_err(garth::Error::Protocol);
        assert!(persisted.is_err());
        failed
            .finish_checkpoint(persisted, false, true)
            .unwrap_err();
        assert!(!unwritable.blocklist_freshness_known());
        assert!(
            unwritable
                .load_account_checkpoint(&scope)
                .unwrap()
                .is_none()
        );
        let failed = store.begin_blocklist_catchup();
        failed
            .finish_checkpoint(
                Err(garth::Error::Protocol("durable write failed".into())),
                false,
                true,
            )
            .unwrap_err();
        assert!(!store.blocklist_freshness_known());
        let fenced = store.begin_blocklist_catchup();
        fenced.finish_checkpoint(Ok(()), false, false).unwrap();
        assert!(!store.blocklist_freshness_known());
    }

    #[test]
    fn account_product_and_checkpoint_rollback_or_commit_together() {
        let path = std::env::temp_dir().join(format!(
            "inkson-account-atomic-checkpoint-{}.json",
            crate::operation::uuid_v7()
        ));
        let mut store = LocalStateStore::with_path(&path);
        let scope = garth::CursorScope::Account {
            service_id: None,
            actor_id: crate::mls_api_helpers::local_account_actor_id(
                "did:webvh:z6mkfixture:alice.example",
            )
            .unwrap(),
            device_id: arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")
                .unwrap(),
        };
        let checkpoint = garth::AccountCursorCheckpoint {
            cursor: "ak:cursor:dmVyaWZpZWQtYWNjb3VudC1iYXRjaA".to_owned(),
            station_cas: garth::StationCasProjection::default(),
        };
        let failed: Result<(), String> = store.verified_projection_transaction(|store| {
            store.set_local_device_refresh_pending(true);
            store
                .save_account_checkpoint(&scope, checkpoint.clone())
                .map_err(|error| error.to_string())?;
            Err("bad verified page".to_owned())
        });
        assert_eq!(failed.unwrap_err(), "bad verified page");
        assert!(!store.local_device_refresh_pending());
        assert_eq!(store.load_account_checkpoint(&scope).unwrap(), None);

        store
            .verified_projection_transaction(|store| {
                store.set_local_device_refresh_pending(true);
                store
                    .save_account_checkpoint(&scope, checkpoint.clone())
                    .map_err(|error| error.to_string())
            })
            .unwrap();
        assert!(store.local_device_refresh_pending());
        assert_eq!(
            store.load_account_checkpoint(&scope).unwrap(),
            Some(checkpoint.clone())
        );
        let restored = LocalStateStore::with_path(&path);
        assert!(restored.load().local_device_refresh_pending);
        assert_eq!(
            restored.load_account_checkpoint(&scope).unwrap(),
            Some(checkpoint.clone())
        );
        let before = serde_json::to_value(store.load()).unwrap();
        let durable_bytes = store.conformance_account_checkpoint_token().unwrap();
        store.conformance_fail_account_commit(true).unwrap();
        let newer = garth::AccountCursorCheckpoint {
            cursor: "ak:cursor:bmV3ZXItdW5kdXJhYmxlLWFjY291bnQtYmF0Y2g".to_owned(),
            ..checkpoint.clone()
        };
        let failed = store.verified_projection_transaction(|store| {
            store.set_local_device_refresh_pending(false);
            store
                .save_account_checkpoint(&scope, newer)
                .map_err(|error| error.to_string())
        });
        store.conformance_fail_account_commit(false).unwrap();
        assert!(
            failed.is_err(),
            "an actual account transaction failure must refuse the candidate"
        );
        assert_eq!(serde_json::to_value(store.load()).unwrap(), before);
        assert_eq!(
            store.conformance_account_checkpoint_token().unwrap(),
            durable_bytes
        );
        let restored = LocalStateStore::with_path(&path);
        assert_eq!(serde_json::to_value(restored.load()).unwrap(), before);
        assert_eq!(
            restored.load_account_checkpoint(&scope).unwrap(),
            Some(checkpoint)
        );
        let _ = std::fs::remove_file(path);
    }

    fn sdk_realm_id() -> arkret_sdk::RealmId {
        crate::test_support::realm_id("ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk")
    }

    fn sdk_actor_id() -> arkret_sdk::DidCoreId {
        arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap()
    }

    #[tokio::test]
    async fn empty_account_delta_projects_only_batch_context() {
        let response = empty_response("ak:cursor:YWNjb3VudC1jb250ZXh0");
        let projector = AccountClientEventProjector::default();
        let events = garth::account_frame_to_client_events(&response.frame, false)
            .expect("formal empty account delta projects");
        projector
            .project(events)
            .await
            .expect("project batch context");

        let report = projector.report();
        assert_eq!(report.account_updates, 1);
        assert_eq!(report.committed_events, 0);
        assert_eq!(report.decoded_messages, 0);
        assert_eq!(report.decoded_events, 0);
        assert!(report.unavailable_realm_ids.is_empty());
    }

    #[tokio::test]
    async fn account_response_projects_client_events_and_decodes_realm_payloads() {
        let realm_seed = sdk_realm_id();
        let realm_id = crate::test_support::committed_event::verified_realm_fixture_as(
            realm_seed.clone(),
            Vec::new(),
            "alice.example",
            "ak:device:0196419b-0000-7000-8000-000000000001",
        )
        .0
        .realm_id;
        let accepted = crate::test_support::committed_event::verified_realm_items(
            realm_seed,
            vec![
                (
                    arkret_sdk::EventKind::MessageCreate.as_str().to_owned(),
                    json!({
                        "strand_id": "ak:strand:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg",
                        "track_name": "discussion",
                        "content": {"kind": "ak.content.text", "body": "hello"}
                    }),
                ),
                (
                    arkret_sdk::EventKind::SpaceCreate.as_str().to_owned(),
                    json!({
                        "object": {
                            "id": "ak:space:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
                            "schema": "ak.schema.space.v1",
                            "realm_id": realm_id.as_str(),
                            "kind": "board",
                            "title": "Adapter Board",
                            "state": "active",
                            "created_by": {"kind":"account","account_id":{
                                "principal_id":"ak:did_core:web:alice.example",
                                "station_id":"ak:did_core:web:station.example"
                            }},
                            "created_at": arkret_sdk::canonical::format_timestamp_canonical(
                                crate::test_support::committed_event::fixture_time(3)
                            )
                        }
                    }),
                ),
            ],
        );
        let frame: AccountSubscribeFrame = serde_json::from_value(json!({
            "kind": "delta",
            "cursor": "ak:cursor:YWNjb3VudC1hZGFwdGVy",
            "realms": {
                realm_id.as_str(): {
                    "committed_events": accepted.into_iter().map(arkret_sdk::CommittedEventView::Full).collect::<Vec<_>>()
                }
            }
        })).expect("formal account frame with committed Realm stream");
        frame.validate().expect("committed account frame validates");
        let response = AccountFrameStep::new(frame, "ak:cursor:YWNjb3VudC1hZGFwdGVy".to_owned())
            .expect("account frame step");
        let projector = AccountClientEventProjector::default();
        let events = garth::account_frame_to_client_events(&response.frame, false)
            .expect("formal account frame projects");
        projector
            .project(events)
            .await
            .expect("client events project");
        let report = projector.report();
        assert_eq!(report.account_updates, 1);
        assert_eq!(report.committed_events, 2);
        assert_eq!(report.decoded_messages, 1);
        assert_eq!(report.decoded_events, 0);
        assert_eq!(
            report.committed_event_kinds,
            vec![
                arkret_sdk::EventKind::MessageCreate.as_str(),
                arkret_sdk::EventKind::SpaceCreate.as_str(),
            ]
        );
        assert!(report.unavailable_realm_ids.is_empty());
    }

    #[test]
    fn account_committed_rows_require_exact_verified_scan_material() {
        let realm_id = sdk_realm_id();
        let accepted = crate::test_support::committed_event::verified_realm_items(
            realm_id.clone(),
            vec![(
                arkret_sdk::EventKind::MessageCreate.as_str().to_owned(),
                json!({
                    "strand_id": "ak:strand:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg",
                    "track_name": "discussion",
                    "content": {"kind": "ak.content.text", "body": "unverified frame"}
                }),
            )],
        );
        let base: AccountSubscribeFrame = serde_json::from_value(json!({
            "kind": "delta", "cursor": "ak:cursor:must-not-advance",
            "realms": {realm_id.as_str(): {
                "committed_events": accepted.into_iter().map(arkret_sdk::CommittedEventView::Full).collect::<Vec<_>>()
            }}
        })).unwrap();
        let scanned = base.realms.as_ref().unwrap().entries[realm_id.as_str()]
            .committed_events
            .as_ref()
            .unwrap()
            .iter()
            .collect::<Vec<_>>();
        let mut cases = Vec::new();
        let mut bad_generation = base.clone();
        if let arkret_sdk::CommittedEventView::Full(row) = &mut bad_generation
            .realms
            .as_mut()
            .unwrap()
            .entries
            .get_mut(realm_id.as_str())
            .unwrap()
            .committed_events
            .as_mut()
            .unwrap()[0]
        {
            row.commit.governance_generation += 1;
        }
        cases.push(bad_generation);
        let mut bad_signature = base.clone();
        if let arkret_sdk::CommittedEventView::Full(row) = &mut bad_signature
            .realms
            .as_mut()
            .unwrap()
            .entries
            .get_mut(realm_id.as_str())
            .unwrap()
            .committed_events
            .as_mut()
            .unwrap()[0]
        {
            row.commit.signature.signature =
                arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode([0xff; 64])).unwrap();
        }
        cases.push(bad_signature);
        let mut missing_key = base.clone();
        if let arkret_sdk::CommittedEventView::Full(row) = &mut missing_key
            .realms
            .as_mut()
            .unwrap()
            .entries
            .get_mut(realm_id.as_str())
            .unwrap()
            .committed_events
            .as_mut()
            .unwrap()[0]
        {
            row.commit.signature.verification_method =
                arkret_sdk::DidUrl::new("did:web:unknown.example#authority").unwrap();
        }
        cases.push(missing_key);
        let store = crate::state::isolated_store_for_tests("account-unverified-commits");
        assert!(garth::history_recovery::require_exact_claimed_rows(&scanned, &scanned).is_ok());
        for frame in cases {
            let claimed = frame.realms.as_ref().unwrap().entries[realm_id.as_str()]
                .committed_events
                .as_ref()
                .unwrap()
                .iter()
                .collect::<Vec<_>>();
            assert!(
                garth::history_recovery::require_exact_claimed_rows(&claimed, &scanned).is_err()
            );
            assert!(store.sync_cursor().is_none());
            assert!(store.load().raw_operations.is_empty());
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn account_subscription_accepts_inkson_cursor_adapter() {
        let store = temp_store("subscription-engine-adapter");
        let adapter = crate::client_core::InksonLocalStateStoreAdapter::new(store);
        let subscription = garth::AccountSubscription::new(garth::NativeExecutor, adapter);

        let control = subscription.control();
        assert!(!control.is_cancelled());
        control.cancel();
        assert!(subscription.control().is_cancelled());
    }

    #[test]
    fn committed_event_subscribe_controls_keep_cursor_boundaries() {
        use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
            CommittedEventSubscribeFrame, CommittedEventSubscribeFrameKind,
        };

        for (line, kind, cursor) in [
            (
                r#"{"kind":"checkpoint","cursor":"ak:cursor:Y2hlY2twb2ludA"}"#,
                CommittedEventSubscribeFrameKind::Checkpoint,
                Some("ak:cursor:Y2hlY2twb2ludA"),
            ),
            (
                r#"{"kind":"catchup_complete","cursor":"ak:cursor:Y2F0Y2h1cA"}"#,
                CommittedEventSubscribeFrameKind::CatchupComplete,
                Some("ak:cursor:Y2F0Y2h1cA"),
            ),
            (
                r#"{"kind":"heartbeat"}"#,
                CommittedEventSubscribeFrameKind::Heartbeat,
                None,
            ),
        ] {
            let frame = CommittedEventSubscribeFrame::from_ndjson_line(line)
                .expect("formal control frame")
                .expect("nonblank frame");
            assert_eq!(frame.kind, kind);
            assert_eq!(frame.cursor.as_deref(), cursor);
        }
        assert!(
            CommittedEventSubscribeFrame::from_ndjson_line(
                r#"{"kind":"heartbeat","cursor":"ak:cursor:Zm9yYmlkZGVu"}"#
            )
            .is_err(),
            "heartbeat cannot advance the committed-event cursor"
        );
    }

    /// A signed committed Event from the formal subscription frame folds once
    /// into product operations, even if catch-up replays the same frame.
    #[test]
    fn realm_subscribe_frames_ingest_into_raw_operations_and_dedupe() {
        use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
            CommittedEventSubscribeFrame, CommittedEventSubscribeFramePayload,
        };
        let realm_seed = sdk_realm_id();
        let realm_id = crate::test_support::committed_event::verified_realm_fixture_as(
            realm_seed.clone(),
            Vec::new(),
            "alice.example",
            "ak:device:0196419b-0000-7000-8000-000000000001",
        )
        .0
        .realm_id;
        let object = arkret_sdk::Space::create_object(
            realm_id.clone(),
            "board",
            "Cross-member board",
            arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            )),
        );
        let accepted = crate::test_support::committed_event::verified_realm_item(
            realm_seed,
            arkret_sdk::EventKind::SpaceCreate.as_str(),
            serde_json::to_value(arkret_sdk::SpaceCreatePayload::new(object)).unwrap(),
        );
        let ndjson = format!(
            "{}\n{}\n{}\n",
            json!({
                "kind": "committed_event",
                "payload": {"commit": accepted.commit, "event": accepted.event}
            }),
            json!({ "kind": "catchup_complete", "stream_ref":accepted.commit.stream_ref,
                "cursor": "ak:cursor:cmVhbG1mcmFtZTE" }),
            json!({ "kind": "heartbeat" }),
        );
        let frames = ndjson
            .lines()
            .map(|line| {
                CommittedEventSubscribeFrame::from_ndjson_line(line)
                    .expect("formal committed-event NDJSON parses")
                    .expect("fixture lines are non-empty")
            })
            .collect::<Vec<_>>();
        assert_eq!(frames.len(), 3);
        let event_payloads = frames
            .iter()
            .filter_map(|frame| match &frame.payload {
                Some(CommittedEventSubscribeFramePayload::CommittedEvent(view)) => {
                    match view.as_ref() {
                        arkret_sdk::CommittedEventView::Full(item) => Some(item.event.clone()),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(event_payloads.len(), 1);
        let mut store = temp_store("realm-subscribe-ingest");
        let changed =
            ingest_kanban_projection_events(&mut store, realm_id.as_str(), &event_payloads);
        assert_eq!(changed, 1, "the remote space-create folds in once");
        assert_eq!(store.load().raw_operations.len(), 1);
        let changed_again =
            ingest_kanban_projection_events(&mut store, realm_id.as_str(), &event_payloads);
        assert_eq!(changed_again, 0, "re-ingest is deduped by operation_id");
        assert_eq!(store.load().raw_operations.len(), 1);
    }

    #[test]
    fn membership_events_ingest_into_raw_operations() {
        let realm_seed = sdk_realm_id();
        let realm_id = crate::test_support::committed_event::verified_realm_fixture_as(
            realm_seed.clone(),
            Vec::new(),
            "alice.example",
            "ak:device:0196419b-0000-7000-8000-000000000001",
        )
        .0
        .realm_id;
        let mut store = temp_store("membership-events");
        let events = crate::test_support::committed_event::verified_realm_items(
            realm_seed,
            vec![
                (
                    arkret_sdk::EventKind::MemberState.as_str().to_owned(),
                    json!({
                        "realm_id": realm_id,
                        "member_actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:bob.example","station_id":"ak:did_core:web:principal.example"}},
                        "membership": "join"
                    }),
                ),
                (
                    arkret_sdk::EventKind::InviteAccept.as_str().to_owned(),
                    json!({
                        "invite_id": "ak:invite:AT75JCcnHexLP4y-Juac4pnRIpfUaiaat4XhL9W7g610",
                        "expected_state": "pending"
                    }),
                ),
                (
                    arkret_sdk::EventKind::MessageCreate.as_str().to_owned(),
                    json!({
                        "strand_id": "ak:strand:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg",
                        "track_name": "discussion",
                        "content": {"kind": "ak.content.text", "body": "unrelated message"}
                    }),
                ),
            ],
        ).into_iter().map(|item| item.event).collect::<Vec<_>>();
        let events = events
            .into_iter()
            .map(|event| garth::ClientEvent::Event(Box::new(event)))
            .collect::<Vec<_>>();
        let changed = ingest_membership_events(&mut store, realm_id.as_str(), &events);

        assert_eq!(changed, 2);
        let state = store.load();
        assert_eq!(state.raw_operations.len(), 2);
        assert_eq!(state.raw_operations[0].payload["kind"], "ak.member.state");
        assert_eq!(
            state.raw_operations[0].payload["body"]["membership"],
            "join"
        );
        assert_eq!(state.raw_operations[1].payload["kind"], "ak.invite.accept");
        assert_eq!(
            state.raw_operations[1].payload["body"]["invite_id"],
            "ak:invite:AT75JCcnHexLP4y-Juac4pnRIpfUaiaat4XhL9W7g610"
        );
    }

    #[test]
    fn accepted_membership_event_retains_exact_human_signing_device() {
        let device_id = "ak:device:0196419b-0000-7000-8000-000000000002";
        let mut event = crate::test_support::committed_event::verified_realm_item_as(
            sdk_realm_id(),
            arkret_sdk::EventKind::InviteAccept.as_str(),
            json!({
                "invite_id": "ak:invite:AT75JCcnHexLP4y-Juac4pnRIpfUaiaat4XhL9W7g610",
                "expected_state": "pending"
            }),
            "alice.example",
            device_id,
        )
        .event;
        let record = membership_operation_from_event(&event).unwrap();
        assert_eq!(record.payload["signing_device_id"], device_id);

        event
            .producer_proof
            .as_mut()
            .expect("producer proof")
            .verification_method =
            arkret_sdk::DidUrl::new(format!("did:web:mallory.example#{device_id}")).unwrap();
        let record = membership_operation_from_event(&event).unwrap();
        assert!(record.payload.get("signing_device_id").is_none());
    }

    #[test]
    fn sync_state_events_ingest_kanban_strand_updates_as_synced_raw_operations() {
        let temp = std::env::temp_dir().join(format!(
            "inkson-sync-state-events-{}.json",
            crate::operation::uuid_v7()
        ));
        let mut store = LocalStateStore::with_path(temp);
        let event = crate::test_support::committed_event::verified_realm_item_as(
            sdk_realm_id(),
            arkret_sdk::EventKind::StrandUpdate.as_str(),
            json!({
                "strand_id": "ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
                "patch": {
                    "synthesis": {"$op": "set", "value": "bob synthesis"}
                }
            }),
            "bob.example",
            "ak:device:0196419b-0000-7000-8000-000000000003",
        )
        .event;
        let changed =
            ingest_kanban_projection_events(&mut store, sdk_realm_id().as_str(), &[event]);

        assert_eq!(changed, 1);
        let state = store.load();
        assert_eq!(state.raw_operations.len(), 1);
        let actor_id: arkret_sdk::ActorId =
            serde_json::from_value(state.raw_operations[0].payload["actor_id"].clone()).unwrap();
        assert_eq!(
            actor_id.signing_principal_id().unwrap().as_str(),
            "ak:did_core:web:bob.example"
        );
        assert_eq!(state.raw_operations[0].payload["write_state"], "synced");
        assert_eq!(
            state.raw_operations[0].payload["body"]["patch"]["synthesis"]["value"],
            "bob synthesis"
        );
    }

    #[test]
    fn notification_projection_filters_invites_by_typed_membership() {
        let mut store = temp_store("invite-membership-projection");
        let actor_id = "ak:did_core:web:bob.example";
        let realm_id = "ak:realm:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg";
        let invite = crate::state::projection::notifications::test_invite(0x10, realm_id);
        store.save_notification_projection(vec![crate::state::StoredNotification::Invite {
            invite: crate::state::StoredInviteNotification {
                inviter_account_id: None,
                invite_id: invite.id,
                realm_id: invite.realm_id,
                created_at: invite.created_at,
            },
        }]);
        let response = |membership: &str| {
            let mut response = empty_response("ak:cursor:aW52aXRlLW1lbWJlcnNoaXA");
            let realm_id = arkret_sdk::RealmId::new(realm_id).unwrap();
            let entry = serde_json::from_value::<
                arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
            >(json!({
                "member_roster": {
                    "members": [{
                        "actor_id": {"kind":"account","account_id":{
                            "principal_id":actor_id,
                            "station_id":"ak:did_core:web:principal.example"
                        }},
                        "membership": membership
                    }],
                    "has_more": false
                }
            }))
            .unwrap();
            response.frame.realms = Some(
                arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeRealms {
                    entries: std::collections::BTreeMap::from([(realm_id.to_string(), entry)]),
                },
            );
            response
                .frame
                .validate()
                .expect("valid membership delta frame");
            response.step =
                AccountSyncStep::from_frame(response.step.cursor.clone(), &response.frame)
                    .expect("membership projection from account frame");
            response
        };

        // `account-subscribe-frame.schema.json#/$defs/member_roster_entry`
        // closes `membership` to `join | knock` and states that invite
        // lifecycle records are not membership and MUST NOT appear on the
        // roster. `knock` is therefore the roster's real "present but not
        // joined" row, and it is what must leave a pending invite standing.
        let account_actor = crate::test_support::account_actor(actor_id);
        apply_notification_projection(&mut store, &response("knock"), &account_actor).unwrap();
        assert!(
            store
                .notification_projection()
                .iter()
                .any(|entry| entry.invite().is_some()),
            "a non-join roster membership must preserve the pending invite"
        );

        apply_notification_projection(&mut store, &response("join"), &account_actor).unwrap();
        assert!(
            store
                .notification_projection()
                .iter()
                .all(|entry| entry.invite().is_none()),
            "a live joined membership delta must drop the stale invite without polling authz invites"
        );
    }

    #[test]
    fn device_changes_preserve_complete_station_scoped_accounts() {
        let first = crate::test_support::account_actor("ak:did_core:web:subject.example");
        let mut second = first.as_account_id().unwrap().clone();
        second.station_id = arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap();
        let changes = AccountSubscribeDeviceListChanges {
            changed_ids: vec![first.clone()],
            left_ids: vec![first.clone(), arkret_sdk::ActorId::account(second.clone())],
        };
        assert_eq!(
            changed_device_accounts(&changes),
            BTreeSet::from([first.as_account_id().unwrap().clone(), second])
        );
    }

    #[test]
    fn local_device_wipe_requires_an_explicit_current_revoked_summary() {
        let principal = sdk_actor_id();
        let account = arkret_sdk::AccountId::new(
            principal.clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let device = "ak:device:0196419b-0000-7000-8000-000000000001";
        // The viewer is a read-side fold fixture. No accepted revoke Event or
        // authority acknowledgment is manufactured by this client test.
        let authorization_event =
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [2; 32]);
        let proposal_event =
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [3; 32]);
        let mut viewer: arkret_sdk::AccountView = serde_json::from_value(json!({
            "principal_id":principal,"state":"active","devices":[{
                "device_id":device,"status":"revoked","verification_state":"verified",
                "verification_source":"pairing_code",
                "authorized_event_id":authorization_event,
                "revocation_states":[{
                    "schema":"ak.schema.device_revocation_state.v1",
                    "account_id":account,
                    "device_id":device,"target_device_authorize_event_id":authorization_event,
                    "target_device_generation":1,"proposal_event_id":proposal_event,
                    "accepted_at":"2026-09-22T00:00:00.000Z",
                    "acceptance_sequence":1,"status":"revoked",
                    "committed_at":"2026-09-22T00:00:01.000Z"
                }]
            }]
        }))
        .unwrap();
        assert!(viewer.devices[0].validate().is_ok());
        assert!(device_summary_revokes_local_device(
            &viewer, &account, device
        ));
        assert!(!device_summary_revokes_local_device(
            &viewer,
            &account,
            "other-device"
        ));
        let other = arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap();
        let wrong_station = arkret_sdk::AccountId::new(principal.clone(), other.clone());
        assert!(!device_summary_revokes_local_device(
            &viewer,
            &wrong_station,
            device
        ));
        let wrong_principal = arkret_sdk::AccountId::new(other, account.station_id.clone());
        assert!(!device_summary_revokes_local_device(
            &viewer,
            &wrong_principal,
            device
        ));
        let mut wrong_binding = viewer.clone();
        let arkret_wire::AccountDeviceRevocationGateRecord::Revoked(state) =
            &mut wrong_binding.devices[0].revocation_states.as_mut().unwrap()[0]
        else {
            panic!("fixture must contain a committed revoked record");
        };
        state.target_device_authorize_event_id = proposal_event;
        assert!(!device_summary_revokes_local_device(
            &wrong_binding,
            &account,
            device
        ));
        let mut wrong_record_station = viewer.clone();
        let arkret_wire::AccountDeviceRevocationGateRecord::Revoked(state) =
            &mut wrong_record_station.devices[0]
                .revocation_states
                .as_mut()
                .unwrap()[0]
        else {
            panic!("fixture must contain a committed revoked record");
        };
        state.account_id.station_id = wrong_station.station_id;
        assert!(!device_summary_revokes_local_device(
            &wrong_record_station,
            &account,
            device
        ));
        let mut wrong_record_device = viewer.clone();
        let arkret_wire::AccountDeviceRevocationGateRecord::Revoked(state) =
            &mut wrong_record_device.devices[0]
                .revocation_states
                .as_mut()
                .unwrap()[0]
        else {
            panic!("fixture must contain a committed revoked record");
        };
        state.device_id =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
        assert!(!device_summary_revokes_local_device(
            &wrong_record_device,
            &account,
            device
        ));
        viewer.devices[0].revocation_states = None;
        assert!(!device_summary_revokes_local_device(
            &viewer, &account, device
        ));
        // An active summary with no revocation record must never wipe the device.
        viewer.devices[0].status = arkret_sdk::DeviceSummaryStatus::Active;
        assert!(viewer.devices[0].validate().is_ok());
        assert!(!device_summary_revokes_local_device(
            &viewer, &account, device
        ));
        viewer.devices.clear();
        assert!(!device_summary_revokes_local_device(
            &viewer, &account, device
        ));
    }
}

fn apply_account_frame_payload(
    store: &mut LocalStateStore,
    response: &AccountFrameStep,
    ctx: &SyncEngineContext,
) -> anyhow::Result<(Option<String>, bool)> {
    let mut realm_projection_changed = false;
    // Account-frame validation checks shape, not the Realm authority chain.
    // Its committed rows cannot seed historical Agent signer evidence until
    // they cross a fresh `apply_verified_scan` boundary.
    // Apply explicit Realm deltas; baseline completion is reconciled separately
    // by the demand-sync reducer.
    for (id, body) in &response.step.realm_projections {
        let id = id.as_str();
        if !realm_projection_is_durable(body) {
            continue;
        }
        // The live epoch represents the durable Realm projection as a
        // whole, not only events understood by one product surface.
        // Summary/member/state-only deltas must invalidate durable
        // consumers just as timeline events do.
        realm_projection_changed = true;
        // Typed current rows and baseline progress are owned by the durable
        // current index, which installed this frame before the projection is
        // folded. Account records keep no second copy of either.
        let mut body = body.clone();
        if let Some(object) = body.as_object_mut() {
            object.remove("current");
            object.remove("baseline");
        }
        let existing = store.realm_tree_projection(id);
        crate::models::merge_member_roster_current_changes(existing.as_ref(), &mut body)?;
        let frame = RealmProjectionFrame::Incremental(&body);
        let projection = reconcile_realm_projection(existing.as_ref(), frame);
        store.save_realm_tree_projection(id.to_owned(), projection.clone());
        // Collaboration role is installed from the verified genesis Commit.
        // Optional window-start display metadata cannot authorize MLS routing.
        let _ = ingest_message_events_from_projection(store, id, &projection);
        // Fold the discussion timeline into `raw_operations` too so the
        // card-detail Discussion tab renders local-first instead of
        // refetching + redecrypting the realm on every open.
        // MID-2 — harvest inlined `ak.member.identity.update`
        // event envelopes off the `members[]` roster entries. The
        // SDK's effective-set filter is applied lazily when a UI
        // surface needs to resolve a display identity.
        ingest_member_identity_events_from_projection(store, id, &projection);
    }
    let synced_theme = apply_account_data(store, response, &ctx.account.authority)?;
    store.apply_station_cas_account_data(&response.station_cas_account_data());
    // Fold holder-private delivery cells before Realm membership
    // adjudicates the inbox. If a frame carries both an older full
    // invite-delivery cell and membership=`join`, the joined roster
    // is authoritative for the final notification projection and
    // must not let the stale delivery re-add the invite afterward.
    store.ingest_recipient_deliveries(response.to_device())?;
    apply_notification_projection(
        store,
        response,
        &arkret_sdk::ActorId::account(ctx.account.authority.clone()),
    )?;

    Ok((synced_theme, realm_projection_changed))
}
