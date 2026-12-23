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

// ak.self.device_messages.read.list.v1 limits the combined Welcome and message queue.
const TO_DEVICE_PAGE_LIMIT: u32 = 100;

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
                    if garth::InboundDecoder::is_message(&event.kind) {
                        report.decoded_messages += 1;
                    } else {
                        report.decoded_events += 1;
                    }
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
            include_authority_signatures: Some(true),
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
            include_authority_signatures: Some(true),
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
        self.install_selected_realm(realm_id, false).await
    }

    /// Request a new signed detail baseline even if the durable cursor is
    /// already current. Garth omits replacement when there is no cursor.
    pub async fn refresh_selected_realm_until_complete(
        &self,
        realm_id: &arkret_sdk::RealmId,
    ) -> garth::Result<()> {
        self.install_selected_realm(realm_id, true).await?;
        // A tightened readable floor can leave the Account window preview-only
        // even though its signed current snapshot is complete. Follow the
        // independent Realm stream from its own verified checkpoint, as the
        // browser does. Never install preview rows as searchable originals.
        let stream = arkret_sdk::StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let store = self.state_store_handle();
        let checkpoint = store
            .read(|state| state.verified_commit_stream_cursor(&stream))
            .map_err(garth::Error::Storage)?;
        if self
            .projector
            .current_index()
            .await?
            .realm_history_matches_cut(realm_id, checkpoint.as_ref())
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?
        {
            return Ok(());
        }
        crate::realm_events_engine::refresh_read_only_history(
            &self.http,
            &self.projector.ctx.account.authority,
            realm_id,
            store,
        )
        .await
    }

    async fn install_selected_realm(
        &self,
        realm_id: &arkret_sdk::RealmId,
        refresh_detail: bool,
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
            if refresh_detail || window > 0 {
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
            && !self
                .frame
                .to_device
                .as_ref()
                .is_some_and(|frame| frame.has_more || frame.lost.unwrap_or(false))
            && self.account_data().is_empty()
            && self.notifications().is_empty()
            && self.frame.device_lists.is_none()
            && self.frame.realm_list.is_none()
            && self.frame.realm_list_changes.is_none()
    }
}

mod notification_senders;
mod post_commit;
mod refresh_read_cursors;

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

#[cfg(test)]
mod removal_schedule_tests;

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

#[cfg(test)]
mod tests;

mod account_projection;
pub(crate) use account_projection::apply_account_data_entries;
use account_projection::apply_account_frame_payload;

mod device_messages;
#[cfg(test)]
use device_messages::membership_operation_from_event;
use device_messages::{
    apply_account_data, apply_notification_projection, changed_device_accounts,
    device_summary_revokes_local_device, ingest_member_identity_events_from_projection,
    ingest_message_events_from_projection, invalidate_projected_device_directories,
    process_to_device_delivery,
};
pub(crate) use device_messages::{
    ingest_kanban_events, ingest_membership_events, ingest_message_events,
    ingest_message_projection_events, ingest_moderation_events,
};

mod membership;
use membership::{
    await_account_state_durable, prefetch_member_identity_proof_keys,
    refresh_projection_events_from_sync_response, rotate_live_device_id_after_revocation,
    run_idle_self_update_pass, run_realm_membership_removal_pass,
};

mod local_device;
use local_device::{
    finish_removal_scope_round, refresh_local_device_authoring_authority, removal_schedule_lock,
    removal_scope_stamp, removal_session_current, removal_targets,
};

mod run_loop;
pub(crate) use run_loop::publish_current_product_view;
pub use run_loop::run_sync_engine;
#[cfg(test)]
use run_loop::sync_exit_status;
use run_loop::{refresh_current_product_view, scope_rotate_realm_ids, selected_account_filter};
