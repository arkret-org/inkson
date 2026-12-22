//! One authenticated socket with independently owned canonical rail channels.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeFrameKind, AccountSubscribeParameters, AccountSubscribeReadAction,
};
use arkret_models_collaboration::sync_frames::websocket::*;
use arkret_wire::websocket_binding::WebSocketOperationId;
use garth::websocket::{BoxSocketFuture, WebSocketPacer, WebSocketTransportSelector};

const CHANNEL_FRAMES: usize = 32;
const CHANNEL_BYTES: usize = 8 * 1024 * 1024;
const CONNECTION_FRAMES: usize = 128;
const CONNECTION_BYTES: usize = 16 * 1024 * 1024;
const USED_CHANNELS: usize = 4096;
const OPEN_CHANNELS: usize = 16;
const RETIREMENT_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Default)]
pub struct InksonPacer;
impl WebSocketPacer for InksonPacer {
    fn pace(&self) -> BoxSocketFuture<'_, ()> {
        Box::pin(async move {
            crate::runtime_helpers::sleep_for(garth::websocket::socket::CHANNEL_PACE).await;
            Ok(())
        })
    }
}

#[derive(Debug)]
enum ChannelFailure {
    Local(String),
    Remote(arkret_wire::Problem),
}

#[derive(Debug)]
struct ChannelQueue {
    operation: WebSocketOperationId,
    selector: Vec<u8>,
    frames: VecDeque<(WebSocketServerFrame, usize)>,
    bytes: usize,
    sent: bool,
    opened: bool,
    abandoned: bool,
    closed: bool,
    failure: Option<ChannelFailure>,
}
#[derive(Debug, Default)]
struct RailQueues {
    channels: BTreeMap<String, ChannelQueue>,
    commands: VecDeque<WebSocketClientFrame>,
    refused: BTreeSet<Vec<u8>>,
    used: usize,
    channel_limit: Option<usize>,
    pending_bytes: usize,
    pending_frames: usize,
    ready: bool,
    closed: bool,
}

impl RailQueues {
    fn has_channel_capacity(&self) -> bool {
        self.used < USED_CHANNELS
            && self.channels.values().filter(|c| !c.closed).count()
                < self.channel_limit.unwrap_or(OPEN_CHANNELS)
    }

    fn has_owner(&self, operation: WebSocketOperationId, selector: &[u8]) -> bool {
        self.channels.values().any(|channel| {
            !channel.closed
                && !channel.abandoned
                && channel.operation == operation
                && (operation != WebSocketOperationId::CommittedEventStreamSubscribe
                    || channel.selector == selector)
        })
    }

    fn has_retiring_owner(&self, operation: WebSocketOperationId, selector: &[u8]) -> bool {
        self.channels.values().any(|channel| {
            !channel.closed
                && channel.abandoned
                && channel.operation == operation
                && (operation != WebSocketOperationId::CommittedEventStreamSubscribe
                    || channel.selector == selector)
        })
    }
}
#[derive(Clone, Debug, Default)]
pub struct SharedConnection {
    queues: Arc<Mutex<RailQueues>>,
}

fn operation(parameters: &WebSocketOpenParameters) -> WebSocketOperationId {
    match parameters {
        WebSocketOpenParameters::Account(_) => WebSocketOperationId::AccountStreamSubscribe,
        WebSocketOpenParameters::Events(_) => WebSocketOperationId::CommittedEventStreamSubscribe,
        WebSocketOpenParameters::Signal(_) => WebSocketOperationId::SignalStreamSubscribe,
    }
}
fn selector_key(parameters: &WebSocketOpenParameters) -> garth::Result<Vec<u8>> {
    let mut value =
        serde_json::to_value(parameters).map_err(|e| garth::Error::Protocol(e.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        for name in ["after", "catchup_requested", "filter_replaced"] {
            object.remove(name);
        }
    }
    Ok(arkret_sdk::canonical::canonical_json_bytes(&(
        operation(parameters),
        value,
    ))?)
}

impl SharedConnection {
    pub fn new() -> Self {
        Self::default()
    }
    fn with<R>(&self, f: impl FnOnce(&mut RailQueues) -> R) -> R {
        f(&mut self.queues.lock().unwrap_or_else(|p| p.into_inner()))
    }
    pub fn set_ready(&self, ready: bool) {
        self.with(|q| q.ready = ready);
    }
    pub(crate) fn set_channel_limit(&self, advertised: u32, welcomed: u32) {
        self.with(|q| {
            q.channel_limit = Some((advertised.min(welcomed) as usize).min(OPEN_CHANNELS));
        });
    }
    pub fn can_open(&self, parameters: &WebSocketOpenParameters) -> bool {
        let Ok(key) = selector_key(parameters) else {
            return false;
        };
        self.with(|q| {
            q.ready
                && !q.closed
                && !q.refused.contains(&key)
                && !q.has_owner(operation(parameters), &key)
                && !q.has_retiring_owner(operation(parameters), &key)
                && q.has_channel_capacity()
        })
    }
    pub fn open(
        &self,
        parameters: WebSocketOpenParameters,
    ) -> garth::Result<Option<SocketChannel>> {
        let key = selector_key(&parameters)?;
        parameters.validate_for(operation(&parameters))?;
        self.with(|q| {
            let operation = operation(&parameters);
            if q.has_owner(operation, &key) {
                return Err(garth::Error::Protocol(
                    "another consumer owns this socket selector".to_owned(),
                ));
            }
            if !q.ready || q.closed || q.refused.contains(&key) {
                return Ok(None);
            }
            if q.has_retiring_owner(operation, &key) {
                return Ok(None);
            }
            if !q.has_channel_capacity() {
                return Ok(None);
            }
            let id = crate::operation::uuid_v7();
            let open = WebSocketClientFrame::Open {
                channel_id: id.clone(),
                operation_id: operation,
                parameters,
            };
            open.validate()?;
            q.channels.insert(
                id.clone(),
                ChannelQueue {
                    operation,
                    selector: key,
                    frames: VecDeque::new(),
                    bytes: 0,
                    sent: false,
                    opened: false,
                    abandoned: false,
                    closed: false,
                    failure: None,
                },
            );
            q.used += 1;
            q.commands.push_back(open);
            Ok(Some(SocketChannel {
                id,
                connection: self.clone(),
            }))
        })
    }
    pub fn next_command(&self) -> Option<WebSocketClientFrame> {
        self.with(|q| {
            let command = if q.ready {
                q.commands.pop_front()?
            } else {
                let index = q
                    .commands
                    .iter()
                    .position(|command| !matches!(command, WebSocketClientFrame::Open { .. }))?;
                q.commands.remove(index)?
            };
            if let WebSocketClientFrame::Open { channel_id, .. } = &command
                && let Some(c) = q.channels.get_mut(channel_id)
            {
                c.sent = true;
            }
            Some(command)
        })
    }
    fn abandon(&self, id: &str) {
        self.with(|q| {
            let Some(c) = q.channels.get_mut(id) else { return; };
            if c.abandoned { return; }
            q.pending_bytes -= c.bytes;
            q.pending_frames -= c.frames.len();
            c.bytes = 0;
            c.frames.clear();
            c.abandoned = true;
            if !c.sent {
                q.commands.retain(|f| !matches!(f, WebSocketClientFrame::Open { channel_id, .. } if channel_id == id));
                q.channels.remove(id);
            } else if !c.closed {
                q.commands.push_back(WebSocketClientFrame::Close { channel_id: id.to_owned(), reason: WebSocketCloseReason::ClientRequest });
            }
        });
    }
    /// A failure is confined to this selector on this physical connection.
    pub fn refuse(&self, id: &str, reason: &str) {
        self.with(|q| {
            if let Some(c) = q.channels.get_mut(id) {
                q.refused.insert(c.selector.clone());
                c.failure = Some(ChannelFailure::Local(reason.to_owned()));
            }
        });
        self.abandon(id);
    }
    pub fn close(&self) {
        self.with(|q| {
            q.closed = true;
            q.ready = false;
            for c in q.channels.values_mut() {
                c.closed = true;
            }
        });
    }
    pub fn publish(&self, frame: WebSocketServerFrame) -> garth::Result<()> {
        let id = frame
            .channel_id()
            .ok_or_else(|| {
                garth::Error::Protocol("connection frame cannot enter a channel queue".to_owned())
            })?
            .to_owned();
        let bytes = arkret_sdk::canonical::canonical_json_bytes(&frame)?.len();
        let full = self.with(|q| -> garth::Result<bool> {
            let c = q.channels.get_mut(&id).ok_or_else(|| garth::Error::Protocol("unsolicited socket channel".to_owned()))?;
            match &frame {
                WebSocketServerFrame::Opened { .. } => {
                    if c.opened { return Err(garth::Error::Protocol("unexpected opened operation".to_owned())); }
                    c.opened = true;
                    return Ok(false);
                }
                WebSocketServerFrame::Data { .. } | WebSocketServerFrame::ChannelControl { .. } if !c.opened => {
                    return Err(garth::Error::Protocol("data before opened".to_owned()));
                }
                WebSocketServerFrame::ChannelError { error, .. } => {
                    let problem = arkret_wire::Problem::new(
                        error.code.as_str(), error.code.http_status(), error.message.clone(),
                    );
                    let failure = garth::Error::Api {
                        status: problem.status,
                        error: Box::new(problem.clone()), retry_after: None,
                    };
                    // A bad resume handle retires only that handle. The
                    // consumer can reopen this selector after clearing it.
                    if !failure.is_invalid_cursor() {
                        q.refused.insert(c.selector.clone());
                    }
                    c.failure = Some(ChannelFailure::Remote(problem));
                    c.closed = true;
                    return Ok(false);
                }
                WebSocketServerFrame::Closed { .. } => { c.closed = true; return Ok(false); }
                _ => {}
            }
            if c.abandoned { return Ok(false); }
            if c.closed { return Err(garth::Error::Protocol("frame after channel termination".to_owned())); }
            let signal_data = matches!(&frame, WebSocketServerFrame::Data { payload: WebSocketDataPayload::Signal(_), .. });
            let account = c.operation == WebSocketOperationId::AccountStreamSubscribe;
            let full = c.frames.len() >= CHANNEL_FRAMES || c.bytes + bytes > CHANNEL_BYTES
                || q.pending_frames >= CONNECTION_FRAMES - if account { 0 } else { CHANNEL_FRAMES }
                || q.pending_bytes + bytes > CONNECTION_BYTES - if account { 0 } else { CHANNEL_BYTES };
            if full { return Ok(!signal_data); }
            if matches!(&frame, WebSocketServerFrame::ChannelControl { payload, .. } if payload.is_terminal()) { c.closed = true; }
            c.bytes += bytes;
            c.frames.push_back((frame, bytes));
            q.pending_bytes += bytes;
            q.pending_frames += 1;
            Ok(false)
        })?;
        if full {
            self.refuse(&id, "socket channel backlog");
        }
        Ok(())
    }
    fn pop(&self, id: &str) -> garth::Result<Option<WebSocketServerFrame>> {
        self.with(|q| {
            let c = q
                .channels
                .get_mut(id)
                .ok_or_else(|| garth::Error::Http("socket channel retired".to_owned()))?;
            if let Some((frame, bytes)) = c.frames.pop_front() {
                c.bytes -= bytes;
                q.pending_bytes -= bytes;
                q.pending_frames -= 1;
                return Ok(Some(frame));
            }
            if let Some(failure) = &c.failure {
                return Err(match failure {
                    ChannelFailure::Local(reason) => garth::Error::Http(reason.clone()),
                    ChannelFailure::Remote(problem) => garth::Error::Api {
                        status: problem.status,
                        error: Box::new(problem.clone()),
                        retry_after: None,
                    },
                });
            }
            if q.closed || c.closed {
                return Err(garth::Error::Http("socket channel closed".to_owned()));
            }
            Ok(None)
        })
    }
}

/// Only the consumer owns this handle; dropping it cancels this channel.
#[derive(Debug)]
pub struct SocketChannel {
    id: String,
    connection: SharedConnection,
}
impl Drop for SocketChannel {
    fn drop(&mut self) {
        self.connection.abandon(&self.id);
    }
}
impl SocketChannel {
    pub async fn next_frame(&mut self) -> garth::Result<WebSocketServerFrame> {
        loop {
            if let Some(frame) = self.connection.pop(&self.id)? {
                return Ok(frame);
            }
            InksonPacer.pace().await?;
        }
    }
    pub async fn next_event_frame(&mut self) -> garth::Result<Option<arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrame>>{
        match self.next_frame().await? {
            WebSocketServerFrame::Data {
                payload: WebSocketDataPayload::Events(frame),
                ..
            }
            | WebSocketServerFrame::ChannelControl {
                payload: WebSocketChannelControlPayload::Events(frame),
                ..
            } => Ok(Some(*frame)),
            WebSocketServerFrame::ChannelControl {
                payload: WebSocketChannelControlPayload::Heartbeat(_),
                ..
            } => Ok(Some(
                serde_json::from_value(serde_json::json!({"kind":"heartbeat"}))
                    .map_err(|e| garth::Error::Protocol(e.to_string()))?,
            )),
            _ => Err(garth::Error::Protocol(
                "wrong committed channel payload".to_owned(),
            )),
        }
    }
}
impl garth::signal::SignalFrameSource for SocketChannel {
    async fn next_frame(
        &mut self,
    ) -> garth::Result<Option<arkret_models_collaboration::SignalStreamFrame>> {
        match SocketChannel::next_frame(self).await? {
            WebSocketServerFrame::Data {
                payload: WebSocketDataPayload::Signal(frame),
                ..
            }
            | WebSocketServerFrame::ChannelControl {
                payload: WebSocketChannelControlPayload::Signal(frame),
                ..
            } => Ok(Some(*frame)),
            WebSocketServerFrame::ChannelControl {
                payload: WebSocketChannelControlPayload::Heartbeat(_),
                ..
            } => Ok(Some(
                arkret_models_collaboration::SignalStreamFrame::Heartbeat,
            )),
            _ => Err(garth::Error::Protocol(
                "wrong Signal channel payload".to_owned(),
            )),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct WebSocketRail {
    inner: Arc<Mutex<RailState>>,
}
#[derive(Debug, Default)]
struct RailState {
    connection: Option<SharedConnection>,
    selector: Option<WebSocketTransportSelector>,
    #[cfg(feature = "spec-conformance")]
    applied_checkpoint: Option<String>,
    #[cfg(feature = "spec-conformance")]
    applied_heartbeats: u64,
}
impl WebSocketRail {
    fn with<R>(&self, f: impl FnOnce(&mut RailState) -> R) -> R {
        f(&mut self.inner.lock().unwrap_or_else(|p| p.into_inner()))
    }
    /// Native observers can correlate wire controls with completed follower processing.
    #[cfg(feature = "spec-conformance")]
    pub fn applied_event_controls(&self) -> (Option<String>, u64) {
        self.with(|s| (s.applied_checkpoint.clone(), s.applied_heartbeats))
    }

    #[cfg(feature = "spec-conformance")]
    pub(crate) fn record_applied_event_control(
        &self,
        frame: &arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrame,
    ) {
        use arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrameKind as Kind;

        self.with(|s| match frame.kind {
            Kind::Checkpoint => s.applied_checkpoint.clone_from(&frame.cursor),
            Kind::Heartbeat => s.applied_heartbeats += 1,
            _ => {}
        });
    }

    pub fn set_selector(&self, selector: WebSocketTransportSelector) {
        self.with(|s| s.selector = Some(selector));
    }
    pub fn is_advertised(&self) -> bool {
        self.with(|s| {
            s.selector
                .as_ref()
                .is_some_and(|v| v.descriptor().is_some())
        })
    }
    pub fn base_url(&self) -> Option<String> {
        self.with(|s| {
            s.selector
                .as_ref()
                .and_then(|v| v.descriptor())
                .map(|v| v.base_url.clone())
        })
    }
    pub fn max_frame_bytes(&self) -> Option<u32> {
        self.with(|s| {
            s.selector
                .as_ref()
                .and_then(|v| v.descriptor())
                .map(|v| v.max_frame_bytes)
        })
    }
    pub fn max_channel_count(&self) -> Option<u32> {
        self.with(|s| {
            s.selector
                .as_ref()
                .and_then(|v| v.descriptor())
                .map(|v| v.max_channel_count)
        })
    }
    pub fn attach(&self, connection: SharedConnection) {
        self.with(|s| s.connection = Some(connection));
    }
    pub fn detach(&self) {
        self.with(|s| {
            if let Some(c) = s.connection.take() {
                c.close();
            }
        });
    }
    /// Account selection retires both the connection and its Station route.
    pub(crate) fn reset_for_account_switch(&self) {
        self.with(|state| {
            if let Some(connection) = state.connection.take() {
                connection.close();
            }
            state.selector = None;
        });
    }
    pub fn is_live(&self) -> bool {
        self.connection()
            .is_some_and(|c| c.with(|q| q.ready && !q.closed))
    }
    pub fn connection(&self) -> Option<SharedConnection> {
        self.with(|s| s.connection.clone())
    }
    pub fn can_open(&self, parameters: &WebSocketOpenParameters) -> bool {
        self.connection().is_some_and(|c| c.can_open(parameters))
    }
    pub fn open(
        &self,
        parameters: WebSocketOpenParameters,
    ) -> garth::Result<Option<SocketChannel>> {
        match self.connection() {
            Some(c) => c.open(parameters),
            None => Ok(None),
        }
    }
    /// A normal batch rollover must not start HTTP while its previous socket
    /// channel is awaiting the server's close acknowledgement. A missing ACK
    /// gets only a bounded grace period before the retired consumer's HTTP
    /// replacement may proceed.
    async fn open_preferred(
        &self,
        parameters: WebSocketOpenParameters,
    ) -> garth::Result<Option<SocketChannel>> {
        use futures_util::future::{Either, select};
        parameters.validate_for(operation(&parameters))?;
        let key = selector_key(&parameters)?;
        let wait = async {
            loop {
                let retiring = self.connection().is_some_and(|connection| {
                    connection.with(|q| {
                        q.ready && !q.closed && q.has_retiring_owner(operation(&parameters), &key)
                    })
                });
                if !retiring {
                    return self.open(parameters.clone());
                }
                InksonPacer.pace().await?;
            }
        };
        match select(
            Box::pin(wait),
            Box::pin(crate::runtime_helpers::sleep_for(RETIREMENT_GRACE)),
        )
        .await
        {
            Either::Left((result, _)) => result,
            Either::Right(_) => Ok(None),
        }
    }
    pub fn on_close(
        &self,
        code: arkret_wire::websocket_binding::WebSocketCloseCode,
        delay: Option<u32>,
    ) -> WebSocketTransportAction {
        self.detach();
        self.with(|s| {
            s.selector
                .as_mut()
                .map_or(WebSocketTransportAction::FallbackHttp, |v| {
                    v.on_close(code, delay)
                })
        })
    }
    pub fn on_handshake_failure(
        &self,
        failure: WebSocketUpgradeFailure,
    ) -> WebSocketTransportAction {
        self.detach();
        self.with(|s| {
            s.selector
                .as_mut()
                .map_or(WebSocketTransportAction::FallbackHttp, |v| {
                    v.on_handshake_failure(failure)
                })
        })
    }
    pub fn welcomed(&self) {
        self.with(|s| {
            if let Some(v) = s.selector.as_mut() {
                v.welcomed();
            }
        });
    }
}

#[derive(Clone, Debug)]
pub struct StreamRail<H> {
    http: H,
    rail: WebSocketRail,
}
impl<H> StreamRail<H> {
    pub fn select(rail: &WebSocketRail, http: H) -> Self {
        Self {
            http,
            rail: rail.clone(),
        }
    }
    pub fn http(&self) -> &H {
        &self.http
    }
}
impl<H: garth::AccountSubscribeTransport> garth::AccountSubscribeTransport for StreamRail<H> {
    async fn subscribe(
        &self,
        request: &AccountSubscribeParameters,
    ) -> garth::Result<AccountSubscribeReadAction> {
        let parameters = WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            after: request.after.clone(),
            catchup: request.catchup,
            filter: request.filter.clone(),
            wait_for: None,
            realm_list_parameters: request.realm_list_parameters.clone(),
            replace_filter: request.replace_filter,
            include_authority_signatures: Some(true),
        });
        loop {
            if let Some(mut channel) = self.rail.open_preferred(parameters.clone()).await? {
                let mut folder =
                    arkret_sdk::http_client::AccountSubscribeFolder::for_request(request);
                loop {
                    let frame = match channel.next_frame().await? {
                        WebSocketServerFrame::Data {
                            payload: WebSocketDataPayload::Account(f),
                            ..
                        }
                        | WebSocketServerFrame::ChannelControl {
                            payload: WebSocketChannelControlPayload::Account(f),
                            ..
                        } => *f,
                        WebSocketServerFrame::ChannelControl {
                            payload: WebSocketChannelControlPayload::Heartbeat(_),
                            ..
                        } => serde_json::from_value(serde_json::json!({"kind":"heartbeat"}))
                            .map_err(|e| garth::Error::Protocol(e.to_string()))?,
                        _ => {
                            return Err(garth::Error::Protocol(
                                "wrong account channel payload".to_owned(),
                            ));
                        }
                    };
                    let kind = frame.kind;
                    let is_dropped = kind == AccountSubscribeFrameKind::Dropped;
                    let had_pending_frames = folder.has_pending_frames();
                    let interrupt = frame.interrupt()?;
                    let done = folder.push(frame)?;
                    if is_dropped && had_pending_frames {
                        return Ok(folder.finish()?);
                    }
                    if let Some(interrupt) = interrupt {
                        return Err(arkret_sdk::http_client::Error::AccountStreamInterrupt(
                            interrupt,
                        )
                        .into());
                    }
                    if done
                        || (!request.catchup.unwrap_or(false)
                            && matches!(
                                kind,
                                AccountSubscribeFrameKind::Delta
                                    | AccountSubscribeFrameKind::Checkpoint
                            ))
                        || (kind == AccountSubscribeFrameKind::Heartbeat
                            && folder.reconnect_cursor().is_some()
                            && !request.catchup.unwrap_or(false))
                    {
                        return Ok(folder.finish()?);
                    }
                }
            }
            let pending = self.http.subscribe(request);
            let mut pending = Box::pin(pending);
            loop {
                use futures_util::future::{Either, select};
                match select(pending, Box::pin(InksonPacer.pace())).await {
                    Either::Left((result, _)) => return result,
                    Either::Right((paced, future)) => {
                        paced?;
                        pending = future;
                        if self.rail.can_open(&parameters) {
                            // A preferred rail becoming ready is a lifecycle
                            // transition. Retain the original durable request and
                            // retire HTTP before opening its socket replacement.
                            drop(pending);
                            break;
                        }
                    }
                }
            }
        }
    }
}

pub enum CommittedRailSource {
    Http { stream: arkret_sdk::http_client::CommittedEventSubscribeFrameStream, rail: WebSocketRail, parameters: WebSocketOpenParameters },
    Socket { channel: SocketChannel, trace: arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventStreamTrace },
}
impl CommittedRailSource {
    pub async fn open(
        http: &arkret_sdk::http_client::Client,
        rail: &WebSocketRail,
        realm: arkret_sdk::RealmId,
        after: Option<String>,
    ) -> garth::Result<Self> {
        let parameters = WebSocketOpenParameters::Events(WebSocketEventsOpenParameters {
            // The live reducer installs originals, never provisional projections.
            include_authority_signatures: Some(true),
            stream_refs: Some(vec![arkret_sdk::StreamRef::Realm {
                realm_id: realm.clone(),
            }]),
            actor_ids: None,
            catchup: after.as_ref().map(|_| true),
            after: after.clone(),
        });
        if let Some(channel) = rail.open_preferred(parameters.clone()).await? {
            return Ok(Self::Socket { channel, trace: arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventStreamTrace::for_selection(after.is_some(), after, vec![arkret_sdk::StreamRef::Realm { realm_id: realm }]).require_originals(true) });
        }
        let mut options = arkret_sdk::http_client::CommittedEventSubscribeOptions::new()
            .include_authority_signatures(true)
            .stream(arkret_sdk::StreamRef::Realm { realm_id: realm });
        if let Some(after) = after {
            options = options.after(after).catchup(true);
        }
        Ok(Self::Http {
            stream: http.committed_event_subscribe_frames(&options).await?,
            rail: rail.clone(),
            parameters,
        })
    }
    pub async fn next_frame(&mut self) -> garth::Result<Option<arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrame>>{
        match self {
            Self::Socket { channel, trace } => {
                let frame = channel.next_event_frame().await?;
                if let Some(frame) = &frame {
                    trace
                        .push(frame)
                        .map_err(|e| garth::Error::Protocol(e.to_string()))?;
                }
                Ok(frame)
            }
            Self::Http {
                stream,
                rail,
                parameters,
            } => loop {
                use futures_util::future::{Either, select};
                if rail.can_open(parameters) {
                    return Err(garth::Error::Http("committed transport handoff".to_owned()));
                }
                match select(Box::pin(stream.next_frame()), Box::pin(InksonPacer.pace())).await {
                    Either::Left((frame, _)) => return Ok(frame?),
                    Either::Right((paced, _)) => {
                        paced?;
                    }
                }
            },
        }
    }
}

pub enum SignalRailSource {
    Http {
        stream: arkret_sdk::http_client::SignalSubscribeFrameStream,
        rail: WebSocketRail,
    },
    Socket(SocketChannel),
}
impl SignalRailSource {
    pub async fn open(
        http: &arkret_sdk::http_client::Client,
        rail: &WebSocketRail,
    ) -> garth::Result<Self> {
        if let Some(channel) = rail
            .open_preferred(WebSocketOpenParameters::Signal(
                WebSocketSignalOpenParameters {},
            ))
            .await?
        {
            return Ok(Self::Socket(channel));
        }
        Ok(Self::Http {
            stream: http.signal_subscribe_frames().await?,
            rail: rail.clone(),
        })
    }
}
impl garth::signal::SignalFrameSource for SignalRailSource {
    async fn next_frame(
        &mut self,
    ) -> garth::Result<Option<arkret_models_collaboration::SignalStreamFrame>> {
        match self {
            Self::Socket(channel) => garth::signal::SignalFrameSource::next_frame(channel).await,
            Self::Http { stream, rail } => loop {
                use futures_util::future::{Either, select};
                if rail.can_open(&WebSocketOpenParameters::Signal(
                    WebSocketSignalOpenParameters {},
                )) {
                    return Err(garth::Error::Http("Signal transport handoff".to_owned()));
                }
                match select(Box::pin(stream.next_frame()), Box::pin(InksonPacer.pace())).await {
                    Either::Left((frame, _)) => return Ok(frame?),
                    Either::Right((paced, _)) => {
                        paced?;
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests;
