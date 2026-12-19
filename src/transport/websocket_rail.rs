//! One authenticated socket with independently owned canonical rail channels.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeFrameKind, AccountSubscribeParameters, AccountSubscribeReadAction,
};
use arkret_models_collaboration::sync_frames::websocket::*;
use arkret_wire::websocket_binding::WebSocketOperationId;
use garth::websocket::{BoxSocketFuture, WebSocketPacer};

use super::websocket::{
    WebSocketHandshakeFailure, WebSocketTransportDecision, WebSocketTransportSelector,
};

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
    ) -> WebSocketTransportDecision {
        self.detach();
        self.with(|s| {
            s.selector
                .as_mut()
                .map_or(WebSocketTransportDecision::FallbackHttp, |v| {
                    v.on_close(code, delay)
                })
        })
    }
    pub fn on_handshake_failure(
        &self,
        failure: WebSocketHandshakeFailure,
    ) -> WebSocketTransportDecision {
        self.detach();
        self.with(|s| {
            s.selector
                .as_mut()
                .map_or(WebSocketTransportDecision::FallbackHttp, |v| {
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
            include_authority_signatures: request.include_authority_signatures,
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
            include_authority_signatures: None,
            stream_refs: Some(vec![arkret_sdk::StreamRef::Realm {
                realm_id: realm.clone(),
            }]),
            actor_ids: None,
            catchup: after.as_ref().map(|_| true),
            after: after.clone(),
        });
        if let Some(channel) = rail.open_preferred(parameters.clone()).await? {
            return Ok(Self::Socket { channel, trace: arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventStreamTrace::for_selection(after.is_some(), after, vec![arkret_sdk::StreamRef::Realm { realm_id: realm }]) });
        }
        let mut options = arkret_sdk::http_client::CommittedEventSubscribeOptions::new()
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
mod tests {
    use super::*;
    #[test]
    fn account_wait_targets_have_distinct_channel_identity() {
        let first = WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            wait_for: Some("ak:cursor:MDE".into()),
            ..Default::default()
        });
        let second = WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            wait_for: Some("ak:cursor:MDI".into()),
            ..Default::default()
        });
        assert_ne!(
            selector_key(&first).unwrap(),
            selector_key(&second).unwrap()
        );
    }
    fn signal() -> WebSocketOpenParameters {
        WebSocketOpenParameters::Signal(WebSocketSignalOpenParameters::default())
    }
    fn events() -> WebSocketOpenParameters {
        WebSocketOpenParameters::Events(WebSocketEventsOpenParameters {
            include_authority_signatures: None,
            stream_refs: Some(vec![arkret_sdk::StreamRef::Realm {
                realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [7; 32],
                )),
            }]),
            actor_ids: None,
            after: None,
            catchup: None,
        })
    }
    fn other_events() -> WebSocketOpenParameters {
        let WebSocketOpenParameters::Events(mut parameters) = events() else {
            unreachable!()
        };
        parameters.stream_refs = Some(vec![arkret_sdk::StreamRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [8; 32],
            )),
        }]);
        WebSocketOpenParameters::Events(parameters)
    }
    #[test]
    fn one_event_selector_has_one_owner_even_when_resume_parameters_change() {
        let connection = SharedConnection::new();
        connection.set_ready(true);
        let event = connection.open(events()).unwrap().unwrap();
        let WebSocketOpenParameters::Events(mut resumed) = events() else {
            unreachable!()
        };
        resumed.after = Some("ak:cursor:cmVzdW1lZA".into());
        resumed.catchup = Some(true);
        let resumed = WebSocketOpenParameters::Events(resumed);
        assert!(!connection.can_open(&resumed));
        assert!(connection.open(resumed.clone()).is_err());
        connection.set_ready(false);
        assert!(connection.open(resumed.clone()).is_err());
        connection.set_ready(true);
        assert!(connection.can_open(&other_events()));
        let other = connection.open(other_events()).unwrap().unwrap();
        let signal = connection.open(signal()).unwrap().unwrap();
        assert!(!connection.can_open(&self::signal()));
        drop(event);
        // An unsent open has no remote consumer to retire.
        assert!(connection.can_open(&resumed));
        let replacement = connection.open(resumed).unwrap().unwrap();
        assert!(connection.pop(&other.id).unwrap().is_none());
        assert!(connection.pop(&signal.id).unwrap().is_none());
        assert!(connection.pop(&replacement.id).unwrap().is_none());
    }

    #[test]
    fn negotiated_capacity_and_sent_owner_wait_for_remote_retirement() {
        for (advertised, welcomed) in [(1, 16), (16, 1), (1, 1)] {
            let connection = SharedConnection::new();
            connection.set_channel_limit(advertised, welcomed);
            connection.set_ready(true);
            let event = connection.open(events()).unwrap().unwrap();
            let id = event.id.clone();
            assert!(matches!(
                connection.next_command(),
                Some(WebSocketClientFrame::Open { .. })
            ));
            drop(event);
            assert!(!connection.can_open(&events()));
            assert!(connection.open(events()).unwrap().is_none());
            assert!(!connection.can_open(&signal()));
            assert!(connection.open(signal()).unwrap().is_none());
            assert!(matches!(
                connection.next_command(),
                Some(WebSocketClientFrame::Close { .. })
            ));
            // Sending close does not itself release the server's channel quota.
            assert!(!connection.can_open(&signal()));
            connection
                .publish(WebSocketServerFrame::Closed {
                    channel_id: id,
                    reason: WebSocketClosedReason::ClientRequest,
                })
                .unwrap();
            assert!(connection.can_open(&signal()));
            assert!(connection.can_open(&events()));
            let signal = connection.open(signal()).unwrap().unwrap();
            assert!(!connection.can_open(&events()));
            assert!(connection.pop(&signal.id).unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn all_three_rails_wait_for_close_ack_before_healthy_rollover() {
        use futures_util::FutureExt;
        for parameters in [
            WebSocketOpenParameters::Account(WebSocketAccountOpenParameters::default()),
            events(),
            signal(),
        ] {
            let connection = SharedConnection::new();
            connection.set_channel_limit(1, 1);
            connection.set_ready(true);
            let channel = connection.open(parameters.clone()).unwrap().unwrap();
            let id = channel.id.clone();
            connection.next_command().unwrap();
            drop(channel);
            assert!(matches!(
                connection.next_command(),
                Some(WebSocketClientFrame::Close { .. })
            ));
            let rail = WebSocketRail::default();
            rail.attach(connection.clone());
            let mut rollover = Box::pin(rail.open_preferred(parameters.clone()));
            assert!(rollover.as_mut().now_or_never().is_none());
            assert!(connection.next_command().is_none());
            connection
                .publish(WebSocketServerFrame::Closed {
                    channel_id: id,
                    reason: WebSocketClosedReason::ClientRequest,
                })
                .unwrap();
            let replacement = tokio::time::timeout(std::time::Duration::from_secs(1), rollover)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let Some(WebSocketClientFrame::Open {
                parameters: actual, ..
            }) = connection.next_command()
            else {
                panic!("replacement must use the socket after the close ACK")
            };
            assert_eq!(actual, parameters);
            assert!(connection.pop(&replacement.id).unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn a_missing_close_ack_has_a_bounded_wait_and_cancellation_opens_nothing() {
        use futures_util::FutureExt;
        let connection = SharedConnection::new();
        connection.set_ready(true);
        let channel = connection.open(signal()).unwrap().unwrap();
        connection.next_command().unwrap();
        drop(channel);
        connection.next_command().unwrap();
        let rail = WebSocketRail::default();
        rail.attach(connection.clone());
        let mut cancelled = Box::pin(rail.open_preferred(signal()));
        assert!(cancelled.as_mut().now_or_never().is_none());
        drop(cancelled);
        assert!(connection.next_command().is_none());
        assert!(
            tokio::time::timeout(
                RETIREMENT_GRACE + std::time::Duration::from_secs(1),
                rail.open_preferred(signal()),
            )
            .await
            .unwrap()
            .unwrap()
            .is_none()
        );
        assert!(connection.next_command().is_none());
    }
    #[test]
    fn unpublished_and_unadvertised_rail_keeps_http_available() {
        let rail = WebSocketRail::default();
        assert!(!rail.is_live());
        assert!(!rail.is_advertised());
        assert!(rail.open(signal()).unwrap().is_none());
    }
    #[test]
    fn consumers_own_opens_and_dropping_unsent_channel_cancels_only_that_open() {
        let c = SharedConnection::new();
        c.set_ready(true);
        let s = c.open(signal()).unwrap().unwrap();
        let e = c.open(events()).unwrap().unwrap();
        assert!(c.open(signal()).is_err());
        drop(s);
        assert!(matches!(
            c.next_command(),
            Some(WebSocketClientFrame::Open {
                operation_id: WebSocketOperationId::CommittedEventStreamSubscribe,
                ..
            })
        ));
        assert!(c.next_command().is_none());
        drop(e);
        assert!(matches!(
            c.next_command(),
            Some(WebSocketClientFrame::Close { .. })
        ));
    }
    #[test]
    fn invalid_resume_preserves_api_semantics_and_only_reopens_its_selector() {
        let connection = SharedConnection::new();
        connection.set_ready(true);
        let events = events();
        let stream = connection.open(events.clone()).unwrap().unwrap();
        let signal = connection.open(signal()).unwrap().unwrap();
        connection.next_command();
        connection.next_command();
        connection
            .publish(WebSocketServerFrame::ChannelError {
                channel_id: stream.id.clone(),
                error: arkret_wire::WebSocketTransportError::new(
                    arkret_wire::ErrorCode::CursorInvalid,
                    "invalid committed stream cursor",
                ),
            })
            .unwrap();
        let failure = connection.pop(&stream.id).unwrap_err();
        assert!(failure.is_invalid_cursor());
        assert!(connection.can_open(&events));
        assert!(connection.pop(&signal.id).unwrap().is_none());
        drop(stream);
        assert!(connection.open(events).unwrap().is_some());
        assert!(connection.with(|q| !q.closed && q.pending_bytes == 0));
    }

    #[test]
    fn refused_selector_does_not_disable_other_operations_or_invent_a_cursor() {
        let c = SharedConnection::new();
        c.set_ready(true);
        let mut s = c.open(signal()).unwrap().unwrap();
        let e = c.open(events()).unwrap().unwrap();
        let _ = c.next_command();
        c.refuse(&s.id, "denied");
        assert!(!c.can_open(&signal()));
        assert!(!c.can_open(&events()));
        assert!(c.can_open(&other_events()));
        assert!(c.pop(&s.id).is_err());
        assert!(c.pop(&e.id).unwrap().is_none());
        assert!(c.with(|q| q.pending_bytes == 0 && q.pending_frames == 0));
        let _ = &mut s;
    }

    async fn verify_http_handoff(kind: AccountSubscribeFrameKind) {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Cancelled(Arc<AtomicBool>);
        impl Drop for Cancelled {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        struct Http {
            started: Arc<AtomicBool>,
            cancelled: Arc<AtomicBool>,
        }
        impl garth::AccountSubscribeTransport for Http {
            async fn subscribe(
                &self,
                _: &AccountSubscribeParameters,
            ) -> garth::Result<AccountSubscribeReadAction> {
                let _cancelled = Cancelled(self.cancelled.clone());
                self.started.store(true, Ordering::SeqCst);
                futures_util::future::pending().await
            }
        }
        let started = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let rail = WebSocketRail::default();
        let transport = StreamRail::select(
            &rail,
            Http {
                started: started.clone(),
                cancelled: cancelled.clone(),
            },
        );
        let request = AccountSubscribeParameters {
            after: Some("ak:cursor:YmVmb3JlLXVwZ3JhZGU".into()),
            catchup: Some(false),
            filter: Some(
                serde_json::from_value(serde_json::json!({
                    "realm_ids": [], "max_window_event_count": 20, "member_lazy_loading_requested": true,
                }))
                .unwrap(),
            ),
            ..Default::default()
        };
        let expected = WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            after: request.after.clone(),
            catchup: request.catchup,
            filter: request.filter.clone(),
            wait_for: None,
            realm_list_parameters: request.realm_list_parameters.clone(),
            replace_filter: request.replace_filter,
            include_authority_signatures: request.include_authority_signatures,
        });
        let attempt = tokio::spawn(async move {
            garth::AccountSubscribeTransport::subscribe(&transport, &request).await
        });
        while !started.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        let connection = SharedConnection::new();
        connection.set_ready(true);
        rail.attach(connection.clone());
        let command = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let Some(command) = connection.next_command() {
                    break command;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(cancelled.load(Ordering::SeqCst));
        let WebSocketClientFrame::Open {
            channel_id,
            operation_id: _,
            parameters,
        } = command
        else {
            panic!("handoff must open the replacement consumer");
        };
        assert_eq!(
            serde_json::to_value(parameters).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        connection
            .publish(WebSocketServerFrame::Opened {
                channel_id: channel_id.clone(),
            })
            .unwrap();
        let frame = Box::new(
            serde_json::from_value(
                serde_json::json!({"kind": kind, "cursor":"ak:cursor:YWZ0ZXItdXBncmFkZQ"}),
            )
            .unwrap(),
        );
        connection
            .publish(if kind == AccountSubscribeFrameKind::Delta {
                WebSocketServerFrame::Data {
                    channel_id: channel_id.clone(),
                    payload: WebSocketDataPayload::Account(frame),
                }
            } else {
                WebSocketServerFrame::ChannelControl {
                    channel_id: channel_id.clone(),
                    payload: WebSocketChannelControlPayload::Account(frame),
                }
            })
            .unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), attempt)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let AccountSubscribeReadAction::Batch(batch) = result else {
            panic!("a preferred transport handoff must not request backoff or cursor reset");
        };
        assert_eq!(batch.cursor, "ak:cursor:YWZ0ZXItdXBncmFkZQ");
        assert_eq!(
            batch.frames.len(),
            usize::from(kind == AccountSubscribeFrameKind::Delta)
        );
        assert!(matches!(connection.next_command(),
            Some(WebSocketClientFrame::Close { channel_id: closed, .. }) if closed == channel_id));
        assert!(connection.next_command().is_none());
    }

    #[tokio::test]
    async fn http_handoff_retires_the_old_consumer_and_completes_the_same_request() {
        verify_http_handoff(AccountSubscribeFrameKind::Delta).await;
    }

    #[tokio::test]
    async fn http_handoff_completes_a_checkpoint_without_fabricating_a_delta() {
        verify_http_handoff(AccountSubscribeFrameKind::Checkpoint).await;
    }

    #[tokio::test]
    async fn initial_catchup_checkpoint_keeps_its_consumer_until_catchup_complete() {
        struct NoHttp;
        impl garth::AccountSubscribeTransport for NoHttp {
            async fn subscribe(
                &self,
                _: &AccountSubscribeParameters,
            ) -> garth::Result<AccountSubscribeReadAction> {
                panic!("the ready socket must own this subscription");
            }
        }
        let rail = WebSocketRail::default();
        let connection = SharedConnection::new();
        connection.set_ready(true);
        rail.attach(connection.clone());
        let transport = StreamRail::select(&rail, NoHttp);
        let attempt = tokio::spawn(async move {
            garth::AccountSubscribeTransport::subscribe(
                &transport,
                &AccountSubscribeParameters {
                    catchup: Some(true),
                    ..Default::default()
                },
            )
            .await
        });
        let command = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let Some(command) = connection.next_command() {
                    break command;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let WebSocketClientFrame::Open { channel_id, .. } = command else {
            panic!("open required")
        };
        connection
            .publish(WebSocketServerFrame::Opened {
                channel_id: channel_id.clone(),
            })
            .unwrap();
        let control = |kind: &str, cursor: &str| WebSocketServerFrame::ChannelControl {
            channel_id: channel_id.clone(),
            payload: WebSocketChannelControlPayload::Account(Box::new(
                serde_json::from_value(serde_json::json!({"kind":kind, "cursor":cursor})).unwrap(),
            )),
        };
        connection
            .publish(control("checkpoint", "ak:cursor:initial-baseline"))
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !connection.with(|q| {
                q.channels
                    .get(&channel_id)
                    .is_some_and(|c| c.frames.is_empty())
            }) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            !attempt.is_finished(),
            "the baseline checkpoint is not catchup completion"
        );
        assert!(connection.next_command().is_none());
        connection
            .publish(control("catchup_complete", "ak:cursor:initial-complete"))
            .unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), attempt)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let AccountSubscribeReadAction::Batch(batch) = result else {
            panic!("validated batch required")
        };
        assert_eq!(batch.cursor, "ak:cursor:initial-complete");
        assert!(batch.frames.is_empty());
        assert!(
            matches!(connection.next_command(), Some(WebSocketClientFrame::Close {channel_id: closed, ..}) if closed == channel_id)
        );
    }

    #[tokio::test]
    async fn http_refusal_still_fails_when_no_preferred_rail_is_available() {
        struct Refused;
        impl garth::AccountSubscribeTransport for Refused {
            async fn subscribe(
                &self,
                _: &AccountSubscribeParameters,
            ) -> garth::Result<AccountSubscribeReadAction> {
                Err(garth::Error::Api {
                    status: 403,
                    error: Box::new(arkret_wire::Problem::new(
                        "capability_denied",
                        403,
                        "refused",
                    )),
                    retry_after: None,
                })
            }
        }
        let transport = StreamRail::select(&WebSocketRail::default(), Refused);
        assert!(matches!(
            garth::AccountSubscribeTransport::subscribe(
                &transport,
                &AccountSubscribeParameters::default()
            )
            .await,
            Err(garth::Error::Api { status: 403, .. })
        ));
    }

    #[tokio::test]
    async fn exhausted_socket_budget_keeps_one_uninterrupted_http_consumer() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Http(Arc<AtomicUsize>);
        impl garth::AccountSubscribeTransport for Http {
            async fn subscribe(
                &self,
                _: &AccountSubscribeParameters,
            ) -> garth::Result<AccountSubscribeReadAction> {
                self.0.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(garth::websocket::socket::CHANNEL_PACE * 3).await;
                Err(garth::Error::Api {
                    status: 403,
                    error: Box::new(arkret_wire::Problem::new(
                        "capability_denied",
                        403,
                        "refused",
                    )),
                    retry_after: None,
                })
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let connection = SharedConnection::new();
        connection.set_ready(true);
        connection.with(|q| q.used = USED_CHANNELS);
        let rail = WebSocketRail::default();
        rail.attach(connection.clone());
        let transport = StreamRail::select(&rail, Http(calls.clone()));
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            garth::AccountSubscribeTransport::subscribe(
                &transport,
                &AccountSubscribeParameters::default(),
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(garth::Error::Api { status: 403, .. })));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(connection.next_command().is_none());
    }

    #[test]
    fn channel_backlog_preserves_other_queues_and_releases_global_accounting() {
        let connection = SharedConnection::new();
        connection.set_ready(true);
        let signal = connection.open(signal()).unwrap().unwrap();
        let event = connection.open(events()).unwrap().unwrap();
        let _ = connection.next_command();
        let _ = connection.next_command();
        for channel in [&signal, &event] {
            connection
                .publish(WebSocketServerFrame::Opened {
                    channel_id: channel.id.clone(),
                })
                .unwrap();
        }
        let heartbeat = |id: &str| WebSocketServerFrame::ChannelControl {
            channel_id: id.to_owned(),
            payload: WebSocketChannelControlPayload::Heartbeat(
                WebSocketChannelHeartbeat::Heartbeat,
            ),
        };
        connection.publish(heartbeat(&event.id)).unwrap();
        for _ in 0..=CHANNEL_FRAMES {
            connection.publish(heartbeat(&signal.id)).unwrap();
        }
        assert!(connection.pop(&signal.id).is_err());
        assert!(connection.pop(&event.id).unwrap().is_some());
        assert!(connection.with(|q| q.pending_bytes == 0 && q.pending_frames == 0 && !q.closed));
        assert!(
            matches!(connection.next_command(), Some(WebSocketClientFrame::Close { channel_id, .. }) if channel_id == signal.id)
        );
    }

    #[test]
    fn reauth_pause_does_not_hide_a_close_behind_a_pending_open() {
        let connection = SharedConnection::new();
        connection.set_ready(true);
        let signal = connection.open(signal()).unwrap().unwrap();
        let _ = connection.next_command();
        let event = connection.open(events()).unwrap().unwrap();
        connection.set_ready(false);
        let signal_id = signal.id.clone();
        drop(signal);
        assert!(
            matches!(connection.next_command(), Some(WebSocketClientFrame::Close {channel_id,..}) if channel_id==signal_id)
        );
        assert!(connection.next_command().is_none());
        connection.set_ready(true);
        assert!(
            matches!(connection.next_command(), Some(WebSocketClientFrame::Open {channel_id,..}) if channel_id==event.id)
        );
    }
}
