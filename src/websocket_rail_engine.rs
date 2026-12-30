//! The engine that owns the session's single WebSocket.
//!
//! It is the optional stream engine: the account aggregate and the Signal rail
//! keep working on canonical HTTP/JSON + bounded NDJSON whether this one runs or
//! not. That is the binding's own default, and it is why nothing here is
//! allowed to fail a session — every failure path ends in "stay on HTTP".
//!
//! garth owns the physical socket only
//! ([`garth::websocket::WebSocketSocket`] / [`WebSocketConnector`]); the frame
//! protocol DTOs are SDK-owned
//! (`arkret_models_collaboration::sync_frames::websocket`). This engine is the
//! host half between them: it authenticates the upgrade, sends each consumer's
//! channel commands, and pumps canonical server frames into the shared
//! [`WebSocketRail`] queues the stream engines read. When the connection ends,
//! the §8.1 decision table says whether to reconnect (honouring any drain
//! delay) or to stop trying; either way the rail detaches first, so an engine's
//! next reconnect lands on HTTP and the two consumers never overlap.

use std::time::Duration;

use arkret_models_collaboration::sync_frames::websocket::{
    WebSocketClientFrame, WebSocketServerFrame, WebSocketTransportAction, WebSocketUpgradeFailure,
};
use arkret_wire::websocket_binding::WebSocketCloseCode;
use garth::websocket::{
    AuthProofRequest, WebSocketConnector, WebSocketInbound, WebSocketSocket,
    classify_inbound_close, should_accept_generation,
};

use crate::components::platform_io::navigator_online;
use crate::config::MultiProfileConfig;
use crate::transport::websocket::InksonWebSocketConnector;
use crate::transport::websocket_rail::{SharedConnection, WebSocketRail};

/// Runtime inputs of the rail engine.
#[derive(Clone)]
pub struct WebSocketRailContext {
    pub base_url: crate::runtime::input::ValueReader<String>,
    pub token: crate::runtime::input::ValueReader<String>,
    /// Active multi-profile snapshot — the engine exits when the active profile
    /// rotates, like the other stream engines.
    pub profiles: crate::runtime::input::ValueReader<MultiProfileConfig>,
    pub effect: crate::runtime::effects::EffectHandle,
    pub rail: WebSocketRail,
}

/// Run the optional WebSocket rail until the generation is bumped, the profile
/// rotates, the session ends, or §8.1 says to stay on HTTP.
pub async fn run_websocket_rail_engine(
    start_generation: u64,
    generation: crate::runtime::input::ValueReader<u64>,
    ctx: WebSocketRailContext,
) {
    let start_profile_id = ctx.profiles.get().active_profile_id;
    let is_active = || {
        !ctx.effect.is_cancelled()
            && should_accept_generation(start_generation, generation.get())
            && ctx.profiles.get().active_profile_id == start_profile_id
            && !ctx.base_url.get().trim().is_empty()
            && !ctx.token.get().trim().is_empty()
    };

    if !is_active() {
        return;
    }
    let mut backoff =
        garth::ReconnectScope::WebSocket(start_profile_id.as_deref().unwrap_or_default())
            .schedule();
    while is_active() {
        let Some(base_url) = ctx.rail.base_url() else {
            break;
        };
        let Some(max_frame_bytes) = ctx.rail.max_frame_bytes() else {
            break;
        };
        // Only the initial attempt or a retry granted by §8.1 reaches here.
        // Don't spend that attempt (or acquire a stale grant) while offline.
        if !wait_for_network(&is_active, navigator_online).await {
            return;
        }
        let connector = connector_for(&ctx).await;
        if !is_active() {
            return;
        }
        if !navigator_online() {
            continue;
        }
        let Some(connector) = connector else {
            break;
        };
        let upgrade = tokio::select! {
            biased;
            _ = ctx.effect.cancelled() => return,
            result = connector.connect(&base_url) => result,
        };
        if !is_active() {
            return;
        }
        let socket = match upgrade {
            Ok(socket) => socket,
            Err(error) => {
                // An upgrade that never reached `101`, a subprotocol the
                // service did not select, or an intermediary that refused the
                // upgrade. §8.1 gives none of these a WebSocket retry.
                tracing::debug!(%error, "WebSocket upgrade failed; staying on HTTP");
                ctx.rail.on_handshake_failure(
                    WebSocketUpgradeFailure::UpgradeStatusNotSwitchingProtocols,
                );
                break;
            }
        };

        let connection = SharedConnection::new();
        // The connection is not usable yet: §3.1 puts a challenge/authenticate
        // exchange between the upgrade and the first channel, so both the retry
        // budget reset and the rail attachment happen inside the pump, after
        // the server's `welcome`. Consumers then open their own channels.
        let (code, drain_reconnect_after_ms) = pump_until_closed(
            socket,
            &connection,
            &connector,
            &base_url,
            max_frame_bytes,
            &ctx,
            &is_active,
            &mut backoff,
        )
        .await;
        connection.close();
        if !is_active() {
            return;
        }
        match ctx.rail.on_close(code, drain_reconnect_after_ms) {
            WebSocketTransportAction::RetryWebSocket { after_ms } => {
                if code == WebSocketCloseCode::PolicyViolation {
                    if !wait_for_network(&is_active, navigator_online).await {
                        return;
                    }
                    if crate::identity::session_refresh::refresh_authenticated_session_after_unauthorized(&ctx.base_url.get()).await.is_err() {
                        break;
                    }
                }
                let delay = reconnect_delay(&mut backoff, after_ms);
                if !crate::runtime_helpers::wait_for_reconnect(delay, &is_active).await {
                    break;
                }
            }
            WebSocketTransportAction::FallbackHttp => break,
        }
    }
    // Whatever ended the loop, the rail must not keep advertising a connection
    // the engines could still take delivery from.
    if is_active() {
        ctx.rail.detach();
    }
}

/// Drive one connection through the binding's handshake, then dispatch each
/// channel's frames into its bounded queue until the peer closes or the frame
/// contract is broken.
///
/// The order is fixed and one-way (`websocket-binding.md` §3.1): the server
/// challenges, the client answers with a holder-signed proof over that exact
/// nonce, the server welcomes with its authoritative limits, and only then may
/// a channel be opened. Nothing is published to the rail before `welcome`,
/// so a socket that never authenticated can never become
/// a delivery path.
async fn pump_until_closed<S: WebSocketSocket, F: Fn() -> bool>(
    mut socket: S,
    connection: &SharedConnection,
    connector: &InksonWebSocketConnector,
    base_url: &str,
    max_frame_bytes: u32,
    ctx: &WebSocketRailContext,
    is_active: &F,
    backoff: &mut garth::RetrySchedule,
) -> (WebSocketCloseCode, Option<u32>) {
    let result = pump_until_closed_inner(
        &mut socket,
        connection,
        connector,
        base_url,
        max_frame_bytes,
        ctx,
        is_active,
        backoff,
    )
    .await;
    connection.close();
    let _ = socket.close(result.0, "connection_closed").await;
    result
}
async fn pump_until_closed_inner<S, F>(
    socket: &mut S,
    connection: &SharedConnection,
    connector: &InksonWebSocketConnector,
    base_url: &str,
    advertised_max_frame_bytes: u32,
    ctx: &WebSocketRailContext,
    is_active: &F,
    backoff: &mut garth::RetrySchedule,
) -> (WebSocketCloseCode, Option<u32>)
where
    S: WebSocketSocket,
    F: Fn() -> bool,
{
    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketConnectionPhase, WebSocketConnectionState, WebSocketFrameIngress,
    };
    let mut state = WebSocketConnectionState::new();
    let mut ingress = WebSocketFrameIngress::new(advertised_max_frame_bytes, None);
    let mut drain: Option<arkret_canonical::Timestamp> = None;
    let mut reconnect = None;
    loop {
        if !is_active() || ctx.effect.is_cancelled() || connection.is_closed() {
            let _ = socket.close(WebSocketCloseCode::Normal, "cancelled").await;
            return (WebSocketCloseCode::Normal, reconnect);
        }
        if drain.is_some_and(|deadline| crate::clock::now_utc() >= deadline) {
            let _ = socket.close(WebSocketCloseCode::GoingAway, "drain").await;
            return (WebSocketCloseCode::GoingAway, reconnect);
        }
        if let Some(command) = connection.next_command() {
            let id = command.channel_key().map(ToOwned::to_owned);
            if matches!(&command, WebSocketClientFrame::Close { channel_key, .. }
                if state.channel(channel_key).is_none_or(|c| c.closed))
            {
                continue;
            }
            if state.observe_client(&command).is_err() {
                if let Some(id) = id {
                    connection.refuse(&id, "channel cannot open within current limits");
                    continue;
                }
                let _ = socket
                    .close(WebSocketCloseCode::ProtocolError, "state")
                    .await;
                return (WebSocketCloseCode::ProtocolError, reconnect);
            }
            if send_client_frame(socket, &command).await.is_err() {
                return (WebSocketCloseCode::InternalError, reconnect);
            }
            continue;
        }
        let deadline = async {
            if let Some(at) = drain {
                let millis = at
                    .as_millisecond()
                    .saturating_sub(crate::clock::now_utc().as_millisecond());
                crate::runtime_helpers::sleep_for(Duration::from_millis(millis.max(0) as u64))
                    .await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let inbound = tokio::select! {
            biased;
            _ = ctx.effect.cancelled() => continue,
            _ = deadline => continue,
            _ = connection.command_available() => continue,
            inbound = socket.recv() => inbound,
        };
        if !is_active() {
            return (WebSocketCloseCode::Normal, reconnect);
        }
        let text = match inbound {
            Ok(Some(WebSocketInbound::Text(text))) => text,
            Ok(Some(WebSocketInbound::Closed(code))) => {
                return (classify_inbound_close(code), reconnect);
            }
            Ok(None) => return (WebSocketCloseCode::Normal, reconnect),
            Ok(Some(WebSocketInbound::Binary)) => {
                let _ = socket
                    .close(WebSocketCloseCode::ProtocolError, "binary")
                    .await;
                return (WebSocketCloseCode::ProtocolError, reconnect);
            }
            Ok(Some(WebSocketInbound::TooLarge)) => {
                let _ = socket
                    .close(WebSocketCloseCode::MessageTooBig, "frame_size")
                    .await;
                return (WebSocketCloseCode::MessageTooBig, reconnect);
            }
            Err(_) => return (WebSocketCloseCode::InternalError, reconnect),
        };
        let generic = match ingress.decode_server_frame(text.as_bytes()) {
            Ok(frame) => frame,
            Err(error) => {
                let code = error
                    .close_code
                    .unwrap_or(WebSocketCloseCode::ProtocolError);
                let _ = socket.close(code, "frame_schema").await;
                return (code, reconnect);
            }
        };
        let frame = match ingress.decode_server_frame_for_channels(text.as_bytes(), |id| {
            state.channel(id).map(|channel| channel.operation)
        }) {
            Ok(frame) => frame,
            Err(error) => {
                if let Some(id) = generic.channel_key()
                    && state.channel(id).is_some()
                {
                    connection.refuse(id, "channel payload schema mismatch");
                    continue;
                }
                let code = error
                    .close_code
                    .unwrap_or(WebSocketCloseCode::ProtocolError);
                let _ = socket.close(code, "frame_schema").await;
                return (code, reconnect);
            }
        };
        if state.observe_server(&frame).is_err() {
            if let Some(id) = frame.channel_key()
                && state.channel(id).is_some()
            {
                connection.refuse(id, "channel operation or state mismatch");
                continue;
            }
            let _ = socket
                .close(WebSocketCloseCode::ProtocolError, "state")
                .await;
            return (WebSocketCloseCode::ProtocolError, reconnect);
        }
        match &frame {
            WebSocketServerFrame::Challenge {
                connection_nonce,
                nonce,
                ..
            } => {
                // Only the server knows the elapsed lifetime of its challenge.
                let received = web_time::Instant::now();
                let Some(auth) =
                    authenticate_frame(connector, base_url, connection_nonce, nonce).await
                else {
                    return (WebSocketCloseCode::PolicyViolation, reconnect);
                };
                if !is_active() {
                    return (WebSocketCloseCode::Normal, reconnect);
                }
                if received.elapsed().as_millis()
                    >= u128::from(
                        arkret_wire::websocket_binding::WEBSOCKET_AUTHENTICATION_DEADLINE_MS,
                    )
                    || state.observe_client(&auth).is_err()
                    || send_client_frame(socket, &auth).await.is_err()
                {
                    return (WebSocketCloseCode::PolicyViolation, reconnect);
                }
            }
            WebSocketServerFrame::ReauthRequired { nonce, .. } => {
                let received = web_time::Instant::now();
                let Some(connection_nonce) = state.connection_nonce() else {
                    return (WebSocketCloseCode::ProtocolError, reconnect);
                };
                connection.set_ready(false);
                let refreshed = crate::identity::session_refresh::refresh_authenticated_session_after_unauthorized(&ctx.base_url.get()).await;
                if !is_active() {
                    return (WebSocketCloseCode::Normal, reconnect);
                }
                if refreshed.is_err() {
                    return (WebSocketCloseCode::PolicyViolation, reconnect);
                }
                let Some(fresh_connector) = connector_for(ctx).await else {
                    return (WebSocketCloseCode::PolicyViolation, reconnect);
                };
                if !is_active() {
                    return (WebSocketCloseCode::Normal, reconnect);
                }
                let Some(auth) =
                    authenticate_frame(&fresh_connector, base_url, connection_nonce, nonce).await
                else {
                    return (WebSocketCloseCode::PolicyViolation, reconnect);
                };
                if !is_active() {
                    return (WebSocketCloseCode::Normal, reconnect);
                }
                if received.elapsed().as_millis()
                    >= u128::from(
                        arkret_wire::websocket_binding::WEBSOCKET_AUTHENTICATION_DEADLINE_MS,
                    )
                    || state.observe_client(&auth).is_err()
                    || send_client_frame(socket, &auth).await.is_err()
                {
                    return (WebSocketCloseCode::PolicyViolation, reconnect);
                }
            }
            WebSocketServerFrame::Welcome { limits, .. } => {
                ingress = WebSocketFrameIngress::new(
                    advertised_max_frame_bytes,
                    Some(limits.max_frame_bytes),
                );
                connection.set_channel_limit(
                    ctx.rail.max_channel_count().unwrap_or(0),
                    limits.max_channel_count,
                );
                connection.set_ready(state.phase() == WebSocketConnectionPhase::Ready);
                ctx.rail.welcomed();
                backoff.reset();
                ctx.rail.attach(connection.clone());
            }
            WebSocketServerFrame::ConnectionControl { payload, .. } => {
                connection.set_ready(false);
                reconnect = Some(payload.reconnect_after_ms);
                drain = Some(
                    payload
                        .close_at
                        .min(crate::clock::now_utc() + jiff::SignedDuration::from_secs(30)),
                );
            }
            WebSocketServerFrame::Ping { ping_nonce, .. } => {
                let pong = WebSocketClientFrame::Pong {
                    ping_nonce: ping_nonce.clone(),
                };
                if state.observe_client(&pong).is_err()
                    || send_client_frame(socket, &pong).await.is_err()
                {
                    return (WebSocketCloseCode::InternalError, reconnect);
                }
            }
            WebSocketServerFrame::ConnectionError { error, .. } => {
                let code = if matches!(
                    error.code.as_str(),
                    "unauthenticated" | "session_grant_expired" | "session_grant_revoked"
                ) {
                    WebSocketCloseCode::PolicyViolation
                } else {
                    WebSocketCloseCode::InternalError
                };
                let _ = socket.close(code, "connection_error").await;
                return (code, reconnect);
            }
            _ => {
                if connection.publish(frame).is_err() {
                    let _ = socket
                        .close(WebSocketCloseCode::ProtocolError, "channel_state")
                        .await;
                    return (WebSocketCloseCode::ProtocolError, reconnect);
                }
            }
        }
    }
}

async fn send_client_frame<S: WebSocketSocket>(
    socket: &mut S,
    frame: &WebSocketClientFrame,
) -> garth::Result<()> {
    frame.validate()?;
    let bytes = arkret_sdk::canonical::canonical_json_bytes(frame)?;
    socket
        .send_text(String::from_utf8(bytes).map_err(|e| garth::Error::Protocol(e.to_string()))?)
        .await
}
/// Serialize one `authenticate` frame answering this exact challenge nonce.
///
/// `jti` is minted per proof and never reused, which is what keeps a reauth
/// from being answerable by replaying the proof that opened the connection.
async fn authenticate_frame(
    connector: &InksonWebSocketConnector,
    base_url: &str,
    connection_nonce: &str,
    nonce: &str,
) -> Option<WebSocketClientFrame> {
    let session_grant = connector.session_grant().await.ok()?;
    let request = AuthProofRequest {
        base_url: base_url.to_owned(),
        session_grant: session_grant.clone(),
        nonce: nonce.to_owned(),
        jti: crate::operation::uuid_v7(),
    };
    let dpop_proof = connector.sign_auth_proof(&request).await.ok()?;
    Some(WebSocketClientFrame::Authenticate {
        connection_nonce: connection_nonce.to_owned(),
        session_grant,
        dpop_proof,
    })
}

/// Build a connector against the session's current grant and holder key.
///
/// Asked per attempt, so a retry after a policy failure picks up a refreshed
/// grant instead of replaying the one that was rejected.
async fn connector_for(ctx: &WebSocketRailContext) -> Option<InksonWebSocketConnector> {
    let session =
        crate::identity::session_refresh::provide_authenticated_session(&ctx.base_url.get())
            .await
            .ok()?;
    let user = crate::secure_key_store::UserLocalStore::new(
        session.grant.account_id.clone(),
        session.grant.device_id.clone(),
    )
    .ok()?;
    let holder = crate::identity::account_auth::grant_dpop::load_user_device_key_with_secure_store(
        &user,
        crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
    )
    .ok()
    .flatten()?;
    Some(InksonWebSocketConnector::new(
        session.grant.session_grant.as_str().to_owned(),
        holder,
    ))
}

fn reconnect_delay(backoff: &mut garth::RetrySchedule, after_ms: u32) -> Duration {
    backoff.next_delay_with_hint(Some(Duration::from_millis(u64::from(after_ms))))
}

async fn wait_for_network(active: impl Fn() -> bool, online: impl Fn() -> bool) -> bool {
    while active() {
        if online() {
            return true;
        }
        crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn websocket_offline_wait_preserves_the_attempt_and_stops_on_session_retirement() {
        use std::cell::Cell;

        for retire in [false, true] {
            let active = Cell::new(true);
            let online = Cell::new(false);
            let waiting = wait_for_network(|| active.get(), || online.get());
            tokio::pin!(waiting);
            assert!(futures_util::poll!(&mut waiting).is_pending());
            active.set(!retire);
            online.set(true);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), waiting)
                    .await
                    .unwrap(),
                !retire
            );
        }
        assert!(wait_for_network(|| true, || true).await);
        assert!(!wait_for_network(|| false, || false).await);
    }

    #[test]
    fn a_drain_delay_is_never_shortened_by_the_floor() {
        let mut backoff = garth::ReconnectScope::WebSocket("profile").schedule();
        assert_eq!(
            reconnect_delay(&mut backoff, 120_000),
            Duration::from_secs(120)
        );
        // §8 only sets a lower bound; a close with no hint still waits rather
        // than reconnecting in a tight loop.
        assert!(reconnect_delay(&mut backoff, 0) >= Duration::from_secs(2));
    }
}
