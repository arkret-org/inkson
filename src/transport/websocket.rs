//! Host wiring for `ak.profile.binding.websocket.v1`.
//!
//! The protocol lives in the SDK and the connection lives in garth; this module
//! only supplies what neither can own: the platform socket, the holder-key
//! signature and the handoff to the Garth binding selector.

#[cfg(test)]
use arkret_models_collaboration::sync_frames::websocket::WebSocketTransportAction;
#[cfg(not(target_arch = "wasm32"))]
use arkret_wire::websocket_binding::WEBSOCKET_HARD_MAX_FRAME_BYTES;
use arkret_wire::websocket_binding::WebSocketCloseCode;
#[cfg(not(target_arch = "wasm32"))]
use garth::websocket::CLIENT_MAX_FRAME_BYTES;
#[cfg(test)]
use garth::websocket::WebSocketTransportSelector;
use garth::websocket::socket::{
    AuthProofRequest, BoxSocketFuture, WebSocketConnector, WebSocketInbound, WebSocketSocket,
};

/// Signs `challenge_dpop_session_v1` with the session's holder key and opens
/// the platform socket.
///
/// The key stays inside the DPoP handle: this connector asks it for a proof
/// rather than holding private bytes of its own, so the WebSocket context adds
/// no second place a holder key can leak from.
pub struct InksonWebSocketConnector {
    session_grant: String,
    holder: crate::identity::account_auth::grant_dpop::DpopHandle,
}

impl InksonWebSocketConnector {
    pub fn new(
        session_grant: String,
        holder: crate::identity::account_auth::grant_dpop::DpopHandle,
    ) -> Self {
        Self {
            session_grant,
            holder,
        }
    }

    /// The grant this connector authenticates with, for a reauth that needs to
    /// bind `ath` to the same value.
    pub fn grant(&self) -> String {
        self.session_grant.clone()
    }
}

impl WebSocketConnector for InksonWebSocketConnector {
    type Socket = PlatformWebSocket;

    fn connect<'a>(&'a self, base_url: &'a str) -> BoxSocketFuture<'a, Self::Socket> {
        Box::pin(async move { PlatformWebSocket::open(base_url).await })
    }

    fn session_grant(&self) -> BoxSocketFuture<'_, String> {
        let grant = self.session_grant.clone();
        Box::pin(async move { Ok(grant) })
    }

    fn sign_auth_proof<'a>(&'a self, request: &'a AuthProofRequest) -> BoxSocketFuture<'a, String> {
        Box::pin(async move {
            self.holder
                .mint_websocket_auth_proof(
                    &request.base_url,
                    &request.session_grant,
                    &request.nonce,
                    &request.jti,
                    crate::clock::now_utc(),
                )
                .map_err(|error| garth::Error::Protocol(error.to_string()))
        })
    }
}

#[cfg(target_arch = "wasm32")]
pub use browser::PlatformWebSocket;
#[cfg(not(target_arch = "wasm32"))]
pub use native::PlatformWebSocket;

/// Exercise the actual browser callback owner without session or Station fixtures.
#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
pub async fn open_for_lifetime_test(base_url: &str) -> garth::Result<PlatformWebSocket> {
    PlatformWebSocket::open(base_url).await
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};

    use super::*;

    type Stream = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// Native socket. Reassembly and the byte ceiling are tungstenite's, which
    /// is why `max_message_size` is set from the client's own limit: §4 wants
    /// the gate to trip before an unbounded buffer exists.
    pub struct PlatformWebSocket {
        stream: Stream,
    }

    impl PlatformWebSocket {
        pub(super) async fn open(base_url: &str) -> garth::Result<Self> {
            let mut request = base_url
                .into_client_request()
                .map_err(|error| garth::Error::Protocol(error.to_string()))?;
            request.headers_mut().insert(
                "sec-websocket-protocol",
                HeaderValue::from_static(arkret_wire::websocket_binding::WEBSOCKET_SUBPROTOCOL),
            );
            let config = WebSocketConfig::default()
                .max_message_size(Some(CLIENT_MAX_FRAME_BYTES as usize))
                .max_frame_size(Some(WEBSOCKET_HARD_MAX_FRAME_BYTES));
            let (stream, response) =
                tokio_tungstenite::connect_async_with_config(request, Some(config), false)
                    .await
                    .map_err(|error| garth::Error::Protocol(error.to_string()))?;
            // §2 / §8.1 — a connection whose subprotocol was not selected is
            // not an Arkret sync binding, and it gets no WebSocket retry.
            let selected = response
                .headers()
                .get("sec-websocket-protocol")
                .and_then(|value| value.to_str().ok());
            if selected != Some(arkret_wire::websocket_binding::WEBSOCKET_SUBPROTOCOL) {
                return Err(garth::Error::Protocol(
                    "the service did not select the arkret.v1 subprotocol".to_owned(),
                ));
            }
            Ok(Self { stream })
        }
    }

    impl WebSocketSocket for PlatformWebSocket {
        fn recv(&mut self) -> BoxSocketFuture<'_, Option<WebSocketInbound>> {
            Box::pin(async move {
                loop {
                    return match self.stream.next().await {
                        None => Ok(None),
                        Some(Ok(Message::Text(text))) => {
                            Ok(Some(WebSocketInbound::Text(text.to_string())))
                        }
                        Some(Ok(Message::Binary(_))) => Ok(Some(WebSocketInbound::Binary)),
                        Some(Ok(Message::Close(frame))) => Ok(Some(WebSocketInbound::Closed(
                            frame.map(|frame| u16::from(frame.code)),
                        ))),
                        // Transport-level keepalives are answered by
                        // tungstenite and carry no Arkret frame.
                        Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {
                            continue;
                        }
                        Some(Err(tokio_tungstenite::tungstenite::Error::Capacity(_))) => {
                            Ok(Some(WebSocketInbound::TooLarge))
                        }
                        Some(Err(error)) => Err(garth::Error::Protocol(error.to_string())),
                    };
                }
            })
        }

        fn send_text(&mut self, payload: String) -> BoxSocketFuture<'_, ()> {
            Box::pin(async move {
                self.stream
                    .send(Message::text(payload))
                    .await
                    .map_err(|error| garth::Error::Protocol(error.to_string()))
            })
        }

        fn close<'a>(
            &'a mut self,
            code: WebSocketCloseCode,
            reason: &'a str,
        ) -> BoxSocketFuture<'a, ()> {
            Box::pin(async move {
                let frame = CloseFrame {
                    code: CloseCode::from(code.as_u16()),
                    reason: reason.into(),
                };
                let _ = self.stream.send(Message::Close(Some(frame))).await;
                self.stream
                    .close(None)
                    .await
                    .map_err(|error| garth::Error::Protocol(error.to_string()))
            })
        }
    }
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Default)]
struct BrowserInbox {
    changed: std::rc::Rc<tokio::sync::Notify>,
    messages: std::collections::VecDeque<WebSocketInbound>,
    opened: bool,
    failed: bool,
}

#[cfg(any(target_arch = "wasm32", test))]
async fn await_browser_upgrade(
    inbox: &std::cell::RefCell<BrowserInbox>,
    timeout: std::time::Duration,
) -> garth::Result<()> {
    let changed = inbox.borrow().changed.clone();
    let deadline = crate::runtime_helpers::sleep_for(timeout);
    tokio::pin!(deadline);
    loop {
        {
            let state = inbox.borrow();
            // Open and close may both arrive before the next poll. In that
            // case recv must still deliver the close code to the §8.1 policy.
            if state.opened {
                return Ok(());
            }
            // A close before open need not be accompanied by an error event.
            if state.failed
                || state
                    .messages
                    .iter()
                    .any(|m| matches!(m, WebSocketInbound::Closed(_)))
            {
                return Err(garth::Error::Protocol(
                    "the WebSocket upgrade failed".to_owned(),
                ));
            }
        }
        tokio::select! {
            biased;
            _ = &mut deadline => return Err(garth::Error::Protocol("the WebSocket upgrade timed out".to_owned())),
            _ = changed.notified() => {}
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use std::cell::RefCell;
    use std::rc::Rc;

    use wasm_bindgen::JsCast;
    use wasm_bindgen::closure::Closure;
    use web_sys::{CloseEvent, MessageEvent};

    use super::*;

    /// Browser socket over the platform `WebSocket`.
    pub struct PlatformWebSocket {
        socket: web_sys::WebSocket,
        inbox: Rc<RefCell<BrowserInbox>>,
        // Keep callback environments alive until Drop explicitly detaches the
        // JavaScript handlers. Dropping a Closure alone does not detach it.
        _on_message: Closure<dyn FnMut(MessageEvent)>,
        _on_close: Closure<dyn FnMut(CloseEvent)>,
        _on_error: Closure<dyn FnMut(web_sys::Event)>,
        _on_open: Closure<dyn FnMut(web_sys::Event)>,
    }

    impl PlatformWebSocket {
        pub(super) async fn open(base_url: &str) -> garth::Result<Self> {
            let socket = web_sys::WebSocket::new_with_str(
                base_url,
                arkret_wire::websocket_binding::WEBSOCKET_SUBPROTOCOL,
            )
            .map_err(|_| garth::Error::Protocol("the browser refused the WebSocket".to_owned()))?;

            let inbox = Rc::new(RefCell::new(BrowserInbox::default()));
            let message_inbox = inbox.clone();
            let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                let entry = match event.data().as_string() {
                    Some(text) => WebSocketInbound::Text(text),
                    // §4 — anything that is not a text message is a protocol
                    // error, surfaced rather than dropped.
                    None => WebSocketInbound::Binary,
                };
                message_inbox.borrow_mut().messages.push_back(entry);
                message_inbox.borrow().changed.notify_one();
            });
            socket.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

            let close_inbox = inbox.clone();
            let on_close = Closure::<dyn FnMut(CloseEvent)>::new(move |event: CloseEvent| {
                close_inbox
                    .borrow_mut()
                    .messages
                    .push_back(WebSocketInbound::Closed(Some(event.code())));
                close_inbox.borrow().changed.notify_one();
            });
            socket.set_onclose(Some(on_close.as_ref().unchecked_ref()));

            let error_inbox = inbox.clone();
            let on_error = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
                error_inbox.borrow_mut().failed = true;
                error_inbox.borrow().changed.notify_one();
            });
            socket.set_onerror(Some(on_error.as_ref().unchecked_ref()));

            let open_inbox = inbox.clone();
            let on_open = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
                open_inbox.borrow_mut().opened = true;
                open_inbox.borrow().changed.notify_one();
            });
            socket.set_onopen(Some(on_open.as_ref().unchecked_ref()));

            // Own the installed callbacks before awaiting: an unsuccessful or
            // cancelled handshake must retire them just like an open socket.
            let connection = Self {
                socket,
                inbox,
                _on_message: on_message,
                _on_close: on_close,
                _on_error: on_error,
                _on_open: on_open,
            };

            // Wait for the handshake to settle. `protocol` is only meaningful
            // once the socket is open, and §2 makes a missing `arkret.v1` a
            // hard stop rather than a degraded connection.
            await_browser_upgrade(
                &connection.inbox,
                arkret_sdk::http_client::DEFAULT_CONNECT_TIMEOUT,
            )
            .await?;
            if connection.socket.protocol() != arkret_wire::websocket_binding::WEBSOCKET_SUBPROTOCOL
            {
                return Err(garth::Error::Protocol(
                    "the service did not select the arkret.v1 subprotocol".to_owned(),
                ));
            }

            Ok(connection)
        }
    }

    impl Drop for PlatformWebSocket {
        fn drop(&mut self) {
            // Clear handlers while every Rust closure is still alive, then
            // close the transport. A queued browser CloseEvent is now inert.
            self.socket.set_onmessage(None);
            self.socket.set_onclose(None);
            self.socket.set_onerror(None);
            self.socket.set_onopen(None);
            let _ = self.socket.close();
        }
    }

    impl WebSocketSocket for PlatformWebSocket {
        fn recv(&mut self) -> BoxSocketFuture<'_, Option<WebSocketInbound>> {
            Box::pin(async move {
                let changed = self.inbox.borrow().changed.clone();
                loop {
                    {
                        let mut state = self.inbox.borrow_mut();
                        if let Some(message) = state.messages.pop_front() {
                            return Ok(Some(message));
                        }
                        if state.failed {
                            return Ok(None);
                        }
                    }
                    changed.notified().await;
                }
            })
        }

        fn send_text(&mut self, payload: String) -> BoxSocketFuture<'_, ()> {
            Box::pin(async move {
                self.socket
                    .send_with_str(&payload)
                    .map_err(|_| garth::Error::Protocol("the browser refused the frame".to_owned()))
            })
        }

        fn close<'a>(
            &'a mut self,
            code: WebSocketCloseCode,
            reason: &'a str,
        ) -> BoxSocketFuture<'a, ()> {
            Box::pin(async move {
                let _ = self
                    .socket
                    .close_with_code_and_reason(code.as_u16(), reason);
                Ok(())
            })
        }
    }
}

/// Describe fixtures shared with the rail tests: the selector's behaviour is
/// only meaningful against a real `ServiceDescribe`, and both modules need the
/// advertised and the unadvertised shape.
#[cfg(test)]
pub(crate) mod tests_support {
    pub(crate) fn describe_without_websocket() -> arkret_sdk::ServiceDescribe {
        super::tests::describe_with(
            "ak.operation_bundle.station.core_base.v1",
            arkret_sdk::TransportBinding::HttpJson {
                base_url: "https://server.example/_arkret".to_owned(),
                extension_profile_required: (),
            },
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[tokio::test]
    async fn websocket_browser_upgrade_distinguishes_close_only_from_open_then_close() {
        use std::cell::RefCell;
        use std::time::Duration;

        let timeout = Duration::from_secs(10);
        let inbox = RefCell::new(BrowserInbox::default());
        inbox
            .borrow_mut()
            .messages
            .push_back(WebSocketInbound::Closed(Some(1012)));
        assert!(matches!(
            futures_util::poll!(Box::pin(await_browser_upgrade(&inbox, timeout))),
            std::task::Poll::Ready(Err(_))
        ));
        let opened = RefCell::new(BrowserInbox {
            opened: true,
            ..Default::default()
        });
        opened
            .borrow_mut()
            .messages
            .push_back(WebSocketInbound::Closed(Some(1012)));
        await_browser_upgrade(&opened, timeout).await.unwrap();
        assert!(matches!(
            opened.borrow_mut().messages.pop_front(),
            Some(WebSocketInbound::Closed(Some(1012)))
        ));
        let failed = RefCell::new(BrowserInbox {
            failed: true,
            ..Default::default()
        });
        assert!(matches!(
            futures_util::poll!(Box::pin(await_browser_upgrade(&failed, timeout))),
            std::task::Poll::Ready(Err(_))
        ));
    }

    #[tokio::test]
    async fn websocket_browser_upgrade_with_no_callbacks_times_out() {
        use std::time::Duration;
        let inbox = std::cell::RefCell::new(BrowserInbox::default());
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            await_browser_upgrade(&inbox, Duration::ZERO),
        )
        .await
        .unwrap();
        assert!(result.is_err());
    }

    pub(crate) fn websocket_transport(max_frame_bytes: u32) -> arkret_sdk::TransportBinding {
        arkret_sdk::TransportBinding::Websocket {
            base_url: "wss://server.example/_arkret/ws".to_owned(),
            max_frame_bytes,
            max_channel_count: 16,
        }
    }

    pub(crate) fn describe_with(
        bundle_id: &str,
        binding: arkret_sdk::TransportBinding,
    ) -> arkret_sdk::ServiceDescribe {
        let mut bundles = vec![bundle_id.to_owned()];
        bundles.sort();
        bundles.dedup();
        let transports = if matches!(binding, arkret_sdk::TransportBinding::Websocket { .. }) {
            vec![
                binding,
                arkret_sdk::TransportBinding::HttpJson {
                    base_url: "https://server.example/_arkret".to_owned(),
                    extension_profile_required: (),
                },
            ]
        } else {
            vec![binding]
        };
        arkret_sdk::ServiceDescribe::development(
            arkret_sdk::Did::new("did:webvh:z6mkfixture:server.example").unwrap(),
            arkret_sdk::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
            arkret_sdk::ServiceKind::Station,
            bundles,
            transports,
        )
    }

    #[test]
    fn a_service_without_the_profile_stays_on_http() {
        let selector = WebSocketTransportSelector::from_describe(
            &super::tests_support::describe_without_websocket(),
        );
        assert!(selector.descriptor().is_none());
    }

    #[test]
    fn an_advertised_binding_is_used_when_this_build_can_honour_it() {
        let selector = WebSocketTransportSelector::from_describe(&describe_with(
            "ak.operation_bundle.station.websocket.v1",
            websocket_transport(CLIENT_MAX_FRAME_BYTES),
        ));
        assert_eq!(
            selector.descriptor().map(|entry| entry.base_url.as_str()),
            Some("wss://server.example/_arkret/ws")
        );
    }

    #[test]
    fn a_frame_ceiling_above_this_build_is_ignored() {
        // §4 makes the effective limit a minimum, and a client that cannot
        // buffer what the service may send has no usable binding.
        let selector = WebSocketTransportSelector::from_describe(&describe_with(
            "ak.operation_bundle.station.websocket.v1",
            websocket_transport(CLIENT_MAX_FRAME_BYTES + 1024),
        ));
        assert!(selector.descriptor().is_none());
    }

    #[test]
    fn an_incompatible_close_drops_the_binding_until_discovery_changes() {
        let mut selector = WebSocketTransportSelector::from_describe(&describe_with(
            "ak.operation_bundle.station.websocket.v1",
            websocket_transport(CLIENT_MAX_FRAME_BYTES),
        ));
        selector.welcomed();
        assert_eq!(
            selector.on_close(WebSocketCloseCode::ProtocolError, None),
            WebSocketTransportAction::FallbackHttp
        );
        assert!(selector.descriptor().is_none());
    }

    #[test]
    fn a_policy_failure_keeps_one_retry_and_keeps_the_binding() {
        let mut selector = WebSocketTransportSelector::from_describe(&describe_with(
            "ak.operation_bundle.station.websocket.v1",
            websocket_transport(CLIENT_MAX_FRAME_BYTES),
        ));
        selector.welcomed();
        assert!(matches!(
            selector.on_close(WebSocketCloseCode::PolicyViolation, None),
            WebSocketTransportAction::RetryWebSocket { .. }
        ));
        assert!(selector.descriptor().is_some());
        assert_eq!(
            selector.on_close(WebSocketCloseCode::PolicyViolation, None),
            WebSocketTransportAction::FallbackHttp
        );
        // §8.1 only bans the binding outright for 1002 / 1009; a policy failure
        // may succeed again once the grant is refreshed.
        assert!(selector.descriptor().is_some());
    }
}
