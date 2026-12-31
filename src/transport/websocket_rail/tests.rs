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
#[tokio::test]
async fn signal_handoff_retires_http_without_a_receive_error() {
    use arkret_models_collaboration::SignalStreamFrame;
    use garth::signal::SignalFrameSource;
    struct Http;
    impl SignalFrameSource for Http {
        async fn next_frame(&mut self) -> garth::Result<Option<SignalStreamFrame>> {
            Ok(Some(SignalStreamFrame::Heartbeat))
        }
    }
    let rail = WebSocketRail::default();
    let mut source = SignalRailSource::Http {
        stream: Http,
        rail: rail.clone(),
    };
    assert!(matches!(
        source.next_frame().await.unwrap(),
        Some(SignalStreamFrame::Heartbeat)
    ));
    let connection = SharedConnection::new();
    connection.set_ready(true);
    rail.attach(connection.clone());
    // The first poll must wait for socket data, not return a transport failure.
    assert!(futures_util::FutureExt::now_or_never(source.next_frame()).is_none());
    assert!(matches!(&source, SignalRailSource::Socket(_)));
    assert!(!connection.can_open(&signal()));
    drop(source);
    assert!(connection.can_open(&signal()));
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
                channel_key: id,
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
                channel_key: id,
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
            operation: WebSocketOperationId::CommittedEventStreamSubscribe,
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
fn invalid_resume_preserves_channel_error_and_only_reopens_its_selector() {
    let connection = SharedConnection::new();
    connection.set_ready(true);
    let events = events();
    let stream = connection.open(events.clone()).unwrap().unwrap();
    let signal = connection.open(signal()).unwrap().unwrap();
    connection.next_command();
    connection.next_command();
    connection
        .publish(WebSocketServerFrame::ChannelError {
            channel_key: stream.id.clone(),
            error: arkret_wire::WebSocketTransportError::new(
                WebSocketChannelErrorCode::ChannelKeyReused,
                "duplicate",
            ),
        })
        .unwrap();
    assert!(connection.pop(&stream.id).unwrap().is_none());
    connection
        .publish(WebSocketServerFrame::ChannelError {
            channel_key: stream.id.clone(),
            error: arkret_wire::WebSocketTransportError::new(
                WebSocketChannelErrorCode::CursorIntegrityInvalid,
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
        include_authority_signatures: Some(true),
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
        channel_key,
        operation: _,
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
            channel_key: channel_key.clone(),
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
                channel_key: channel_key.clone(),
                payload: WebSocketDataPayload::Account(frame),
            }
        } else {
            WebSocketServerFrame::ChannelControl {
                channel_key: channel_key.clone(),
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
        Some(WebSocketClientFrame::Close { channel_key: closed, .. }) if closed == channel_key));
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
    let WebSocketClientFrame::Open { channel_key, .. } = command else {
        panic!("open required")
    };
    connection
        .publish(WebSocketServerFrame::Opened {
            channel_key: channel_key.clone(),
        })
        .unwrap();
    let control = |kind: &str, cursor: &str| WebSocketServerFrame::ChannelControl {
        channel_key: channel_key.clone(),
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
                .get(&channel_key)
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
        matches!(connection.next_command(), Some(WebSocketClientFrame::Close {channel_key: closed, ..}) if closed == channel_key)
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
                channel_key: channel.id.clone(),
            })
            .unwrap();
    }
    let heartbeat = |id: &str| WebSocketServerFrame::ChannelControl {
        channel_key: id.to_owned(),
        payload: WebSocketChannelControlPayload::Heartbeat(WebSocketChannelHeartbeat::Heartbeat),
    };
    connection.publish(heartbeat(&event.id)).unwrap();
    for _ in 0..=garth::websocket::DEFAULT_CHANNEL_FRAMES {
        connection.publish(heartbeat(&signal.id)).unwrap();
    }
    assert!(connection.pop(&signal.id).is_err());
    assert!(connection.pop(&event.id).unwrap().is_some());
    assert!(connection.with(|q| q.pending_bytes == 0 && q.pending_frames == 0 && !q.closed));
    assert!(
        matches!(connection.next_command(), Some(WebSocketClientFrame::Close { channel_key, .. }) if channel_key == signal.id)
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
        matches!(connection.next_command(), Some(WebSocketClientFrame::Close {channel_key,..}) if channel_key==signal_id)
    );
    assert!(connection.next_command().is_none());
    connection.set_ready(true);
    assert!(
        matches!(connection.next_command(), Some(WebSocketClientFrame::Open {channel_key,..}) if channel_key==event.id)
    );
}

#[tokio::test]
async fn idle_pump_and_channel_wake_on_commands_and_close() {
    let connection = SharedConnection::new();
    connection.set_ready(true);
    connection.command_available().await;
    let mut wait = Box::pin(connection.command_available());
    assert!(futures_util::poll!(&mut wait).is_pending());
    let mut channel = connection.open(events()).unwrap().unwrap();
    assert!(futures_util::poll!(&mut wait).is_ready());
    assert!(connection.next_command().is_some());
    let mut frame = Box::pin(channel.next_frame());
    assert!(futures_util::poll!(&mut frame).is_pending());
    connection.close();
    assert!(matches!(
        futures_util::poll!(&mut frame),
        std::task::Poll::Ready(Err(_))
    ));
}

#[tokio::test]
async fn waiting_http_rails_wake_on_attachment_and_capacity_release() {
    let rail = WebSocketRail::default();
    let parameters = signal();
    let preferred = rail.wait_until_open(&parameters);
    tokio::pin!(preferred);
    assert!(futures_util::poll!(&mut preferred).is_pending());
    let connection = SharedConnection::new();
    connection.set_channel_limit(1, 1);
    rail.attach(connection.clone());
    assert!(futures_util::poll!(&mut preferred).is_pending());
    connection.set_ready(true);
    let owner = connection.open(events()).unwrap().unwrap();
    assert!(futures_util::poll!(&mut preferred).is_pending());
    drop(owner);
    assert!(futures_util::poll!(&mut preferred).is_ready());
}
