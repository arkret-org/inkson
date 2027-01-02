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
        "secret_key": "example_mls_account_secret",
        "from_device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
        "recipient_hpke_public_key": "9CKz3Ai9iQz0kHhZcH0H2jqvS-LcQ0YjvKq3aH9mQ0U"
    }
        }))
    .unwrap();
    arkret_models_kernel::device_messages::RecipientDelivery::DeviceMessage { device_message }
}

#[tokio::test]
async fn device_backfill_acknowledges_each_station_page_independently() {
    let saved = std::cell::Cell::new(0);
    let ack = RefCell::new(Vec::new());
    garth::device_delivery::drain_device_pages::<anyhow::Error>(
        Default::default(),
        async |after| {
            anyhow::ensure!((1..=100).contains(&TO_DEVICE_PAGE_LIMIT));
            let first = after.is_none();
            let start = if first {
                0
            } else {
                assert_eq!(after, Some("ak:cursor:next"));
                assert_eq!(saved.get(), 100);
                100
            };
            let end = (start + TO_DEVICE_PAGE_LIMIT as usize).min(101);
            Ok(crate::models::DeviceMessagesGetResponseBody {
                deliveries: (start..end).map(test_delivery).collect(),
                acknowledgement_token: Some(format!("ack-{end}")),
                next_cursor: (end < 101).then(|| "ak:cursor:next".into()),
                has_more: end < 101,
                lost: None,
            })
        },
        async |deliveries| {
            saved.set(saved.get() + deliveries.len());
            Ok((0..deliveries.len() as u8).collect())
        },
        async |token| {
            assert_eq!(
                token.acknowledged_indices.len(),
                if saved.get() == 100 { 100 } else { 1 }
            );
            ack.borrow_mut().push(token.acknowledgement_token.clone());
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(ack.into_inner(), ["ack-100", "ack-101"]);
}

#[tokio::test]
async fn device_backfill_never_acks_across_a_broken_chain() {
    use std::cell::Cell;
    for (lost, token) in [(Some(true), Some("gap")), (None, None), (None, Some(""))] {
        let pages = Cell::new(0);
        let saved = Cell::new(0);
        let confirmed = RefCell::new(Vec::new());
        let result: anyhow::Result<()> = garth::device_delivery::drain_device_pages(
            garth::device_delivery::DurableWindow::default(),
            async |_| {
                let n = pages.get() + 1;
                pages.set(n);
                assert!(n <= 2);
                Ok(crate::models::DeviceMessagesGetResponseBody {
                    deliveries: vec![test_delivery(n)],
                    acknowledgement_token: if n == 1 {
                        Some("prefix".into())
                    } else {
                        token.map(str::to_owned)
                    },
                    next_cursor: Some(format!("ak:cursor:{n}")),
                    has_more: true,
                    lost: if n == 1 { None } else { lost },
                })
            },
            async |_| {
                saved.set(saved.get() + 1);
                Ok(vec![0])
            },
            async |t| {
                confirmed.borrow_mut().push(t.acknowledgement_token.clone());
                Ok(())
            },
        )
        .await;
        assert!(result.unwrap_err().is::<garth::Error>());
        assert_eq!((pages.get(), saved.get()), (2, 1));
        assert_eq!(*confirmed.borrow(), ["prefix"]);
    }
}

#[tokio::test]
async fn device_backfill_stops_at_cycles_and_page_cap_without_acking_empty_pages() {
    use std::cell::Cell;
    for cycle in [true, false] {
        let pages = Cell::new(0);
        let result: anyhow::Result<()> = garth::device_delivery::drain_device_pages(
            garth::device_delivery::DurableWindow::default(),
            async |_| {
                let n = pages.get() + 1;
                pages.set(n);
                Ok(crate::models::DeviceMessagesGetResponseBody {
                    deliveries: vec![],
                    acknowledgement_token: None,
                    next_cursor: Some(format!("ak:cursor:{}", if cycle { n % 2 } else { n })),
                    has_more: true,
                    lost: None,
                })
            },
            async |_| panic!("empty page"),
            async |_| panic!("no token"),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(pages.get(), if cycle { 3 } else { 32 });
    }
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
            let result = garth::device_delivery::drain_device_pages::<anyhow::Error>(
                Default::default(),
                async |cursor| {
                    let number = page.get() + 1;
                    page.set(number);
                    assert_eq!(
                        cursor,
                        match number {
                            1 => None,
                            2 => Some("ak:cursor:2"),
                            3 => Some("ak:cursor:3"),
                            _ => panic!(),
                        }
                    );
                    Ok(crate::models::DeviceMessagesGetResponseBody {
                        deliveries: vec![test_delivery(number)],
                        acknowledgement_token: Some(format!("ack-{number}")),
                        next_cursor: (number < 3).then(|| format!("ak:cursor:{}", number + 1)),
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
                    Ok(vec![0])
                },
                async |token| {
                    acknowledged
                        .borrow_mut()
                        .push(token.acknowledgement_token.clone());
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

#[tokio::test]
async fn device_backfill_caps_the_ack_and_rechecks_the_session_after_the_last_write() {
    use std::cell::Cell;
    for switch in [false, true] {
        let count = Cell::new(0usize);
        let live = Cell::new(true);
        let acknowledged = RefCell::new(Vec::new());
        let result = garth::device_delivery::drain_device_pages::<anyhow::Error>(
            Default::default(),
            async |cursor| {
                let number = count.get() + 1;
                let expected = (number > 1).then(|| format!("ak:cursor:p{number}"));
                assert_eq!(cursor, expected.as_deref());
                count.set(number);
                Ok(crate::models::DeviceMessagesGetResponseBody {
                    deliveries: vec![test_delivery(number)],
                    acknowledgement_token: Some(format!("ack-{number}")),
                    has_more: !switch,
                    next_cursor: (!switch).then(|| format!("ak:cursor:p{}", number + 1)),
                    lost: None,
                })
            },
            async |_| {
                live.set(!switch);
                Ok(vec![0])
            },
            async |token| {
                anyhow::ensure!(live.get(), "session replaced");
                acknowledged
                    .borrow_mut()
                    .push(token.acknowledgement_token.clone());
                Ok(())
            },
        )
        .await;
        let error = result.unwrap_err().to_string();
        if switch {
            assert!(error.contains("session replaced"));
            assert!(acknowledged.borrow().is_empty());
        } else {
            assert!(error.contains("32 pages"));
            assert_eq!(count.get(), 32);
            assert_eq!(acknowledged.borrow().len(), 32);
        }
    }
}

#[tokio::test]
async fn exact_durable_duplicate_is_acknowledged_but_conflicting_replay_is_not() {
    let store = RefCell::new(temp_store("device-redelivery"));
    let acknowledged = RefCell::new(Vec::new());
    for (token, conflict) in [("first", false), ("duplicate", false), ("conflict", true)] {
        let mut delivery = test_delivery(1);
        if conflict {
            let mut value = serde_json::to_value(&delivery).unwrap();
            value["device_message"]["expires_at"] = json!("2099-07-17T00:11:00.000Z");
            delivery = serde_json::from_value(value).unwrap();
        }
        let result = garth::device_delivery::drain_device_pages::<anyhow::Error>(
            Default::default(),
            async |_| {
                Ok(crate::models::DeviceMessagesGetResponseBody {
                    deliveries: vec![delivery.clone()],
                    acknowledgement_token: Some(token.into()),
                    next_cursor: None,
                    has_more: false,
                    lost: None,
                })
            },
            async |items| {
                let barrier = {
                    let mut store = store.borrow_mut();
                    let inserted = store.ingest_recipient_deliveries(items)?;
                    assert_eq!(inserted, usize::from(token == "first"));
                    store.begin_durable_flush()?
                };
                barrier.wait().await?;
                Ok(vec![0])
            },
            async |value| {
                acknowledged
                    .borrow_mut()
                    .push(value.acknowledgement_token.clone());
                Ok(())
            },
        )
        .await;
        if conflict {
            assert!(matches!(
                result.unwrap_err().downcast_ref::<RecipientJournalError>(),
                Some(RecipientJournalError::Conflict(_))
            ));
        } else {
            result.unwrap();
        }
    }
    assert_eq!(*acknowledged.borrow(), ["first", "duplicate"]);
    assert_eq!(store.borrow().to_device_inbox().len(), 1);
}

#[tokio::test]
async fn device_backfill_recomputes_indices_after_an_isolated_original_moves() {
    let store = RefCell::new(temp_store("isolated-delivery"));
    let original = test_delivery(1);
    store
        .borrow_mut()
        .ingest_recipient_deliveries(std::slice::from_ref(&original))
        .unwrap();
    let mut changed = serde_json::to_value(&original).unwrap();
    changed["device_message"]["expires_at"] = json!("2099-07-17T00:11:00.000Z");
    let conflict: arkret_models_kernel::device_messages::RecipientDelivery =
        serde_json::from_value(changed).unwrap();
    let acknowledgements = RefCell::new(Vec::new());
    for retry in [false, true] {
        garth::device_delivery::drain_device_pages::<anyhow::Error>(
            Default::default(),
            async |cursor| {
                let page = match (retry, cursor) {
                    (false, None) => (
                        "first",
                        vec![conflict.clone(), test_delivery(2)],
                        Some("ak:cursor:tail"),
                    ),
                    (false, Some("ak:cursor:tail")) => ("second", vec![test_delivery(3)], None),
                    (true, None) => ("reordered", vec![test_delivery(2), conflict.clone()], None),
                    _ => panic!("unexpected continuation"),
                };
                Ok(crate::models::DeviceMessagesGetResponseBody {
                    deliveries: page.1,
                    acknowledgement_token: Some(page.0.into()),
                    next_cursor: page.2.map(str::to_owned),
                    has_more: page.2.is_some(),
                    lost: None,
                })
            },
            async |items| {
                let (_, indices) = store.borrow_mut().ingest_recipient_page(items)?;
                let barrier = store.borrow().begin_durable_flush()?;
                barrier.wait().await?;
                Ok(indices)
            },
            async |body| {
                acknowledgements.borrow_mut().push((
                    body.acknowledgement_token.clone(),
                    body.acknowledged_indices.clone(),
                ));
                Ok(())
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(
        acknowledgements.into_inner(),
        vec![
            ("first".to_string(), vec![1]),
            ("second".to_string(), vec![0]),
            ("reordered".to_string(), vec![0])
        ]
    );
    assert_eq!(store.borrow().to_device_inbox().len(), 3);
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
        crate::test_support::AccountFixture::new("ak:did_core:web:retired-sync.example").build();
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
        station_cas_projection: std::sync::Arc::new(tokio::sync::Mutex::new(Default::default())),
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
        projector.ctx.selected_realm_id = ValueReader::new(move || read_selected.borrow().clone());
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
        let fresh = || {
            projector
                .ctx
                .state_store
                .read(LocalStateStore::blocklist_freshness_known)
        };
        projector.blocklist_catchup.complete();
        assert!(fresh());
        projector.invalidate_sidecar_access().await.unwrap();
        assert!(!fresh());
        let cursors = PausedCheckpointStore {
            inner: projector.ctx.client_runtime.cursors(),
            saved: Default::default(),
            resume: Default::default(),
            fail: variant == 1,
        };
        let replace_while_pending = async {
            cursors.saved.notified().await;
            assert!(!fresh(), "pending checkpoint cannot authorize a Signal");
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
            projector.project_and_checkpoint(&batch, scope.clone(), checkpoint.clone(), &cursors),
            replace_while_pending
        );
        assert_eq!(
            result.is_err(),
            variant == 1,
            "variant {variant}: {result:?}"
        );
        assert_eq!(fresh(), variant == 0, "variant {variant}");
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
    let problem =
        crate::api_error::replay_fixture(arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_TERMINAL);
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
    let original = arkret_sdk::Problem::from_code("unauthenticated", "session grant is not active");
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
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id.parse().unwrap(),
    };
    let group = scope.canonical_mls_group_id().unwrap();
    crate::test_support::install_accepted_mls_group(&mut store, &scope);
    store.record_move_submission(
        format!("mls-removal:{realm_id}:{group}"),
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
    assert!(store.resolve_removal_reconciliation(realm_id, group.as_str()));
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
    current.finish_checkpoint(Ok(()), false, true).unwrap();
    old.suspend();
    assert!(store.blocklist_freshness_known());
    current.finish_checkpoint(Ok(()), false, false).unwrap();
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
    failed.suspend();
    failed.finish_checkpoint(Ok(()), false, true).unwrap();
    assert!(!store.blocklist_freshness_known());
    let fenced = store.begin_blocklist_catchup();
    fenced.finish_checkpoint(Ok(()), false, false).unwrap();
    assert!(!store.blocklist_freshness_known());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn abrupt_exit_keeps_account_projection_and_cursor_together() {
    const CHILD: &str = "INKSON_PROJECTION_CRASH_PATH";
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
    if let Some(path) = std::env::var_os(CHILD) {
        let mut store = LocalStateStore::with_path(std::path::PathBuf::from(path));
        store
            .verified_projection_transaction(|store| {
                store.set_local_device_refresh_pending(true);
                store
                    .save_account_checkpoint(&scope, checkpoint.clone())
                    .map_err(|error| error.to_string())?;
                if std::env::var_os("INKSON_CRASH_BEFORE_COMMIT").is_some() {
                    std::process::exit(71);
                }
                Ok::<_, String>(())
            })
            .unwrap();
        std::process::exit(72);
    }
    let home = tempfile::tempdir().unwrap();
    for before in [true, false] {
        let path = home.path().join(format!("projection-{before}.json"));
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", std::thread::current().name().unwrap()])
            .env(CHILD, &path)
            .env_remove("INKSON_CRASH_BEFORE_COMMIT");
        if before {
            command.env("INKSON_CRASH_BEFORE_COMMIT", "1");
        }
        assert_eq!(
            command.status().unwrap().code(),
            Some(if before { 71 } else { 72 })
        );
        let restored = LocalStateStore::with_path(&path);
        assert_eq!(restored.load().local_device_refresh_pending, !before);
        assert_eq!(
            restored.load_account_checkpoint(&scope).unwrap(),
            (!before).then(|| checkpoint.clone())
        );
    }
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
    .current_assertion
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
        "realms_page": {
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
    // Both originals travel on their commit. A second standalone copy
    // would count the message or the Space creation twice.
    assert_eq!(report.decoded_messages, 1);
    assert_eq!(report.decoded_events, 1);
    assert_eq!(
        report.decoded_messages + report.decoded_events,
        report.committed_events
    );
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
        "realms_page": {realm_id.as_str(): {
            "committed_events": accepted.into_iter().map(arkret_sdk::CommittedEventView::Full).collect::<Vec<_>>()
        }}
    })).unwrap();
    let scanned = base.realms_page.as_ref().unwrap().entries[realm_id.as_str()]
        .committed_events
        .as_ref()
        .unwrap()
        .iter()
        .collect::<Vec<_>>();
    let mut cases = Vec::new();
    let mut bad_generation = base.clone();
    if let arkret_sdk::CommittedEventView::Full(row) = &mut bad_generation
        .realms_page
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
        .realms_page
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
        .realms_page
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
        let claimed = frame.realms_page.as_ref().unwrap().entries[realm_id.as_str()]
            .committed_events
            .as_ref()
            .unwrap()
            .iter()
            .collect::<Vec<_>>();
        assert!(garth::history_recovery::require_exact_claimed_rows(&claimed, &scanned).is_err());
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
    .current_assertion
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
    let changed = ingest_kanban_projection_events(&mut store, realm_id.as_str(), &event_payloads);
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
    .current_assertion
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
            "expected_synthesis_commit_id": null,
            "patch": {
                "tracks.synthesis.content": {
                    "$op": "set",
                    "value": {"kind": "ak.content.text", "format": "markdown", "body": "bob synthesis"}
                }
            }
        }),
        "bob.example",
        "ak:device:0196419b-0000-7000-8000-000000000003",
    )
    .event;
    let changed = ingest_kanban_projection_events(&mut store, sdk_realm_id().as_str(), &[event]);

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
        state.raw_operations[0].payload["body"]["patch"]["tracks.synthesis.content"]["value"]["body"],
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
        response.frame.realms_page = Some(
            arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeRealms {
                entries: std::collections::BTreeMap::from([(realm_id.to_string(), entry)]),
            },
        );
        response
            .frame
            .validate()
            .expect("valid membership delta frame");
        response.step = AccountSyncStep::from_frame(response.step.cursor.clone(), &response.frame)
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
    let revoke_event = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [3; 32]);
    let mut viewer: arkret_sdk::AccountView = serde_json::from_value(json!({
        "principal_id":principal,"state":"active","devices":[{
            "device_id":device,"status":"revoked","verification_state":"verified",
            "verification_source":"pairing_code",
            "authorized_event_id":authorization_event,
            "revocation_states":[{
                "schema":"ak.schema.device_revocation_state.v1",
                "account_id":account,
                "device_id":device,"target_device_authorize_event_id":authorization_event,
                "target_device_generation":1,"revoke_event_id":revoke_event,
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
        &mut wrong_binding.devices[0].revocation_states.as_mut().unwrap()[0];
    state.target_device_authorize_event_id = revoke_event;
    assert!(!device_summary_revokes_local_device(
        &wrong_binding,
        &account,
        device
    ));
    let mut wrong_record_station = viewer.clone();
    let arkret_wire::AccountDeviceRevocationGateRecord::Revoked(state) = &mut wrong_record_station
        .devices[0]
        .revocation_states
        .as_mut()
        .unwrap()[0];
    state.account_id.station_id = wrong_station.station_id;
    assert!(!device_summary_revokes_local_device(
        &wrong_record_station,
        &account,
        device
    ));
    let mut wrong_record_device = viewer.clone();
    let arkret_wire::AccountDeviceRevocationGateRecord::Revoked(state) = &mut wrong_record_device
        .devices[0]
        .revocation_states
        .as_mut()
        .unwrap()[0];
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
