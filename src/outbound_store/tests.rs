use garth::SecureKeyStore as _;

use super::*;
use crate::operation::AuthoredEventExt as _;
use crate::test_support as fixture;

#[test]
fn mls_vault_mutation_uses_a_separate_gate_from_standard_writes() {
    assert!(!std::ptr::eq(
        outbound_write_gate(OutboundLane::MlsCommit),
        outbound_write_gate(OutboundLane::Standard),
    ));
}

#[cfg(not(target_arch = "wasm32"))]
type StoreFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type StoreFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>;

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn independent_native_queue_handles_serialize_the_whole_durable_mutation() {
    use std::sync::mpsc;
    use std::time::Duration;

    let directory = std::env::temp_dir().join(format!(
        "inkson-outbound-lock-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("queue.json");
    let (first_entered, observe_first) = mpsc::channel();
    let (release_first, first_release) = mpsc::channel();
    let (second_started, observe_second_start) = mpsc::channel();
    let (second_entered, observe_second) = mpsc::channel();
    let first_path = path.clone();
    let first = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(mutate_queue_in_file(&first_path, |queue| {
                first_entered.send(()).unwrap();
                first_release.recv_timeout(Duration::from_secs(10)).unwrap();
                queue.enqueue(fixture_submission(0), crate::clock::now_utc())?;
                Ok(())
            }))
    });
    observe_first.recv_timeout(Duration::from_secs(10)).unwrap();
    let second_path = path.clone();
    let second = std::thread::spawn(move || {
        second_started.send(()).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(mutate_queue_in_file(&second_path, |queue| {
                second_entered.send(()).unwrap();
                queue.enqueue(fixture_submission(1), crate::clock::now_utc())?;
                Ok(())
            }))
    });
    observe_second_start
        .recv_timeout(Duration::from_secs(10))
        .unwrap();
    let entered_before_first_commit = observe_second
        .recv_timeout(Duration::from_millis(500))
        .is_ok();
    release_first.send(()).unwrap();
    first.join().unwrap().unwrap();
    second.join().unwrap().unwrap();
    let reloaded = decode_snapshot(Some(&std::fs::read_to_string(&path).unwrap())).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(
        !entered_before_first_commit,
        "a second independent handle entered before the first durable commit"
    );
    assert_eq!(
        reloaded.items.len(),
        2,
        "both frozen Events survive reopening"
    );
}

#[test]
fn same_principal_on_different_servers_has_distinct_outbound_scope() {
    let first =
        fixture::authority_at_station("ak:did_core:webvh:zPrincipal", "ak:did_core:webvh:zServerA");
    let second =
        fixture::authority_at_station("ak:did_core:webvh:zPrincipal", "ak:did_core:webvh:zServerB");
    assert_ne!(
        outbound_storage_scope(&first, OutboundLane::Standard).unwrap(),
        outbound_storage_scope(&second, OutboundLane::Standard).unwrap()
    );
}

const FIXTURE_REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

/// One valid queued submission. Kept deliberately ordinary: these tests are
/// about the storage adapter, so the submission only has to be something
/// `SendQueue::enqueue` accepts and `from_snapshot` reads back.
fn fixture_submission(nth: usize) -> garth::QueuedSubmission {
    let actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example".to_owned()).unwrap(),
    ));
    let payload = arkret_sdk::MessageCreatePayload::with_content(
        arkret_sdk::StrandId::new("ak:strand:AXA352XtBodUhnMN_nDxOloEHVn0_yAotxiYxbyU38Df")
            .unwrap(),
        "discussion",
        arkret_sdk::ContentBlock::text(format!("queued fixture {nth}")),
    );
    let mut event = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::MessageCreate>::new(
        arkret_sdk::ScopeRef::Realm {
            realm_id: fixture::realm_id(FIXTURE_REALM),
        },
        actor_id,
        payload,
    )
    .unwrap()
    .author_with_digest_suite(
        arkret_canonical::Timestamp::from_millisecond(
            1_760_000_000_000 + i64::try_from(nth).unwrap_or(0),
        )
        .ok()
        .unwrap(),
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap();
    event
        .sign_ed25519(
            "did:web:alice.example",
            "did:web:alice.example#key-1",
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        )
        .expect("fixture Event has a real producer proof");
    let event = event.into_event();
    garth::QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission {
            agent_runtime_key_claim: None,
            recovery_policy_approval: None,
            device_revoke_approval: None,
            mls_group_state_material: None,
            mls_join_keypackage_grant: None,
            authority_locator_hints: None,
            request_attestation: None,
            request_descriptor: None,
            event,
            approval_signatures: None,
        },
    ))
    .expect("fixture submission is structurally valid")
}

#[tokio::test]
async fn mls_retry_unit_and_pending_provider_survive_the_same_atomic_vault_cut() {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: fixture::realm_id(FIXTURE_REALM),
    };
    let actor = fixture::account_actor("did:web:alice.example");
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001");
    let identity =
        arkret_sdk::ArkretMlsIdentity::new_test_human_device(actor.clone(), device).unwrap();
    let genesis =
        arkret_sdk::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0).unwrap();
    let mut group = identity
        .create_group_with_governance_binding(&scope, &genesis)
        .unwrap();
    let base = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [1; 32]);
    let binding =
        arkret_sdk::MlsGovernanceBindingPayload::new(scope.clone(), Some(base.clone()), 0, 1, 1)
            .unwrap();
    let commit = group
        .self_update_commit_with_governance_binding(&binding)
        .unwrap();
    let public_material = group
        .pending_public_group_state_bytes(&commit, &binding)
        .unwrap();
    let payload = {
        let (info, tree) =
            crate::test_support::content::public_refs(&public_material.0, &public_material.1);
        arkret_sdk::MlsCommitPayload::new(base.clone(), 1, &commit, binding, info, tree)
    }
    .unwrap();
    let mut authored = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::MlsCommit>::new(
        scope, actor, payload,
    )
    .unwrap()
    .author_with_digest_suite(crate::clock::now_utc(), arkret_sdk::DigestSuite::Sha256)
    .unwrap();
    authored
        .sign_ed25519(
            "did:web:alice.example",
            "did:web:alice.example#key-1",
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        )
        .unwrap();
    let submission = garth::QueuedSubmission::new(
        arkret_wire::AuthoritySubmitRequestBody::MlsCommit(arkret_wire::MlsCommitSubmission {
            mls_group_state_material: Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
                &public_material.0,
                &public_material.1,
            )),
            commit_event: authored.into_event(),
            approval_signatures: None,
            recovery_source: None,
            welcomes: Vec::new(),
            idempotency_key: arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
                crate::clock::now_unix_ms(),
            ))
            .unwrap(),
        }),
    )
    .unwrap();
    let private = serde_json::to_vec(&group.export_state_record().unwrap()).unwrap();
    let mut checkpoint = garth::mls::checkpoint::encrypt_state(
        FIXTURE_REALM,
        group.group_id().as_str(),
        0,
        &private,
        "test secret",
        &[1; 16],
    )
    .unwrap();
    checkpoint.rebind("test secret", 0, Some(base)).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("mls.json");
    let vault = InksonOutboundStore::for_test_path(path.clone());
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        vault
            .freeze_mls_commit(submission.clone(), checkpoint.clone())
            .await
            .is_err()
    );
    assert!(!path.exists(), "a failed cut must publish neither half");
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    vault
        .freeze_mls_commit(submission.clone(), checkpoint.clone())
        .await
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let reopened = InksonOutboundStore::for_test_path(path.clone());
    let held = reopened
        .mls_commit_checkpoint(&submission.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held, checkpoint);
    let queue = reopened
        .mutate_outbound(|queue| Ok(queue.snapshot()))
        .await
        .unwrap();
    assert_eq!(queue.items[0].request(), &submission.request);
    let mut duplicate = queue.items[0].clone();
    duplicate.submission.request = fixture_submission(9).request;
    let mut duplicate_state = DurableOutboundState {
        items: vec![duplicate, queue.items[0].clone()],
        ..Default::default()
    };
    duplicate_state
        .mls_commit_checkpoints
        .insert(submission.event_id.clone(), checkpoint.clone());
    let expected = || std::iter::once((&submission.event_id, &submission.request));
    verify_frozen_requests(&duplicate_state, expected()).unwrap();
    duplicate_state.items.pop();
    assert!(verify_frozen_requests(&duplicate_state, expected()).is_err());
    duplicate_state.mls_commit_checkpoints.clear();
    verify_frozen_requests(&duplicate_state, expected()).unwrap();
    let restored = crate::mls::persistence::restore_envelope(&held, "test secret", 0).unwrap();
    assert!(restored.has_pending_commit());
    assert_eq!(restored.epoch(), 0);
    let mut changed = checkpoint;
    changed.ciphertext_hex.push('0');
    assert!(
        reopened
            .freeze_mls_commit(submission.clone(), changed)
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "substitution must be zero write"
    );
    assert!(
        reopened
            .begin_mls_rejection_cleanup(submission.primary_event())
            .await
            .is_err()
    );
    reopened
        .mutate_state(|state| {
            let item = state
                .items
                .iter_mut()
                .find(|item| item.event_id() == &submission.event_id)
                .unwrap();
            item.submission
                .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Rejected {
                    status: arkret_wire::AuthorityRejectionStatus::Rejected,
                    reason_code: "failed_precondition".into(),
                })?;
            item.status = garth::SendQueueStatus::Rejected;
            item.settled_at = Some(crate::clock::now_utc());
            Ok(())
        })
        .await
        .unwrap();
    let refused = std::fs::read(&path).unwrap();
    std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
    assert!(
        reopened
            .begin_mls_rejection_cleanup(submission.primary_event())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), refused);
    std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
    reopened
        .begin_mls_rejection_cleanup(submission.primary_event())
        .await
        .unwrap();
    let again = InksonOutboundStore::for_test_path(path.clone());
    again
        .mutate_state(|state| {
            assert!(
                state
                    .mls_rejection_cleanup_intents
                    .contains_key(&submission.event_id)
            );
            assert!(
                state
                    .mls_commit_checkpoints
                    .contains_key(&submission.event_id)
            );
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        again
            .mutate_outbound(|queue| Ok(queue.compact_terminal_before(
                crate::clock::now_utc() + jiff::SignedDuration::from_hours((1) * 24)
            )))
            .await
            .is_err()
    );
    again
        .retire_mls_commit_checkpoint(&submission.event_id)
        .await
        .unwrap();
    let retired = InksonOutboundStore::for_test_path(path);
    assert!(
        retired
            .mls_commit_checkpoint(&submission.event_id)
            .await
            .unwrap()
            .is_none()
    );
    retired
        .mutate_state(|state| {
            assert!(
                !state
                    .mls_rejection_cleanup_intents
                    .contains_key(&submission.event_id)
            );
            Ok(())
        })
        .await
        .unwrap();
}

pub(super) fn enqueue_items(queue: &mut garth::SendQueue, count: usize) {
    let now = arkret_canonical::Timestamp::now();
    for index in 0..count {
        queue.enqueue(fixture_submission(index), now).unwrap();
    }
}

/// A store whose durable write always fails, to prove the adapter reports
/// the failure instead of returning `Ok` on a queue that was never stored.
#[derive(Debug)]
struct RefusingStore;

impl garth::SecureKeyStore for RefusingStore {
    fn store_secret_bytes(
        &self,
        _key: &str,
        _value: &[u8],
    ) -> Result<(), garth::SecureKeyStoreError> {
        Err(garth::SecureKeyStoreError::Backend(
            "entries store unavailable".to_owned(),
        ))
    }

    fn get_secret_bytes(
        &self,
        _key: &str,
    ) -> Result<Option<arkret_sdk::KeyBytes>, garth::SecureKeyStoreError> {
        Ok(None)
    }

    fn read_secret_bytes_durable<'a>(
        &'a self,
        _key: &'a str,
    ) -> StoreFuture<'a, Result<Option<arkret_sdk::KeyBytes>, garth::SecureKeyStoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        _key: &'a str,
        _expected: Option<&'a [u8]>,
        _replacement: &'a [u8],
    ) -> StoreFuture<'a, Result<bool, garth::SecureKeyStoreError>> {
        Box::pin(async {
            Err(garth::SecureKeyStoreError::Backend(
                "entries store unavailable".into(),
            ))
        })
    }

    fn delete_secret(&self, _key: &str) -> Result<(), garth::SecureKeyStoreError> {
        Ok(())
    }

    fn list_secret_keys(
        &self,
        _prefix: Option<&str>,
    ) -> Result<Vec<String>, garth::SecureKeyStoreError> {
        Ok(Vec::new())
    }

    fn backend_info(&self) -> garth::SecureKeyStoreBackendInfo {
        garth::SecureKeyStoreBackendInfo {
            name: "refusing_test_store",
            hardware_backed: false,
            exportable: false,
        }
    }
}

#[tokio::test]
async fn a_queue_round_trips_through_the_secure_store() {
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";

    let enqueued = mutate_queue_in_store(&store, key, |queue| {
        enqueue_items(queue, 3);
        Ok(queue.items().len())
    })
    .await
    .unwrap();
    assert_eq!(enqueued, 3);

    let reloaded = mutate_queue_in_store(&store, key, |queue| Ok(queue.items().len()))
        .await
        .unwrap();
    assert_eq!(reloaded, 3, "a persisted queue must reload with every item");
}

#[tokio::test]
async fn shifting_a_page_reuses_only_unchanged_submissions_from_the_same_queue() {
    let store = garth::MemorySecureKeyStore::new();
    let key = "inkson.outbound.v1::shift.standard";
    let original = mutate_queue_in_store(&store, key, |queue| {
        enqueue_items(queue, 24);
        Ok(queue.snapshot())
    })
    .await
    .unwrap();
    mutate_state_in_store(&store, key, |state| {
        state.items.remove(0);
        Ok(())
    })
    .await
    .unwrap();
    clear_validated_queues();
    let (_, shifted, _) = read_validated_queue(&store, key, None).await.unwrap();
    assert_eq!(shifted.items, original.items[1..]);
    let before = store.get_secret_bytes(key).unwrap().unwrap();
    let changed = mutate_state_in_store(&store, key, |state| {
        state.items.remove(0);
        state.items[0].submission.request = original.items[0].submission.request.clone();
        Ok(())
    })
    .await;
    assert!(changed.is_err());
    assert_eq!(
        store.get_secret_bytes(key).unwrap().unwrap().as_slice(),
        before.as_slice()
    );
}

#[tokio::test]
async fn unknown_outbound_fields_do_not_rewrite_the_vault() {
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";
    let mut queue = garth::SendQueue::default();
    enqueue_items(&mut queue, 1);
    let mut raw = serde_json::to_value(queue.snapshot()).unwrap();
    raw["unexpected"] = serde_json::json!(true);
    let original = raw.to_string();
    store.store_secret(key, &original).unwrap();
    assert!(
        mutate_queue_in_store(&store, key, |_| Ok(()))
            .await
            .is_err()
    );
    assert_eq!(store.get_secret(key).unwrap().unwrap(), original);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("standard.json");
    std::fs::write(&path, &original).unwrap();
    assert!(mutate_queue_in_file(&path, |_| Ok(())).await.is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[tokio::test]
async fn current_queue_damage_does_not_rewrite_the_vault() {
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";
    let mut queue = garth::SendQueue::default();
    enqueue_items(&mut queue, 1);
    let mut raw = serde_json::to_value(queue.snapshot()).unwrap();
    raw["items"][0]["status"] = serde_json::json!("sent");
    let original = raw.to_string();
    store.store_secret(key, &original).unwrap();
    assert!(
        mutate_queue_in_store(&store, key, |_| Ok(()))
            .await
            .is_err()
    );
    assert_eq!(store.get_secret(key).unwrap().unwrap(), original);
}

#[tokio::test]
async fn damaged_pages_cannot_be_overwritten() {
    let store = garth::MemorySecureKeyStore::new();
    let key = "inkson.outbound.v1::page-test.standard";
    let old = mutate_queue_in_store(&store, key, |queue| {
        enqueue_items(queue, 24);
        Ok(queue.snapshot())
    })
    .await
    .unwrap();
    mutate_queue_in_store(&store, key, |queue| {
        queue.enqueue(fixture_submission(24), crate::clock::now_utc())?;
        Ok(())
    })
    .await
    .unwrap();
    let root = store.get_secret_bytes(key).unwrap().unwrap();
    let page = format!("{key}.page.0");
    let archived = store.get_secret_bytes(&page).unwrap().unwrap();
    clear_validated_queues();
    let (_, loaded, _) = read_validated_queue(&store, key, None).await.unwrap();
    assert_eq!(loaded.items[..24], old.items[..]);
    store.store_secret_bytes(&page, b"damaged").unwrap();
    assert!(
        mutate_state_in_store(&store, key, |state| {
            state.items[0].attempts += 1;
            Ok(())
        })
        .await
        .is_err()
    );
    assert_eq!(
        store.get_secret_bytes(key).unwrap().unwrap().as_slice(),
        root.as_slice()
    );
    clear_validated_queues();
    assert!(read_validated_queue(&store, key, None).await.is_err());
    store
        .store_secret_bytes(&page, archived.as_slice())
        .unwrap();
    assert_eq!(
        read_validated_queue(&store, key, None)
            .await
            .unwrap()
            .1
            .items
            .len(),
        25
    );
}

#[tokio::test]
async fn a_queue_past_the_localstorage_quota_round_trips_intact() {
    // The move off localStorage exists for exactly this shape. Encoding and
    // reloading is verified here; that the browser tier actually accepts
    // this many bytes is the browser contract in
    // `tests/wasm_indexed_db_capacity.rs`.
    let store = garth::MemorySecureKeyStore::default();
    let key = "inkson.outbound.v1::nsA.standard";

    mutate_queue_in_store(&store, key, |queue| {
        enqueue_items(queue, 5120);
        Ok(())
    })
    .await
    .unwrap();

    let encoded_len: usize = store
        .list_secret_keys(Some(key))
        .unwrap()
        .iter()
        .map(|name| {
            store
                .get_secret_bytes(name)
                .unwrap()
                .unwrap()
                .as_slice()
                .len()
        })
        .sum();
    clear_validated_queues();
    assert!(
        encoded_len > 5 * 1024 * 1024,
        "fixture queue is only {encoded_len} bytes; it no longer exceeds the \
         localStorage quota this test exists to clear"
    );

    let (items, first, last) = mutate_queue_in_store(&store, key, |queue| {
        let items = queue.items();
        for count in [10, 100, 1_000] {
            let sample = &items[..count];
            let index = by_event(sample);
            for protected in [0, 1, count] {
                let mut comparisons = 0;
                for item in sample.iter().rev().take(protected) {
                    assert!(index[item.event_id()].iter().any(|candidate| {
                        comparisons += 1;
                        candidate.request() == item.request()
                    }));
                }
                assert_eq!(comparisons, protected);
            }
        }
        Ok((
            items.len(),
            items.first().unwrap().event_id().clone(),
            items.last().unwrap().event_id().clone(),
        ))
    })
    .await
    .unwrap();
    assert_eq!(items, 5120);
    assert_ne!(
        first, last,
        "every queued item keeps its own Event identity"
    );
}

#[tokio::test]
async fn a_refused_durable_write_is_reported_not_swallowed() {
    // Fail closed: the caller must learn its Event was not persisted, or it
    // will treat an unqueued write as queued.
    let error = mutate_queue_in_store(
        &RefusingStore,
        "inkson.outbound.v1::nsA.standard",
        |queue| {
            enqueue_items(queue, 1);
            Ok(())
        },
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("persist outbound queue"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn an_empty_snapshot_is_a_true_read_and_does_not_write() {
    let item_count = mutate_queue_in_store(
        &RefusingStore,
        "inkson.outbound.v1::nsA.standard",
        |queue| Ok(queue.items().len()),
    )
    .await
    .expect("an unchanged empty queue must not attempt durable persistence");
    assert_eq!(item_count, 0);
}

#[tokio::test]
async fn a_native_queue_file_is_replaced_atomically_and_reloads() {
    let directory = std::env::temp_dir().join(format!(
        "inkson-outbound-{}",
        arkret_sdk::identifiers::uuid_v7_at(crate::clock::now_unix_ms())
    ));
    let path = directory.join("standard.json");

    mutate_queue_in_file(&path, |queue| {
        enqueue_items(queue, 4);
        Ok(())
    })
    .await
    .unwrap();
    assert!(
        !path.with_extension("json.tmp").exists(),
        "the staged file must be renamed, not left behind"
    );

    let reloaded = mutate_queue_in_file(&path, |queue| Ok(queue.items().len()))
        .await
        .unwrap();
    assert_eq!(reloaded, 4);
    std::fs::remove_dir_all(&directory).ok();
}

#[test]
fn mls_and_standard_lanes_are_distinct_within_one_authority() {
    let authority =
        fixture::authority_at_station("ak:did_core:webvh:zPrincipal", "ak:did_core:webvh:zServerA");
    assert_ne!(
        outbound_storage_scope(&authority, OutboundLane::Standard).unwrap(),
        outbound_storage_scope(&authority, OutboundLane::MlsCommit).unwrap()
    );
}

#[test]
fn agent_provision_replays_only_when_acceptance_is_ambiguous() {
    let evidence = std::collections::BTreeMap::from([(
        "idempotency_key".to_owned(),
        serde_json::json!("0196419b-0000-7000-8000-000000000123"),
    )]);
    let classify = |error| {
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::SelfAgentCommandProvisionV1,
            "session_grant",
            error,
            &evidence,
            0,
        )
    };
    let denial = arkret_wire::Problem::from_code("capability_denied", "Capability denied");
    assert!(matches!(
        classify(Some((403, &denial))),
        OutboundOperationFailureClass::TerminalStop { .. }
    ));
    assert_eq!(
        classify(None),
        OutboundOperationFailureClass::RetainAndReplayExactIntent
    );
}

#[tokio::test]
async fn recovery_select_classifier_and_durable_queues_cover_timeout_rejection_and_restart_budget()
{
    // 1. Unified classifier: transport timeout retains exact intent, mismatched status or 4xx
    //    stops,
    // and 1-retry budget (`prior_automatic_retries = 1`) never loops.
    let empty_req = std::collections::BTreeMap::new();
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
            "session_grant",
            None,
            &empty_req,
            0,
        ),
        OutboundOperationFailureClass::RetainAndReplayExactIntent
    );

    let push_req = std::collections::BTreeMap::from([
        (
            "request_id".to_owned(),
            serde_json::json!("ak:request:01964137-0000-7000-8000-000000000001"),
        ),
        (
            "event".to_owned(),
            serde_json::json!({"kind": "ak.device.push_route"}),
        ),
    ]);
    let cas_problem = arkret_wire::Problem::from_code("cas_conflict", "stale revision")
        .with_extension("current_revision", serde_json::json!("4"));
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
            "session_grant",
            Some((409, &cas_problem)),
            &push_req,
            0,
        ),
        OutboundOperationFailureClass::AutomaticOnce("resync_state_and_rebase")
    );
    // Both operations rebase once, but the original target evidence differs.
    let unregister = |evidence, attempts| {
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandUnregisterV1,
            "session_grant",
            Some((409, &cas_problem)),
            evidence,
            attempts,
        )
    };
    let mut revoke_req = push_req.clone();
    revoke_req.remove("request_id");
    revoke_req.insert(
        "push_registration_handle".into(),
        serde_json::json!("caOSi12F2U7vk9o1-SJPGw"),
    );
    assert_eq!(
        unregister(&revoke_req, 0),
        OutboundOperationFailureClass::AutomaticOnce("resync_state_and_rebase")
    );
    for result in [unregister(&push_req, 0), unregister(&revoke_req, 1)] {
        assert_eq!(
            result,
            OutboundOperationFailureClass::TerminalStop {
                manual_action: None,
            }
        );
    }
    // Exhausted 1-retry budget (`prior_automatic_retries = 1`) -> TerminalStop (no infinite loop).
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
            "session_grant",
            Some((409, &cas_problem)),
            &push_req,
            1,
        ),
        OutboundOperationFailureClass::TerminalStop {
            manual_action: None,
        }
    );
    // Mismatched HTTP status vs Problem.status -> TerminalStop immediately.
    assert_eq!(
        classify_outbound_operation_error(
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
            "session_grant",
            Some((503, &cas_problem)),
            &push_req,
            0,
        ),
        OutboundOperationFailureClass::TerminalStop {
            manual_action: None,
        }
    );

    // 2. Durable Agent provision queue across restart:
    //    - Timeout retains exact pre-signed bytes & idempotency_key + incremented attempts across
    //      reload.
    //    - Explicit terminal rejection transitions record to settled terminal_failure and stops
    //      retries.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("agent-provision-0806.json");
    let controller = arkret_sdk::Did::new("did:web:controller.0806.example").unwrap();
    let authority = arkret_sdk::AccountId::new(
        arkret_sdk::project_did_to_core_id(&controller).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.0806.example").unwrap(),
    );
    let device_id =
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000019").unwrap();
    let secrets = std::sync::Arc::new(garth::MemorySecureKeyStore::new());
    crate::secure_key_store::UserLocalStore::new(authority.clone(), device_id.clone())
        .unwrap()
        .save_signing_seed(secrets.as_ref(), &[91; 32])
        .unwrap();
    let open_store = || InksonOutboundStore {
        lane: OutboundLane::Standard,
        path: path.clone(),
        protection: Some((authority.clone(), secrets.clone())),
    };

    let nonce = crate::operation::uuid_v7();
    let endpoint = "https://station.0806.example";
    let (inception, keys) = crate::agent_identity::prepare_inception(
        endpoint,
        &format!("agent-{nonce}"),
        &authority.principal_id,
    )
    .unwrap();
    let ceremony = crate::agent_identity::provision::ProvisionCeremony {
        authority: authority.clone(),
        device_id,
        controller_did: controller,
        principal_endpoint: endpoint.to_owned(),
        operation_id: arkret_sdk::LocalOperationId::new(nonce.clone()).unwrap(),
        idempotency_key: arkret_sdk::IdempotencyKey::new(nonce).unwrap(),
        slug: "agent-0806".to_owned(),
        avatar_blob_ref: None,
        requested_scope: serde_json::from_value(serde_json::json!({
            "actions": ["ak.self.agent.resource.get.v1"],
            "resources": [{"kind": "operation", "operation": "ak.self.agent.resource.get.v1"}]
        }))
        .unwrap(),
        inception,
        keys,
        authored: None,
        outcome: None,
        profile_event: None,
        profile_commit: None,
        attempts: 0,
        terminal_failure: None,
    };

    let frozen = open_store().freeze_agent_provision(ceremony).await.unwrap();
    let original_idempotency = frozen.idempotency_key.clone();

    // Simulate Attempt 1 -> transport timeout: attempts=1 persisted, reload after restart preserves
    // exact intent & budget.
    let mut after_timeout = frozen.clone();
    after_timeout.attempts = 1;
    open_store()
        .advance_agent_provision(&frozen, after_timeout)
        .await
        .unwrap();
    clear_validated_queues();

    let reloaded = open_store()
        .pending_agent_provisions(&authority)
        .await
        .unwrap();
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded[0].attempts, 1);
    assert_eq!(reloaded[0].idempotency_key, original_idempotency);
    // Attempting to reset attempts backwards across restart is rejected by check_successor.
    let mut reset_budget = reloaded[0].clone();
    reset_budget.attempts = 0;
    assert!(
        open_store()
            .advance_agent_provision(&reloaded[0], reset_budget)
            .await
            .is_err()
    );

    // Simulate Attempt 2 -> explicit terminal protocol rejection (409 duplicate_conflict): stops &
    // leaves pending queue.
    let mut rejected = reloaded[0].clone();
    rejected.attempts = 2;
    rejected.terminal_failure = Some(crate::agent_identity::provision::ProvisionTerminalFailure {
        http_status: 409,
        problem: arkret_wire::Problem::from_code("duplicate_conflict", "conflicting agent intent"),
        manual_action: None,
    });
    open_store()
        .advance_agent_provision(&reloaded[0], rejected)
        .await
        .unwrap();
    clear_validated_queues();

    let after_rejection = open_store()
        .pending_agent_provisions(&authority)
        .await
        .unwrap();
    assert!(
        after_rejection.is_empty(),
        "explicit terminal rejection must remove ceremony from automatic retry loop across restart"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn native_inspection_observes_other_handles_and_never_rewrites_or_accepts_corruption() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ledger.json");
    let reader = InksonOutboundStore::for_test_path(path.clone());
    assert!(reader.outbound_snapshot().await.unwrap().items.is_empty());
    assert!(!path.exists());
    let writer = InksonOutboundStore::for_test_path(path.clone());
    writer
        .mutate_outbound(|queue| {
            enqueue_items(queue, 2);
            Ok(())
        })
        .await
        .unwrap();
    let mut marked = std::fs::read(&path).unwrap();
    marked.push(b'\n');
    std::fs::write(&path, &marked).unwrap();
    assert_eq!(reader.outbound_snapshot().await.unwrap().items.len(), 2);
    assert_eq!(std::fs::read(&path).unwrap(), marked);
    std::fs::write(&path, b"{").unwrap();
    assert!(reader.outbound_snapshot().await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"{");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn process_restart_preserves_outbound_claim() {
    let home = tempfile::tempdir().unwrap();
    garth::outbound::contract::assert_restart_contract(home.path(), |path| {
        InksonOutboundStore::for_test_path(path.to_owned())
    })
    .await;
}
