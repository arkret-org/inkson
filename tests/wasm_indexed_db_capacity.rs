#![cfg(target_arch = "wasm32")]

use inkson::secure_key_store::{IndexedDbSecureKeyStore, SecureKeyStore};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

#[cfg(feature = "wasm-localstorage-secrets-test")]
#[inline(never)]
fn on_heap<'a, F: std::future::Future + 'a>(
    make: impl FnOnce() -> F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = F::Output> + 'a>> {
    Box::pin(make())
}

#[wasm_bindgen_test(async)]
async fn cancelled_open_preserves_schema_and_detaches_request_callbacks() {
    use std::cell::RefCell;
    use std::future::Future;
    use std::rc::Rc;
    use std::task::Poll;

    use wasm_bindgen::JsCast;
    use wasm_bindgen::closure::Closure;

    let window = web_sys::window().unwrap();
    let errors = Rc::new(RefCell::new(Vec::new()));
    let captured = errors.clone();
    let callback = Closure::<dyn FnMut(web_sys::Event)>::new(move |event: web_sys::Event| {
        let message = js_sys::Reflect::get(&event, &"message".into())
            .unwrap()
            .as_string()
            .unwrap_or_default();
        captured.borrow_mut().push(message);
        event.prevent_default();
    });
    struct Listener(web_sys::Window, Closure<dyn FnMut(web_sys::Event)>);
    impl Drop for Listener {
        fn drop(&mut self) {
            self.0
                .remove_event_listener_with_callback("error", self.1.as_ref().unchecked_ref())
                .unwrap();
        }
    }
    window
        .add_event_listener_with_callback("error", callback.as_ref().unchecked_ref())
        .unwrap();
    let _listener = Listener(window, callback);
    let service = format!("cancelled-open-{}", js_sys::Date::now());
    let mut opening = Box::pin(IndexedDbSecureKeyStore::new_async(&service));
    std::future::poll_fn(|cx| {
        assert!(opening.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(opening);
    // Observe both the real request event and the cancelled 12-second timer.
    gloo_timers::future::TimeoutFuture::new(12_100).await;
    assert!(errors.borrow().is_empty(), "{:?}", errors.borrow());
    let reopened = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    reopened
        .store_secret_durable("retained", "after-cancel")
        .await
        .unwrap();
    let reader = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    assert_eq!(
        reader
            .read_secret_bytes_durable("retained")
            .await
            .unwrap()
            .unwrap()
            .as_slice(),
        b"after-cancel"
    );
}

#[wasm_bindgen_test(async)]
async fn default_product_store_delegates_atomic_queue_writes_to_indexeddb() {
    inkson::secure_key_store::ensure_wasm_secure_key_store_ready("inkson")
        .await
        .unwrap();
    let store = inkson::secure_key_store::default_secure_key_store("inkson");
    let key = inkson::outbound_store_test_api::outbound_queue_key(
        &format!("nsProduct{}", js_sys::Date::now()),
        "standard",
    );
    inkson::outbound_store_test_api::mutate_outbound_queue(store.as_ref(), &key, |queue| {
        queue.enqueue(contract_submission(0), arkret_canonical::Timestamp::now())?;
        Ok(())
    })
    .await
    .unwrap();
    let reopened_holder = inkson::secure_key_store::default_secure_key_store("inkson");
    let count = inkson::outbound_store_test_api::mutate_outbound_queue(
        reopened_holder.as_ref(),
        &key,
        |queue| Ok(queue.items().len()),
    )
    .await
    .unwrap();
    assert_eq!(count, 1);
    assert!(browser_local_storage().get_item(&key).unwrap().is_none());
}

#[wasm_bindgen_test(async)]
async fn independent_holders_compare_exchange_only_the_committed_winner() {
    let service_name = format!("atomic-secret-test-{}", js_sys::Date::now());
    let first = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    let second = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    let (left, right) = tokio::join!(
        first.compare_exchange_secret_bytes_durable("queue", None, b"first"),
        second.compare_exchange_secret_bytes_durable("queue", None, b"second"),
    );
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_ne!(left, right, "exactly one absent-entry contender commits");
    let expected = if left {
        b"first".as_slice()
    } else {
        b"second".as_slice()
    };
    assert_eq!(
        first
            .read_secret_bytes_durable("queue")
            .await
            .unwrap()
            .unwrap()
            .as_slice(),
        expected,
    );
    assert_eq!(
        second
            .read_secret_bytes_durable("queue")
            .await
            .unwrap()
            .unwrap()
            .as_slice(),
        expected,
        "an independent holder reads the backend winner even with a stale cache",
    );
    assert!(
        !second
            .compare_exchange_secret_bytes_durable("queue", None, b"stale")
            .await
            .unwrap()
    );
    assert!(
        second
            .compare_exchange_secret_bytes_durable("queue", Some(expected), b"next")
            .await
            .unwrap()
    );
    let reopened = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    assert_eq!(
        reopened.get_secret("queue").unwrap().as_deref(),
        Some("next")
    );
}

#[wasm_bindgen_test(async)]
async fn concurrent_page_batches_leave_only_the_winners_root_and_pages() {
    let service = format!("outbound-page-race-{}", js_sys::Date::now());
    let a = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    let b = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    let left = [
        ("page".to_owned(), Some(b"left".to_vec())),
        ("left".to_owned(), Some(vec![1])),
    ];
    let right = [
        ("page".to_owned(), Some(b"right".to_vec())),
        ("right".to_owned(), Some(vec![2])),
    ];
    let (one, two) = tokio::join!(
        a.compare_exchange_records_durable("root", None, b"left", &left),
        b.compare_exchange_records_durable("root", None, b"right", &right),
    );
    let won = one.unwrap();
    assert_ne!(won, two.unwrap());
    let (winner, loser) = if won {
        ("left", "right")
    } else {
        ("right", "left")
    };
    for key in ["root", "page"] {
        assert_eq!(
            b.read_secret_bytes_durable(key)
                .await
                .unwrap()
                .unwrap()
                .as_slice(),
            winner.as_bytes()
        );
    }
    assert!(b.read_secret_bytes_durable(loser).await.unwrap().is_none());
    let remove = [(winner.to_owned(), None)];
    assert!(
        b.compare_exchange_records_durable("root", Some(winner.as_bytes()), b"next", &remove)
            .await
            .unwrap()
    );
    assert!(a.read_secret_bytes_durable(winner).await.unwrap().is_none());
}

#[wasm_bindgen_test(async)]
async fn superseded_background_writes_cannot_overwrite_a_durable_value() {
    let service = format!("coalesced-writes-{}", js_sys::Date::now());
    let writer = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    writer.store_secret("item", "first").unwrap();
    writer.store_secret("item", "second").unwrap();
    writer.store_secret_durable("item", "latest").await.unwrap();
    drop(writer);
    let reader = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    assert_eq!(
        reader.get_secret("item").unwrap().as_deref(),
        Some("latest")
    );
}

#[wasm_bindgen_test(async)]
async fn superseded_durable_write_must_not_report_success() {
    let service = format!("durable-race-{}", js_sys::Date::now());
    let writer = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    let (first, latest) = tokio::join!(
        biased;
        writer.store_secret_durable("item", "first"),
        writer.store_secret_durable("item", "latest"),
    );
    assert!(
        first
            .unwrap_err()
            .to_string()
            .contains("secret mutation superseded")
    );
    latest.unwrap();
    assert_eq!(
        writer.get_secret("item").unwrap().as_deref(),
        Some("latest")
    );
    drop(writer);
    let reader = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    assert_eq!(
        reader.get_secret("item").unwrap().as_deref(),
        Some("latest")
    );
}

#[wasm_bindgen_test(async)]
async fn binary_secret_and_text_round_trip_across_reopen() {
    let service_name = format!("binary-secret-test-{}", js_sys::Date::now());
    let secret = (0_u8..=255).collect::<Vec<_>>();
    let writer = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    writer
        .store_secret_bytes_durable("binary", &secret)
        .await
        .unwrap();
    writer
        .store_secret_durable("text", "text-secret")
        .await
        .unwrap();
    assert_eq!(
        writer
            .get_secret_bytes("binary")
            .unwrap()
            .unwrap()
            .as_slice(),
        secret.as_slice()
    );
    drop(writer);

    let reader = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    assert_eq!(
        reader
            .get_secret_bytes("binary")
            .unwrap()
            .unwrap()
            .as_slice(),
        secret.as_slice()
    );
    assert_eq!(
        reader.get_secret("text").unwrap().as_deref(),
        Some("text-secret")
    );
}

#[wasm_bindgen_test(async)]
async fn large_entry_round_trips_across_reopen() {
    let service_name = format!("capacity-test-{}", js_sys::Date::now());
    let key = "inkson.e2ee_plaintext_cache.v1.capacity-test";
    let secret = "x".repeat(12 * 1024 * 1024);

    let writer = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .expect("open writer store");
    writer
        .store_secret_durable(key, &secret)
        .await
        .expect("persist entry larger than the localStorage quota");
    drop(writer);

    let reader = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .expect("reopen reader store");
    assert_eq!(
        reader
            .get_secret(key)
            .expect("read persisted entry")
            .as_deref(),
        Some(secret.as_str())
    );
}

#[wasm_bindgen_test(async)]
#[cfg(feature = "wasm-localstorage-secrets-test")]
async fn failed_durable_write_does_not_publish_a_phantom_cache_value() {
    let service_name = format!("durable-failure-test-{}", js_sys::Date::now());
    let key = "inkson.e2ee_plaintext_cache.v1.durable-failure";
    let store = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .expect("open store");
    store
        .store_secret_durable(key, "committed")
        .await
        .expect("seed committed value");
    store.close_database_for_test();

    store
        .store_secret_durable(key, "phantom")
        .await
        .expect_err("write against a closed database must fail");
    store
        .compare_exchange_secret_bytes_durable(key, Some(b"committed"), b"phantom")
        .await
        .expect_err("compare exchange against a closed database must fail");
    assert_eq!(
        store.get_secret(key).expect("read cache").as_deref(),
        Some("committed"),
        "a failed durable write must leave the last committed cache value visible"
    );

    let reopened = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .expect("reopen store after failed write");
    assert_eq!(
        reopened
            .get_secret(key)
            .expect("read durable value after reopen")
            .as_deref(),
        Some("committed"),
        "a failed durable write must not survive a database reopen"
    );
}

#[wasm_bindgen_test(async)]
#[cfg(feature = "wasm-localstorage-secrets-test")]
async fn account_state_fault_injection_contract_holds_in_browser() {
    on_heap(inkson::run_browser_account_persist_fault_contract)
        .await
        .expect("browser account-state persistence contract");
}

#[wasm_bindgen_test(async)]
#[cfg(feature = "wasm-localstorage-secrets-test")]
async fn account_record_corruption_is_retained_and_rejected_on_cold_reopen() {
    on_heap(inkson::run_browser_account_record_corruption_contract)
        .await
        .unwrap();
}

// ── Durable outbound queue ───────────────────────────────────────────────────
//
// The queue moved off localStorage because one queue of signed, not-yet-sent
// Events routinely exceeds the whole ~5 MB per-origin budget. These contracts
// run the production read-modify-write code (through
// `inkson::outbound_store_test_api`, which only exists so the store can be
// passed in) against a real IndexedDB tier.

const CONTRACT_REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

fn contract_submission(nth: usize) -> garth::QueuedSubmission {
    use inkson::operation::AuthoredEventExt as _;

    let actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example".to_owned()).unwrap(),
    ));
    let payload = arkret_sdk::MessageCreatePayload::with_content(
        arkret_sdk::StrandId::new("ak:strand:AXA352XtBodUhnMN_nDxOloEHVn0_yAotxiYxbyU38Df")
            .unwrap(),
        "discussion",
        arkret_sdk::ContentBlock::text(format!("queued contract {nth} {}", "x".repeat(2048))),
    );
    let mut event = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::MessageCreate>::new(
        arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(CONTRACT_REALM.to_owned()).unwrap(),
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
        .expect("contract Event has a real producer proof");
    garth::QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.into_event()),
    ))
    .expect("contract submission is structurally valid")
}

fn fill_queue(queue: &mut garth::SendQueue, count: usize) {
    let now = arkret_canonical::Timestamp::now();
    for index in 0..count {
        queue
            .enqueue(contract_submission(index), now)
            .expect("enqueue contract item");
    }
}

#[wasm_bindgen_test(async)]
async fn independent_queue_holders_retry_the_original_frozen_items_after_conflict() {
    let service_name = format!("outbound-atomic-{}", js_sys::Date::now());
    let key = inkson::outbound_store_test_api::outbound_queue_key("nsAtomic", "standard");
    let first = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    let second = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    let left = contract_submission(0);
    let right = contract_submission(1);
    let (left_result, right_result) = tokio::join!(
        inkson::outbound_store_test_api::mutate_outbound_queue(&first, &key, |queue| {
            queue.enqueue(left.clone(), arkret_canonical::Timestamp::now())?;
            Ok(())
        }),
        inkson::outbound_store_test_api::mutate_outbound_queue(&second, &key, |queue| {
            queue.enqueue(right.clone(), arkret_canonical::Timestamp::now())?;
            Ok(())
        }),
    );
    assert!(left_result.is_ok() || right_result.is_ok());
    for (store, result, original) in [
        (&first, left_result, &left),
        (&second, right_result, &right),
    ] {
        if let Err(error) = result {
            assert!(error.to_string().contains("changed in another holder"));
            inkson::outbound_store_test_api::mutate_outbound_queue(store, &key, |queue| {
                queue.enqueue(original.clone(), arkret_canonical::Timestamp::now())?;
                Ok(())
            })
            .await
            .unwrap();
        }
    }
    let reopened = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .unwrap();
    inkson::outbound_store_test_api::mutate_outbound_queue(&reopened, &key, |queue| {
        assert_eq!(queue.items().len(), 2);
        for original in [&left, &right] {
            let expected = serde_json::to_vec(&original.request).unwrap();
            assert!(
                queue
                    .items()
                    .iter()
                    .any(|item| serde_json::to_vec(&item.submission.request).unwrap() == expected)
            );
        }
        Ok(())
    })
    .await
    .unwrap();
}

fn browser_local_storage() -> web_sys::Storage {
    web_sys::window()
        .expect("window")
        .local_storage()
        .expect("local storage access")
        .expect("local storage present")
}

#[wasm_bindgen_test(async)]
async fn outbound_queue_past_the_localstorage_quota_round_trips_in_indexeddb() {
    let service_name = format!("outbound-capacity-{}", js_sys::Date::now());
    let key = inkson::outbound_store_test_api::outbound_queue_key("nsCapacity", "standard");

    let writer = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .expect("open writer store");
    inkson::outbound_store_test_api::mutate_outbound_queue(&writer, &key, |queue| {
        fill_queue(queue, 2048);
        Ok(())
    })
    .await
    .expect("persist a queue larger than the localStorage quota");
    let encoded_len: usize = writer
        .list_secret_keys(Some(&key))
        .unwrap()
        .iter()
        .map(|name| {
            writer
                .get_secret_bytes(name)
                .unwrap()
                .unwrap()
                .as_slice()
                .len()
        })
        .sum();
    assert!(
        encoded_len > 5 * 1024 * 1024,
        "contract queue is only {encoded_len} bytes and no longer exceeds the quota it tests"
    );
    drop(writer);

    // Reopening is the reload: the cache is rebuilt by decrypting IndexedDB,
    // so this asserts the queue survived the tier, not the process.
    let reader = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .expect("reopen reader store");
    // The runner reuses one WASM instance across handles. Force a genuine
    // cold decode with equivalent but byte-distinct committed root JSON.
    let root = reader
        .read_secret_bytes_durable(&key)
        .await
        .unwrap()
        .unwrap();
    let mut equivalent = root.as_slice().to_vec();
    equivalent.push(b' ');
    assert!(
        reader
            .compare_exchange_secret_bytes_durable(&key, Some(root.as_slice()), &equivalent)
            .await
            .unwrap()
    );
    let (items, first, last) =
        inkson::outbound_store_test_api::mutate_outbound_queue(&reader, &key, |queue| {
            let items = queue.items();
            Ok((
                items.len(),
                items.first().unwrap().event_id().clone(),
                items.last().unwrap().event_id().clone(),
            ))
        })
        .await
        .expect("reload the persisted queue");
    assert_eq!(items, 2048, "every queued item must survive the reload");
    assert_eq!(first, contract_submission(0).event_id);
    assert_eq!(last, contract_submission(2047).event_id);
    // Exercise a normal hot enqueue after the cold load, with every older
    // submission still pending. Full pages must keep their committed digests.
    let before: serde_json::Value = serde_json::from_slice(&equivalent).unwrap();
    let pages = before["pages"].as_array().unwrap();
    let next = contract_submission(2048);
    let started = js_sys::Date::now();
    inkson::outbound_store_test_api::mutate_outbound_queue(&reader, &key, |queue| {
        queue.enqueue(next, arkret_canonical::Timestamp::now())
    })
    .await
    .expect("append to a long pending queue");
    let elapsed = js_sys::Date::now() - started;
    let root = reader
        .read_secret_bytes_durable(&key)
        .await
        .unwrap()
        .unwrap();
    let after: serde_json::Value = serde_json::from_slice(root.as_slice()).unwrap();
    let updated = after["pages"].as_array().unwrap();
    assert_eq!(updated.len(), pages.len() + 1);
    assert_eq!(&updated[..pages.len()], pages.as_slice());
    assert_eq!(after["metadata"], before["metadata"]);
    console_log!(
        "append to 2048 pending items in {elapsed} ms; previous queue {encoded_len} bytes"
    );
}

#[wasm_bindgen_test(async)]
async fn localstorage_queue_is_not_imported_into_the_secure_store() {
    let service_name = format!("outbound-isolation-{}", js_sys::Date::now());
    let store = IndexedDbSecureKeyStore::new_async(&service_name)
        .await
        .expect("open store");
    let storage = browser_local_storage();
    let key = inkson::outbound_store_test_api::outbound_queue_key("nsObsolete", "standard");
    let mut queue = garth::SendQueue::default();
    fill_queue(&mut queue, 2);
    let obsolete = serde_json::to_string(&queue.snapshot()).unwrap();
    storage
        .set_item(&key, &obsolete)
        .expect("seed obsolete queue");
    let count = inkson::outbound_store_test_api::mutate_outbound_queue(&store, &key, |queue| {
        Ok(queue.items().len())
    })
    .await
    .expect("open current queue");
    assert_eq!(
        count, 0,
        "plaintext historical entries must not enter the queue"
    );
    storage.remove_item(&key).expect("remove test fixture");
}

#[wasm_bindgen_test(async)]
async fn scoped_sdk_key_observes_durable_rotation_and_deletion_across_handles() {
    let service = format!("inkson-sdk-key-{}", js_sys::Date::now());
    let writer = IndexedDbSecureKeyStore::new_async(&service).await.unwrap();
    let reader =
        garth::SdkKeyStoreAdapter::new(IndexedDbSecureKeyStore::new_async(&service).await.unwrap());
    assert!(reader.inner().requires_async_commit());
    for bytes in [b"one", b"two"] {
        writer
            .store_secret_bytes_durable("key", bytes)
            .await
            .unwrap();
        reader
            .with_committed_key("key", |view| {
                assert_eq!(view.load("key").unwrap().as_slice(), bytes);
                assert!(view.delete("key").is_err());
                assert!(view.store("key", b"replacement").is_err());
            })
            .await
            .unwrap();
    }
    writer.delete_secret_durable("key").await.unwrap();
    assert!(reader.with_committed_key("key", |_| ()).await.is_err());
}
