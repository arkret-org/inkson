use super::*;

fn original_for_cache_lifecycle() -> arkret_sdk::Event {
    let account = crate::test_support::authority("did:web:alice.example");
    let realm =
        crate::test_support::realm_id("ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN");
    let original = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        arkret_sdk::EventKind::SpaceUpdate.as_str(),
        arkret_sdk::ScopeRef::Realm { realm_id: realm },
        arkret_sdk::ActorId::account(account),
        serde_json::json!({
            "space_id":arkret_sdk::SpaceId::from_event_id(&arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256,[97;32])),
            "patch":{"metadata":{"$op":"set","value":{"title":"local metadata"}}}
        }),
    ).build_unsigned().unwrap();
    let signer = arkret_test_kit::keys::seeded_signer(
        "did:web:alice.example".parse().unwrap(),
        arkret_sdk::DidUrl::new(
            "did:web:alice.example#ak:device:01964137-0000-7000-8000-000000000001",
        )
        .unwrap(),
    );
    // This models the protected-cache lifecycle after source consumption;
    // it is not Native admission, history authorization or a recovery test.
    arkret_test_kit::signed_event::sign_verifiable_event(
        original,
        &signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable()
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn encrypted_original_cache_is_protected_and_clear_does_not_resurrect_it() {
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    let mut state = super::super::storage_util::isolated_store_for_tests("metadata-original-clear");
    state.switch_test_account("did:web:alice.example");
    let original = original_for_cache_lifecycle();
    let realm = original.require_realm_id().unwrap().to_string();
    super::super::FULL_STATE_READ_COPIES.with(|count| count.set(0));
    for index in 0..64 {
        state.retain_encrypted_original(&original);
        state.retain_decrypted_content(&realm, &format!("payload-{index}"), b"local content");
    }
    assert_eq!(
        super::super::FULL_STATE_READ_COPIES.with(|count| count.get()),
        0,
        "protected presentation writes must not enqueue ordinary account transactions"
    );
    assert_eq!(
        state.encrypted_originals_for(&realm),
        vec![original.clone()]
    );
    assert_eq!(
        state.encrypted_original(&realm, &original.event_id),
        Some(original.clone())
    );
    assert!(
        state
            .encrypted_original("another-realm", &original.event_id)
            .is_none()
    );
    let public = serde_json::to_value(state.load()).unwrap();
    assert!(public.get("encrypted_originals").is_none());
    let mut injected = public.clone();
    injected["encrypted_originals"] = serde_json::to_value(std::collections::BTreeMap::from([(
        realm.clone(),
        std::collections::BTreeMap::from([(
            original.event_id.clone(),
            serde_json::to_string(&original).unwrap(),
        )]),
    )]))
    .unwrap();
    let imported: ClientLocalState = serde_json::from_value(injected).unwrap();
    assert!(
        imported.encrypted_originals.is_empty(),
        "ordinary JSON imports cannot mint accepted-original cache entries"
    );
    assert!(
        !serde_json::to_string(&public)
            .unwrap()
            .contains(original.event_id.as_str())
    );
    state
        .persist_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    let mut cold = LocalStateStore::with_path(state.path.clone());
    cold.switch_test_account("did:web:alice.example");
    cold.hydrate_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    assert_eq!(
        cold.mls_decrypted_plaintext_for(&realm, "payload-63"),
        Some(b"local content".to_vec())
    );
    assert_eq!(
        cold.encrypted_original(&realm, &original.event_id),
        Some(original.clone())
    );
    assert_eq!(cold.encrypted_originals_for(&realm), vec![original]);
    cold.clear_e2ee_plaintext_cache_with_secure_store(
        &E2eePlaintextCacheClearScope::Realm(realm.clone()),
        &secure,
    )
    .await
    .unwrap();
    assert!(cold.encrypted_originals_for(&realm).is_empty());
    cold.hydrate_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    assert!(cold.encrypted_originals_for(&realm).is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn encrypted_original_cache_clear_rollback_and_account_switch_keep_their_fences() {
    let secure = crate::secure_key_store::MemorySecureKeyStore::default();
    let mut state =
        super::super::storage_util::isolated_store_for_tests("metadata-original-rollback");
    state.switch_test_account("did:web:alice.example");
    let original = original_for_cache_lifecycle();
    let realm = original.require_realm_id().unwrap().to_string();
    state.retain_encrypted_original(&original);
    let pending = state
        .prepare_e2ee_plaintext_cache_clear_with_secure_store(
            &E2eePlaintextCacheClearScope::All,
            &secure,
        )
        .unwrap()
        .unwrap();
    assert!(state.encrypted_originals_for(&realm).is_empty());
    state.rollback_e2ee_plaintext_cache_clear(pending);
    assert_eq!(state.encrypted_originals_for(&realm), vec![original]);
    state.switch_test_account("did:web:bob.example");
    assert!(state.encrypted_originals_for(&realm).is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cancelled_clear_waiter_keeps_key_fence_until_writer_commit() {
    use crate::secure_key_store::{MemorySecureKeyStore, SecureKeyStore};

    let secure = MemorySecureKeyStore::default();
    let mut state = super::super::storage_util::isolated_store_for_tests("cancelled-clear");
    state.switch_test_account("did:web:alice.example");
    let authority = state.active_authority().unwrap();
    let device = crate::test_support::device_id("ak:device:01964137-0000-7000-8000-000000000001");
    state
        .prepare_composer_draft_write(&authority, &device, "realm", "chat", "old draft".into())
        .unwrap();
    state
        .persist_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    let pending = state
        .prepare_e2ee_plaintext_cache_clear_with_secure_store(
            &E2eePlaintextCacheClearScope::All,
            &secure,
        )
        .unwrap()
        .unwrap();
    let key = pending.key.clone();
    let json = pending.json.clone();
    let (commit, committed) = tokio::sync::oneshot::channel();
    let (reply, waiter) = tokio::sync::oneshot::channel();
    let writer = tokio::spawn(complete_cache_clear(
        committed,
        pending.hydration_fence.clone(),
        reply,
    ));
    // The UI host drops the page-local waiter and Pending on navigation. The
    // shared completion task still owns the key-bound read fence.
    drop(waiter);
    drop(pending);
    state.switch_test_account("did:web:bob.example");
    assert!(
        state
            .prepare_e2ee_plaintext_cache_clear(&E2eePlaintextCacheClearScope::All)
            .unwrap()
            .is_none()
    );
    state.switch_test_account("did:web:alice.example");
    state
        .hydrate_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    assert_eq!(state.composer_draft(&device, "realm", "chat"), "");
    assert!(
        state
            .prepare_e2ee_plaintext_cache_clear(&E2eePlaintextCacheClearScope::All)
            .is_err()
    );
    state
        .prepare_composer_draft_write(&authority, &device, "realm", "chat", "new draft".into())
        .unwrap();
    // Publish completion only after the actual backend commit.
    secure.store_secret_durable(&key, &json).await.unwrap();
    commit.send(Ok(())).unwrap();
    writer.await.unwrap();
    state
        .hydrate_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    assert_eq!(state.composer_draft(&device, "realm", "chat"), "new draft");
    assert!(
        state
            .prepare_e2ee_plaintext_cache_clear(&E2eePlaintextCacheClearScope::All)
            .unwrap()
            .is_some()
    );
}

#[cfg(not(target_arch = "wasm32"))]
struct RecoveryTestStore {
    inner: crate::secure_key_store::MemorySecureKeyStore,
    release: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    failures: std::sync::atomic::AtomicUsize,
}

#[cfg(not(target_arch = "wasm32"))]
impl crate::secure_key_store::SecureKeyStore for RecoveryTestStore {
    fn store_secret_bytes(
        &self,
        key: &str,
        value: &[u8],
    ) -> Result<(), crate::secure_key_store::SecureKeyStoreError> {
        self.inner.store_secret_bytes(key, value)
    }
    fn store_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<(), crate::secure_key_store::SecureKeyStoreError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let release = self.release.lock().unwrap().take();
            if let Some(release) = release {
                release.await.unwrap();
            }
            if self
                .failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                return Err(crate::secure_key_store::SecureKeyStoreError::Backend(
                    "injected cache transaction failure".into(),
                ));
            }
            self.inner.store_secret_bytes(key, value)
        })
    }
    fn get_secret_bytes(
        &self,
        key: &str,
    ) -> Result<Option<arkret_sdk::KeyBytes>, crate::secure_key_store::SecureKeyStoreError> {
        self.inner.get_secret_bytes(key)
    }
    fn delete_secret(&self, key: &str) -> Result<(), crate::secure_key_store::SecureKeyStoreError> {
        self.inner.delete_secret(key)
    }
    fn list_secret_keys(
        &self,
        prefix: Option<&str>,
    ) -> Result<Vec<String>, crate::secure_key_store::SecureKeyStoreError> {
        self.inner.list_secret_keys(prefix)
    }
    fn backend_info(&self) -> garth::SecureKeyStoreBackendInfo {
        self.inner.backend_info()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn recovery_fixture(
    label: &str,
    failures: usize,
) -> (LocalStateStore, RecoveryTestStore, arkret_sdk::DeviceId) {
    let mut state = super::super::storage_util::isolated_store_for_tests(label);
    state.switch_test_account("did:web:alice.example");
    let device = crate::test_support::device_id("ak:device:01964137-0000-7000-8000-000000000001");
    let authority = state.active_authority().unwrap();
    state
        .prepare_composer_draft_write(&authority, &device, "realm-a", "chat-a", "old A".into())
        .unwrap();
    state
        .prepare_composer_draft_write(
            &authority,
            &device,
            "realm-other",
            "chat-c",
            "untouched C".into(),
        )
        .unwrap();
    state.save_private_plaintext("realm-a", "chat-a", "body", "old plaintext A");
    let store = RecoveryTestStore {
        inner: Default::default(),
        release: Mutex::new(None),
        failures: failures.into(),
    };
    state
        .persist_e2ee_plaintext_cache_with_secure_store(&store)
        .unwrap();
    (state, store, device)
}

#[cfg(not(target_arch = "wasm32"))]
fn queued_capture(
    queue: &mut CachePersistQueue,
    write: CapturedE2eeCacheWrite,
) -> tokio::sync::oneshot::Receiver<Result<(), String>> {
    let (reply, wait) = tokio::sync::oneshot::channel();
    queue.enqueue_captured(
        write.key,
        write.json,
        Some(reply),
        false,
        Some(write.provenance),
    );
    wait
}

#[cfg(not(target_arch = "wasm32"))]
fn queued_clear(
    queue: &mut CachePersistQueue,
    pending: &PendingE2eePlaintextClear,
) -> tokio::sync::oneshot::Receiver<Result<(), String>> {
    let (reply, wait) = tokio::sync::oneshot::channel();
    queue.enqueue_clear(
        pending.key.clone(),
        Some(pending.json.clone()),
        pending.recovery(),
        reply,
    );
    wait
}

#[cfg(not(target_arch = "wasm32"))]
async fn commit_next(
    queue: &mut CachePersistQueue,
    key: &str,
    store: &RecoveryTestStore,
) -> Result<(), String> {
    use crate::secure_key_store::SecureKeyStore as _;
    let json = queue.take_next(key).expect("a real queued transaction");
    let result = match json {
        Some(json) => store.store_secret_durable(key, &json).await,
        None => store.delete_secret_durable(key).await,
    }
    .map_err(|e| e.to_string());
    queue.complete(key, result.clone());
    result
}

#[cfg(not(target_arch = "wasm32"))]
fn cold_reader(state: &LocalStateStore, store: &RecoveryTestStore) -> LocalStateStore {
    let mut cold = LocalStateStore::with_path(state.path.clone());
    cold.switch_test_account("did:web:alice.example");
    cold.hydrate_e2ee_plaintext_cache_with_secure_store(store)
        .unwrap();
    cold
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cache_capture_order_keeps_admitted_draft_before_later_background_after_failed_clear() {
    use crate::secure_key_store::SecureKeyStore as _;
    let (mut state, store, device) = recovery_fixture("capture-fifo-clear", 1);
    let authority = state.active_authority().unwrap();
    let pending = state
        .prepare_e2ee_plaintext_cache_clear_with_secure_store(
            &E2eePlaintextCacheClearScope::All,
            &store,
        )
        .unwrap()
        .unwrap();
    let key = pending.key.clone();
    let mut queue = CachePersistQueue::default();
    let cleared = queued_clear(&mut queue, &pending);
    let clearing = queue.take_next(&key).unwrap().unwrap();
    let draft = state
        .prepare_composer_draft_write_captured(
            &authority,
            &device,
            "realm-a",
            "chat-b",
            "new B".into(),
        )
        .unwrap();
    let mut saved = queued_capture(&mut queue, draft);
    state.save_private_plaintext("realm-a", "chat-b", "body", "later body");
    let background = state
        .capture_e2ee_plaintext_cache_secure_write()
        .unwrap()
        .unwrap();
    queue.enqueue_captured(
        background.key,
        background.json,
        None,
        false,
        Some(background.provenance),
    );
    let failed = store.store_secret_durable(&key, &clearing).await;
    assert!(failed.is_err());
    queue.complete(&key, failed.map_err(|error| error.to_string()));
    assert!(cleared.await.unwrap().is_err());
    let authored = queue.take_next(&key).unwrap().unwrap();
    assert!(
        matches!(
            saved.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ),
        "a later background capture must not reject a previously admitted draft"
    );
    store.store_secret_durable(&key, &authored).await.unwrap();
    queue.complete(&key, Ok(()));
    saved.await.unwrap().unwrap();
    assert_eq!(
        cold_reader(&state, &store).composer_draft(&device, "realm-a", "chat-b"),
        "new B"
    );
    commit_next(&mut queue, &key, &store).await.unwrap();
    let mut cold = cold_reader(&state, &store);
    assert_eq!(cold.composer_draft(&device, "realm-a", "chat-a"), "old A");
    assert_eq!(cold.composer_draft(&device, "realm-a", "chat-b"), "new B");
    assert_eq!(
        cold.composer_draft(&device, "realm-other", "chat-c"),
        "untouched C"
    );
    assert_eq!(
        cold.private_plaintext_for("realm-a", "chat-b", "body"),
        Some("later body".into())
    );
    assert!(queue.take_next(&key).is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cache_capture_order_still_rejects_a_late_older_admission() {
    let (mut state, store, device) = recovery_fixture("capture-late-admission", 0);
    let authority = state.active_authority().unwrap();
    let older = state
        .capture_e2ee_plaintext_cache_secure_write()
        .unwrap()
        .unwrap();
    let newer = state
        .prepare_composer_draft_write_captured(
            &authority,
            &device,
            "realm-a",
            "chat-a",
            "new A".into(),
        )
        .unwrap();
    let key = newer.key.clone();
    let mut queue = CachePersistQueue::default();
    let saved = queued_capture(&mut queue, newer);
    let rejected = queued_capture(&mut queue, older);
    assert!(rejected.await.unwrap().is_err());
    commit_next(&mut queue, &key, &store).await.unwrap();
    saved.await.unwrap().unwrap();
    assert_eq!(
        cold_reader(&state, &store).composer_draft(&device, "realm-a", "chat-a"),
        "new A"
    );
    assert!(queue.take_next(&key).is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn failed_clear_restores_old_chat_and_queued_new_chat_even_if_ui_is_cancelled() {
    use crate::secure_key_store::SecureKeyStore as _;
    for scope in [
        E2eePlaintextCacheClearScope::All,
        E2eePlaintextCacheClearScope::Realm("realm-a".into()),
    ] {
        for cancel in [false, true] {
            let (mut state, store, device) = recovery_fixture("clear-recovery-trailing", 1);
            let authority = state.active_authority().unwrap();
            let pending = state
                .prepare_e2ee_plaintext_cache_clear_with_secure_store(&scope, &store)
                .unwrap()
                .unwrap();
            let key = pending.key.clone();
            let mut queue = CachePersistQueue::default();
            let committed = queued_clear(&mut queue, &pending);
            let (reply, waiter) = tokio::sync::oneshot::channel();
            let completion = tokio::spawn(complete_cache_clear(
                committed,
                pending.hydration_fence.clone(),
                reply,
            ));
            let mut pending = Some(pending);
            let mut waiter = Some(waiter);
            if cancel {
                drop(waiter.take());
                drop(pending.take());
            }
            let first = queue.take_next(&key).unwrap().unwrap();
            let (release, held) = tokio::sync::oneshot::channel();
            *store.release.lock().unwrap() = Some(held);
            let mut backend = Box::pin(store.store_secret_durable(&key, &first));
            assert!(futures_util::poll!(backend.as_mut()).is_pending());
            let write = state
                .prepare_composer_draft_write_captured(
                    &authority,
                    &device,
                    "realm-a",
                    "chat-b",
                    "new B".into(),
                )
                .unwrap();
            let new_b = queued_capture(&mut queue, write);
            release.send(()).unwrap();
            let failure = backend.await.map_err(|e| e.to_string());
            assert!(failure.is_err());
            queue.complete(&key, failure);
            completion.await.unwrap();
            if let Some(waiter) = waiter {
                assert!(waiter.await.unwrap().is_err());
            }
            assert!(state.ensure_e2ee_cache_clear_idle().is_err());
            commit_next(&mut queue, &key, &store).await.unwrap();
            new_b.await.unwrap().unwrap();
            if let Some(pending) = pending {
                state.rollback_e2ee_plaintext_cache_clear(pending);
            }
            assert_eq!(state.composer_draft(&device, "realm-a", "chat-a"), "old A");
            assert_eq!(state.composer_draft(&device, "realm-a", "chat-b"), "new B");
            state.ensure_e2ee_cache_clear_idle().unwrap();
            let mut cold = cold_reader(&state, &store);
            assert_eq!(cold.composer_draft(&device, "realm-a", "chat-a"), "old A");
            assert_eq!(cold.composer_draft(&device, "realm-a", "chat-b"), "new B");
            assert_eq!(
                cold.composer_draft(&device, "realm-other", "chat-c"),
                "untouched C"
            );
            assert_eq!(
                cold.cached.mls_private_plaintext["realm-a"]["chat-a"]["body"],
                "old plaintext A"
            );
            assert_eq!(queue.take_next(&key), None);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn failure_recovery_is_absorbed_once_before_real_delete_and_late_ui_rollback() {
    let (mut state, store, device) = recovery_fixture("clear-recovery-delete", 1);
    let authority = state.active_authority().unwrap();
    let pending = state
        .prepare_e2ee_plaintext_cache_clear_with_secure_store(
            &E2eePlaintextCacheClearScope::All,
            &store,
        )
        .unwrap()
        .unwrap();
    let key = pending.key.clone();
    let mut not_yet_absorbed = state.clone();
    let mut queue = CachePersistQueue::default();
    let clear = queued_clear(&mut queue, &pending);
    // This whole snapshot was captured in the failed clear generation,
    // but reaches the writer after newer input and a legitimate deletion.
    let late = state
        .prepare_composer_draft_write_captured(
            &authority,
            &device,
            "realm-a",
            "chat-b",
            "early B".into(),
        )
        .unwrap();
    assert!(commit_next(&mut queue, &key, &store).await.is_err());
    assert!(clear.await.unwrap().is_err());
    state.save_private_plaintext("realm-a", "chat-a", "body", "");
    state
        .prepare_composer_draft_write(&authority, &device, "realm-a", "chat-a", String::new())
        .unwrap();
    let current = state
        .prepare_composer_draft_write_captured(
            &authority,
            &device,
            "realm-a",
            "chat-b",
            "latest B".into(),
        )
        .unwrap();
    state.rollback_e2ee_plaintext_cache_clear(pending);
    assert!(!state.cached.mls_private_plaintext.contains_key("realm-a"));
    let accepted = queued_capture(&mut queue, current);
    commit_next(&mut queue, &key, &store).await.unwrap();
    accepted.await.unwrap().unwrap();
    assert!(queued_capture(&mut queue, late).await.unwrap().is_err());
    assert_eq!(queue.take_next(&key), None);
    // A clone that missed completion sees surviving committed backup
    // fields, never the private field durably removed after recovery.
    assert_eq!(
        not_yet_absorbed.composer_draft(&device, "realm-a", "chat-a"),
        ""
    );
    assert!(
        !not_yet_absorbed
            .cached
            .mls_private_plaintext
            .contains_key("realm-a")
    );
    let mut cold = cold_reader(&state, &store);
    assert_eq!(cold.composer_draft(&device, "realm-a", "chat-a"), "");
    assert_eq!(
        cold.composer_draft(&device, "realm-a", "chat-b"),
        "latest B"
    );
    assert!(!cold.cached.mls_private_plaintext.contains_key("realm-a"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn failed_recovery_stops_until_a_real_publication_then_restores_cold_cache() {
    for failures in [1, 2] {
        let (mut state, store, device) = recovery_fixture("clear-recovery-retry", failures);
        let authority = state.active_authority().unwrap();
        let before = state
            .capture_e2ee_plaintext_cache_secure_write()
            .unwrap()
            .unwrap();
        let pending = state
            .prepare_e2ee_plaintext_cache_clear_with_secure_store(
                &E2eePlaintextCacheClearScope::All,
                &store,
            )
            .unwrap()
            .unwrap();
        let key = pending.key.clone();
        let mut queue = CachePersistQueue::default();
        let clear = queued_clear(&mut queue, &pending);
        // Filtering the only invalid successor must still schedule the
        // independent recovery, even with the page-local owner cancelled.
        let stale = queued_capture(&mut queue, before);
        drop(pending);
        assert!(commit_next(&mut queue, &key, &store).await.is_err());
        assert!(clear.await.unwrap().is_err());
        let restored = commit_next(&mut queue, &key, &store).await;
        assert!(stale.await.unwrap().is_err());
        assert_eq!(queue.take_next(&key), None);
        if failures == 2 {
            assert!(restored.is_err());
            assert!(state.ensure_e2ee_cache_clear_idle().is_err());
            let write = state
                .prepare_composer_draft_write_captured(
                    &authority,
                    &device,
                    "realm-a",
                    "chat-b",
                    "retry B".into(),
                )
                .unwrap();
            let published = queued_capture(&mut queue, write);
            commit_next(&mut queue, &key, &store).await.unwrap();
            published.await.unwrap().unwrap();
        } else {
            restored.unwrap();
        }
        state.ensure_e2ee_cache_clear_idle().unwrap();
        let mut cold = cold_reader(&state, &store);
        assert_eq!(cold.composer_draft(&device, "realm-a", "chat-a"), "old A");
        if failures == 2 {
            assert_eq!(cold.composer_draft(&device, "realm-a", "chat-b"), "retry B");
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn successful_clear_rejects_old_capture_and_fresh_account_load_keeps_new_durable_input() {
    let (mut state, store, device) = recovery_fixture("clear-success-late", 0);
    let authority = state.active_authority().unwrap();
    let old = state
        .capture_e2ee_plaintext_cache_secure_write()
        .unwrap()
        .unwrap();
    let pending = state
        .prepare_e2ee_plaintext_cache_clear_with_secure_store(
            &E2eePlaintextCacheClearScope::Realm("realm-a".into()),
            &store,
        )
        .unwrap()
        .unwrap();
    let key = pending.key.clone();
    let mut queue = CachePersistQueue::default();
    let clear = queued_clear(&mut queue, &pending);
    commit_next(&mut queue, &key, &store).await.unwrap();
    clear.await.unwrap().unwrap();
    drop(pending);
    let rejected = queued_capture(&mut queue, old);
    assert_eq!(queue.take_next(&key), None);
    assert!(rejected.await.unwrap().is_err());
    let write = state
        .prepare_composer_draft_write_captured(
            &authority,
            &device,
            "realm-a",
            "chat-a",
            "after clear".into(),
        )
        .unwrap();
    let saved = queued_capture(&mut queue, write);
    commit_next(&mut queue, &key, &store).await.unwrap();
    saved.await.unwrap().unwrap();
    state.switch_test_account("did:web:bob.example");
    state.switch_test_account("did:web:alice.example");
    state
        .hydrate_e2ee_plaintext_cache_with_secure_store(&store)
        .unwrap();
    assert_eq!(
        state.composer_draft(&device, "realm-a", "chat-a"),
        "after clear"
    );
    let mut cold = cold_reader(&state, &store);
    assert_eq!(
        cold.composer_draft(&device, "realm-a", "chat-a"),
        "after clear"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn lifecycle_change_rejects_queued_failure_recovery_without_cross_account_restore() {
    use crate::secure_key_store::SecureKeyStore as _;
    for reset in [false, true] {
        let (mut state, store, device) = recovery_fixture("clear-recovery-epoch", 1);
        let pending = state
            .prepare_e2ee_plaintext_cache_clear_with_secure_store(
                &E2eePlaintextCacheClearScope::All,
                &store,
            )
            .unwrap()
            .unwrap();
        let key = pending.key.clone();
        let mut queue = CachePersistQueue::default();
        let clear = queued_clear(&mut queue, &pending);
        assert!(commit_next(&mut queue, &key, &store).await.is_err());
        assert!(clear.await.unwrap().is_err());
        let before = store.get_secret(&key).unwrap();
        if reset {
            state.clear_device_scoped();
        } else {
            state.switch_test_account("did:web:bob.example");
            state.switch_test_account("did:web:alice.example");
        }
        state.rollback_e2ee_plaintext_cache_clear(pending);
        assert_eq!(queue.take_next(&key), None);
        assert_eq!(store.get_secret(&key).unwrap(), before);
        assert_eq!(state.composer_draft(&device, "realm-a", "chat-a"), "");
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn delayed_composer_drain_rejects_old_intent_but_saves_real_input_after_clear() {
    use crate::secure_key_store::SecureKeyStore as _;
    let (mut state, store, device) = recovery_fixture("clear-pending-intent", 0);
    let authority = state.active_authority().unwrap();
    let initial = state
        .capture_e2ee_plaintext_cache_secure_write()
        .unwrap()
        .unwrap();
    let key = initial.key.clone();
    let mut queue = CachePersistQueue::default();
    let first = queued_capture(&mut queue, initial);
    let bytes = queue.take_next(&key).unwrap().unwrap();
    let (release, held) = tokio::sync::oneshot::channel();
    *store.release.lock().unwrap() = Some(held);
    let mut backend = Box::pin(store.store_secret_durable(&key, &bytes));
    assert!(futures_util::poll!(backend.as_mut()).is_pending());
    // The UI has queued raw text while its drain awaits a previous write.
    let old_intent = state.capture_e2ee_cache_write_intent("realm-a").unwrap();
    let other_realm_intent = state
        .capture_e2ee_cache_write_intent("realm-other")
        .unwrap();
    let pending = state
        .prepare_e2ee_plaintext_cache_clear_with_secure_store(
            &E2eePlaintextCacheClearScope::Realm("realm-a".into()),
            &store,
        )
        .unwrap()
        .unwrap();
    let cleared = queued_clear(&mut queue, &pending);
    let after_clear = state.e2ee_plaintext_cache_secure_write().unwrap();
    assert!(
        state
            .validate_e2ee_cache_write_intent(&old_intent, "realm-a")
            .is_err()
    );
    // Rejected intent never reaches hydrate/prepare, so old text is not
    // installed in memory or re-labeled with the new clear generation.
    assert_eq!(
        state.e2ee_plaintext_cache_secure_write().unwrap(),
        after_clear
    );
    state
        .validate_e2ee_cache_write_intent(&other_realm_intent, "realm-other")
        .unwrap();
    state
        .hydrate_e2ee_plaintext_cache_with_secure_store(&store)
        .unwrap();
    let other_write = state
        .prepare_composer_draft_write_captured(
            &authority,
            &device,
            "realm-other",
            "chat-c",
            "queued other Realm input".into(),
        )
        .unwrap();
    let other_saved = queued_capture(&mut queue, other_write);
    release.send(()).unwrap();
    queue.complete(&key, backend.await.map_err(|e| e.to_string()));
    first.await.unwrap().unwrap();
    commit_next(&mut queue, &key, &store).await.unwrap();
    cleared.await.unwrap().unwrap();
    drop(pending);
    commit_next(&mut queue, &key, &store).await.unwrap();
    other_saved.await.unwrap().unwrap();
    let new_intent = state.capture_e2ee_cache_write_intent("realm-a").unwrap();
    state
        .validate_e2ee_cache_write_intent(&new_intent, "realm-a")
        .unwrap();
    let write = state
        .prepare_composer_draft_write_captured(
            &authority,
            &device,
            "realm-a",
            "chat-a",
            "genuine new input".into(),
        )
        .unwrap();
    let saved = queued_capture(&mut queue, write);
    commit_next(&mut queue, &key, &store).await.unwrap();
    saved.await.unwrap().unwrap();
    let mut cold = cold_reader(&state, &store);
    assert_eq!(
        cold.composer_draft(&device, "realm-a", "chat-a"),
        "genuine new input"
    );
    assert_eq!(
        cold.composer_draft(&device, "realm-other", "chat-c"),
        "queued other Realm input"
    );
}

fn json(value: &str) -> Option<String> {
    Some(value.to_owned())
}

#[tokio::test]
async fn cache_single_writer_coalesces_background_burst_and_waits_for_exact_tail() {
    use crate::secure_key_store::SecureKeyStore as _;

    let mut queue = CachePersistQueue::default();
    let store = crate::secure_key_store::MemorySecureKeyStore::default();
    let key = "account-a";
    assert!(queue.enqueue(key.into(), json("first"), None, false));
    assert_eq!(queue.take_next(key), Some(json("first")));
    assert!(!queue.enqueue(key.into(), json("middle"), None, false));
    assert!(!queue.enqueue(key.into(), json("latest"), None, false));
    let (sender, mut latest) = tokio::sync::oneshot::channel();
    assert!(!queue.enqueue(key.into(), json("latest"), Some(sender), false));
    store.store_secret_durable(key, "first").await.unwrap();
    queue.complete(key, Ok(()));
    assert!(matches!(
        latest.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(queue.take_next(key), Some(json("latest")));
    store.store_secret_durable(key, "latest").await.unwrap();
    queue.complete(key, Ok(()));
    latest.await.unwrap().unwrap();
    assert_eq!(queue.take_next(key), None);
    assert_eq!(store.get_secret(key).unwrap(), json("latest"));
}

#[tokio::test]
async fn cache_clear_barrier_is_not_replaced_by_a_new_receive() {
    let mut queue = CachePersistQueue::default();
    let key = "account-a";
    assert!(queue.enqueue(key.into(), json("old"), None, false));
    assert_eq!(queue.take_next(key), Some(json("old")));
    let (sender, mut cleared) = tokio::sync::oneshot::channel();
    queue.enqueue(key.into(), json("{}"), Some(sender), false);
    queue.enqueue(key.into(), json("received-after-clear"), None, false);
    queue.complete(key, Ok(()));
    assert!(matches!(
        cleared.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(queue.take_next(key), Some(json("{}")));
    queue.complete(key, Ok(()));
    cleared.await.unwrap().unwrap();
    assert_eq!(queue.take_next(key), Some(json("received-after-clear")));
    queue.complete(key, Ok(()));
    assert_eq!(queue.take_next(key), None);
}

#[tokio::test]
async fn cache_identical_inflight_barriers_share_a_commit_and_real_failure() {
    let mut queue = CachePersistQueue::default();
    let key = "account-a";
    let (sender, first) = tokio::sync::oneshot::channel();
    assert!(queue.enqueue(key.into(), json("snapshot"), Some(sender), false));
    assert_eq!(queue.take_next(key), Some(json("snapshot")));
    let (sender, duplicate) = tokio::sync::oneshot::channel();
    assert!(!queue.enqueue(key.into(), json("snapshot"), Some(sender), false));
    queue.complete(key, Err("IndexedDB quota denied".into()));
    assert_eq!(first.await.unwrap(), Err("IndexedDB quota denied".into()));
    assert_eq!(
        duplicate.await.unwrap(),
        Err("IndexedDB quota denied".into())
    );
    assert_eq!(queue.take_next(key), None);
    let (sender, retried) = tokio::sync::oneshot::channel();
    assert!(queue.enqueue(key.into(), json("snapshot"), Some(sender), true));
    assert_eq!(queue.take_next(key), Some(json("snapshot")));
    queue.complete(key, Ok(()));
    retried.await.unwrap().unwrap();
}

#[tokio::test]
async fn cache_commit_shortcut_is_account_scoped_and_invalidated_by_backend_change() {
    let mut queue = CachePersistQueue::default();
    queue.enqueue("account-a".into(), json("snapshot"), None, false);
    queue.take_next("account-a");
    queue.complete("account-a", Ok(()));
    assert_eq!(queue.take_next("account-a"), None);
    let (sender, committed) = tokio::sync::oneshot::channel();
    assert!(!queue.enqueue("account-a".into(), json("snapshot"), Some(sender), true));
    committed.await.unwrap().unwrap();
    assert!(queue.enqueue("account-b".into(), json("snapshot"), None, true));
    assert!(queue.enqueue("account-a".into(), json("snapshot"), None, false));
    assert_eq!(queue.take_next("account-b"), Some(json("snapshot")));
    assert_eq!(queue.take_next("account-a"), Some(json("snapshot")));
}

#[tokio::test]
async fn cache_delete_and_replacement_have_distinct_exact_barriers() {
    let mut queue = CachePersistQueue::default();
    let (sender, deleted) = tokio::sync::oneshot::channel();
    assert!(queue.enqueue("account-a".into(), None, Some(sender), false));
    assert_eq!(queue.take_next("account-a"), Some(None));
    let (sender, mut replacement) = tokio::sync::oneshot::channel();
    assert!(!queue.enqueue("account-a".into(), json("new"), Some(sender), false));
    queue.complete("account-a", Ok(()));
    deleted.await.unwrap().unwrap();
    assert!(matches!(
        replacement.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(queue.take_next("account-a"), Some(json("new")));
    queue.complete("account-a", Ok(()));
    replacement.await.unwrap().unwrap();
}
