use super::*;

const INPUT: &[u8] = b"durable attachment original bytes";

fn object(suite: arkret_sdk::DigestSuite) -> AttachmentObject {
    let salt = arkret_crypto::blob_aead::fresh_content_key_salt().unwrap();
    AttachmentObject {
        id: salt.as_str().into(),
        salt,
        authority: crate::test_support::authority("ak:did_core:web:alice.example"),
        device_id: arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001")
            .unwrap(),
        scope: arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [1; 32],
            )),
        },
        strand_id: arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [2; 32],
        )),
        filename: "private.txt".into(),
        long_text: false,
        input_size: INPUT.len() as u64,
        input_digest: None,
        text_prefix: None,
        line_count: None,
        media_type: "text/plain".into(),
        digest_suite: suite,
        context: None,
        checkpoint: None,
        state_tree_ref: None,
        prepared: None,
        uploaded: false,
        submitted_operation: None,
    }
}

async fn stage(
    vault: &InksonOutboundStore,
    chunks: &crate::state::current_index::AttachmentChunkStore,
    original: &AttachmentObject,
) -> AttachmentObject {
    vault.freeze_attachment(original.clone()).await.unwrap();
    let digest = crate::attachments::input_bytes_to_parts(chunks, INPUT, original.digest_suite)
        .await
        .unwrap();
    vault
        .freeze_attachment_input(&original.id, digest)
        .await
        .unwrap()
}

#[tokio::test]
async fn uploaded_objects_bind_once_to_the_first_matching_scope_strand_and_blob() {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;

    let dir = tempfile::tempdir().unwrap();
    let store = InksonOutboundStore::for_test_path(dir.path().join("outbound.json"));
    let chunks =
        crate::state::current_index::AttachmentChunkStore::for_test(dir.path().join("parts.db"))
            .await
            .unwrap();
    let mut uploaded = stage(&store, &chunks, &object(arkret_sdk::DigestSuite::Sha256)).await;
    let prepared = uploaded.prepare(&chunks, None).await.unwrap();
    let blob = prepared.blob_ref.to_string();
    uploaded.prepared = Some(prepared);
    uploaded.uploaded = true;

    // Exercise matching in isolation, before any persistence or delivery.
    let mut queue = garth::SendQueue::default();
    crate::outbound_store::tests::enqueue_items(&mut queue, 3);
    let mut items = queue.into_snapshot().items;
    for item in &mut items[1..] {
        let SelfAuthoritySubmitRequestBody::Event(request) = &mut item.submission.request else {
            panic!("expected a message fixture");
        };
        request.event.scope_ref = uploaded.scope.clone();
        request
            .event
            .payload
            .insert("strand_id".into(), serde_json::json!(uploaded.strand_id));
        request
            .event
            .payload
            .insert("blob_refs".into(), serde_json::json!([blob]));
    }
    let mut attachments = vec![uploaded; 6];
    attachments[2].scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(items[0].event_id()),
    };
    attachments[3].strand_id = arkret_sdk::StrandId::from_event_id(items[0].event_id());
    attachments[4].uploaded = false;
    attachments[5].submitted_operation = Some("earlier".to_owned());
    let first = items[1].event_id().to_string();
    let mut state = DurableOutboundState {
        items,
        attachments,
        ..Default::default()
    };
    state.bind_uploaded_attachments().unwrap();
    assert_eq!(
        state.attachments[0].submitted_operation.as_ref(),
        Some(&first)
    );
    assert_eq!(
        state.attachments[1].submitted_operation.as_ref(),
        Some(&first)
    );
    assert!(
        state.attachments[2..5]
            .iter()
            .all(|object| object.submitted_operation.is_none())
    );
    assert_eq!(
        state.attachments[5].submitted_operation.as_deref(),
        Some("earlier")
    );
}

#[tokio::test]
async fn native_attachment_input_and_descriptor_are_protected_and_endpoint_bound() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outbound.json");
    let object = object(arkret_sdk::DigestSuite::Sha256);
    let secrets = std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new());
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((
        &object.authority,
        &object.device_id,
    )));
    crate::secure_key_store::store_signing_seed(secrets.as_ref(), &[91; 32]).unwrap();
    let vault = || InksonOutboundStore {
        lane: crate::outbound_store::OutboundLane::Standard,
        path: path.clone(),
        protection: Some((object.authority.clone(), secrets.clone())),
    };
    let chunks =
        crate::state::current_index::AttachmentChunkStore::for_test(dir.path().join("parts.db"))
            .await
            .unwrap();
    let staged = stage(&vault(), &chunks, &object).await;
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(!raw.contains(&object.filename));
    assert!(!raw.contains(std::str::from_utf8(INPUT).unwrap()));
    let restored = vault()
        .attachment_object(&object.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored, staged);
    let prepared = restored.prepare(&chunks, None).await.unwrap();
    vault()
        .freeze_prepared_attachment(&object.id, prepared.clone())
        .await
        .unwrap();
    assert_eq!(
        vault()
            .attachment_object(&object.id)
            .await
            .unwrap()
            .unwrap()
            .prepared
            .as_ref(),
        Some(&prepared)
    );
    let mut tampered: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    tampered["attachments"][0]["object_id"] = serde_json::json!("different-object");
    std::fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(vault().attachment_object(&object.id).await.is_err());
}

#[tokio::test]
async fn native_upload_reopens_after_lost_receipt_and_distinguishes_equal_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = async {
        let mut keys = Vec::new();
        for attempt in 0..3 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            loop {
                assert!(socket.read_buf(&mut bytes).await.unwrap() > 0);
                assert!(bytes.len() < 65536);
                let Some(end) = bytes.windows(4).position(|p| p == b"\r\n\r\n") else {
                    continue;
                };
                let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                let header = |name: &str| {
                    headers
                        .lines()
                        .filter_map(|s| s.split_once(':'))
                        .find(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value.trim().to_owned())
                };
                let length: usize = header("content-length").unwrap().parse().unwrap();
                if bytes.len() < end + 4 + length {
                    continue;
                }
                assert!(headers.starts_with("POST /_arkret/self/blobs/upload "));
                assert!(
                    bytes[end + 4..]
                        .windows(INPUT.len())
                        .any(|part| part == INPUT)
                );
                keys.push(header("idempotency-key").expect("upload requires exact intent key"));
                break;
            }
            if attempt == 0 {
                continue;
            }
            let body = serde_json::json!({
                "blob_ref": arkret_sdk::BlobRef::from_bytes(INPUT),
                "size_bytes": INPUT.len()
            })
            .to_string();
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        }
        keys
    };
    let upload = async {
        let mut expected = Vec::new();
        for attempts in [2, 1] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("outbound.json");
            let chunks = crate::state::current_index::AttachmentChunkStore::for_test(
                dir.path().join("parts.db"),
            )
            .await
            .unwrap();
            let store = InksonOutboundStore::for_test_path(path.clone());
            let original = object(arkret_sdk::DigestSuite::Sha256);
            let staged = stage(&store, &chunks, &original).await;
            let prepared = staged.prepare(&chunks, None).await.unwrap();
            store
                .freeze_prepared_attachment(&original.id, prepared)
                .await
                .unwrap();
            drop(store);
            for attempt in 0..attempts {
                let reopened = InksonOutboundStore::for_test_path(path.clone());
                let frozen = reopened
                    .attachment_object(&original.id)
                    .await
                    .unwrap()
                    .unwrap();
                let clients = crate::transport::EndpointClients::new(
                    crate::transport::TransportClient::new(
                        &url,
                        crate::transport::RequestContext::new("test-session"),
                    )
                    .unwrap(),
                );
                let result = clients
                    .blob()
                    .upload_attachment_object(&frozen, chunks.clone())
                    .await;
                if attempt + 1 == attempts {
                    result.unwrap();
                } else {
                    assert!(result.is_err());
                }
                expected.push(
                    garth::attachments::attachment_upload_idempotency_key(&original.id).unwrap(),
                );
            }
        }
        expected
    };
    let (actual, expected) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::join!(server, upload)
    })
    .await
    .unwrap();
    assert_eq!(actual, expected);
    assert_eq!(actual[0], actual[1]);
    assert_ne!(actual[0], actual[2]);
}

#[tokio::test]
async fn restart_and_unknown_upload_reuse_the_exact_frozen_object() {
    for suite in [
        arkret_sdk::DigestSuite::Sha256,
        arkret_sdk::DigestSuite::Blake3,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outbound.json");
        let store = InksonOutboundStore::for_test_path(path.clone());
        let chunks = crate::state::current_index::AttachmentChunkStore::for_test(
            dir.path().join("parts.db"),
        )
        .await
        .unwrap();
        let original = object(suite);
        let staged = stage(&store, &chunks, &original).await;
        drop(store);
        let store = InksonOutboundStore::for_test_path(path.clone());
        let restored = store
            .attachment_object(&original.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(restored, staged);
        let prepared = restored.prepare(&chunks, None).await.unwrap();
        store
            .freeze_prepared_attachment(&original.id, prepared.clone())
            .await
            .unwrap();
        let exact_bytes = chunks.read_part("ciphertext", 0).await.unwrap().to_vec();
        chunks.clear("input").await.unwrap();
        drop(store);
        let restarted = InksonOutboundStore::for_test_path(path);
        let exact = restarted
            .attachment_object(&original.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exact.prepared.as_ref(), Some(&prepared));
        assert_eq!(exact.prepare(&chunks, None).await.unwrap(), prepared);
        assert_eq!(
            &*chunks.read_part("ciphertext", 0).await.unwrap(),
            &exact_bytes
        );
        assert!(!exact.uploaded);
        restarted
            .mark_attachment_uploaded(&original.id)
            .await
            .unwrap();
        assert!(
            restarted
                .attachment_object(&original.id)
                .await
                .unwrap()
                .unwrap()
                .uploaded
        );
        let mut changed = staged;
        changed.filename = "different.txt".into();
        assert!(restarted.freeze_attachment(changed).await.is_err());
    }
}

#[tokio::test]
async fn corrupted_preparation_never_replaces_the_durable_intent() {
    let dir = tempfile::tempdir().unwrap();
    let store = InksonOutboundStore::for_test_path(dir.path().join("outbound.json"));
    let chunks =
        crate::state::current_index::AttachmentChunkStore::for_test(dir.path().join("parts.db"))
            .await
            .unwrap();
    let original = object(arkret_sdk::DigestSuite::Sha256);
    let staged = stage(&store, &chunks, &original).await;
    let mut tampered = staged.prepare(&chunks, None).await.unwrap();
    tampered.ciphertext_size += 1;
    assert!(
        store
            .freeze_prepared_attachment(&original.id, tampered)
            .await
            .is_err()
    );
    assert_eq!(
        store
            .attachment_object(&original.id)
            .await
            .unwrap()
            .unwrap(),
        staged
    );
    assert!(
        chunks
            .write_part("input", 0, b"different source")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn large_attachment_parts_are_read_on_demand_and_never_enter_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("outbound.json");
    let store = InksonOutboundStore::for_test_path(vault_path.clone());
    let chunks =
        crate::state::current_index::AttachmentChunkStore::for_test(dir.path().join("parts.db"))
            .await
            .unwrap();
    let mut object = object(arkret_sdk::DigestSuite::Sha256);
    let length = 20 * crate::attachments::SEGMENT_BYTES as usize + 17;
    object.input_size = length as u64;
    store.freeze_attachment(object.clone()).await.unwrap();
    let count = arkret_models_crypto::stream_segment_count(
        length as u64,
        crate::attachments::SEGMENT_BYTES,
    )
    .unwrap();
    let mut hasher = arkret_sdk::canonical::ContentHasher::new(object.digest_suite);
    for index in 0..count {
        let len = length
            .saturating_sub(index as usize * crate::attachments::SEGMENT_BYTES as usize)
            .min(crate::attachments::SEGMENT_BYTES as usize);
        let part = vec![index as u8; len];
        hasher.update(&part);
        chunks.write_part("input", index, &part).await.unwrap();
    }
    let object = store
        .freeze_attachment_input(&object.id, arkret_sdk::Hash::new(hasher.finish()).unwrap())
        .await
        .unwrap();
    let prepared = object.prepare(&chunks, None).await.unwrap();
    store
        .freeze_prepared_attachment(&object.id, prepared.clone())
        .await
        .unwrap();
    assert!(std::fs::metadata(&vault_path).unwrap().len() < 16_384);
    assert_eq!(prepared.part_count, count);
    for index in 0..count {
        assert!(
            chunks.read_part("ciphertext", index).await.unwrap().len()
                <= crate::attachments::SEGMENT_BYTES as usize
        );
    }
}
