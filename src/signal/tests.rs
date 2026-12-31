use super::*;

fn realm() -> arkret_sdk::RealmId {
    crate::test_support::realm_id("ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk")
}

fn actor() -> arkret_sdk::ActorId {
    crate::mls_api_helpers::local_account_actor_id("did:web:alice.example").unwrap()
}

/// The deleted plaintext rail put `typing` / `strand_id` / `track_name` on
/// the wire header. They are now AEAD plaintext, so the assertion moves to
/// the plaintext body and additionally pins that the body carries the
/// dedupe sequence a receiver needs.
#[test]
fn typing_body_is_ciphertext_content_not_header_metadata() {
    let payload = SignalPayload::Typing {
        target_ref: arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand {
            strand_id: arkret_sdk::StrandId::new(
                "ak:strand:Aa6k_ga4nHTT-mJwrlDP8oeaq3P1Wg9B6K8RtTXZyUY0".to_owned(),
            )
            .unwrap(),
        },
        typing: true,
    };
    let plaintext = payload
        .to_plaintext(&actor(), SignalSequence::new(7))
        .unwrap();
    let body: Value = serde_json::from_slice(&plaintext).unwrap();

    assert_eq!(body["kind"], "ak.typing");
    assert_eq!(
        body["target_ref"]["strand_id"],
        "ak:strand:Aa6k_ga4nHTT-mJwrlDP8oeaq3P1Wg9B6K8RtTXZyUY0"
    );
    // `track_name` is optional on the wire and an absent value resolves to
    // `discussion` on the receiver, so a sender that does not select a
    // track MUST NOT spell the default out.
    assert!(body.get("track_name").is_none());
    assert_eq!(body["typing"], true);
    assert_eq!(body["payload_sequence"], "7");
    // Typing is an ordinary session signal: the 30 second class ceiling.
    assert_eq!(payload.signal_class(), arkret_wire::SignalClass::Session);
    assert_eq!(payload.signal_class().max_ttl().as_secs(), 120);
}

#[test]
fn message_stream_uses_its_closed_profile_plaintext() {
    let frame = arkret_sdk::MessageStreamFrame::Keyframe(
        arkret_sdk::MessageStreamKeyframe::new(
            999,
            arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand {
                strand_id: arkret_sdk::StrandId::new(
                    "ak:strand:Aa6k_ga4nHTT-mJwrlDP8oeaq3P1Wg9B6K8RtTXZyUY0",
                )
                .unwrap(),
            },
            arkret_sdk::MessageId::new("ak:message:AdivMIiemZ8QCSxNhw_XxuE2l2aHRyO5pQ9NSob7hLEO")
                .unwrap(),
            0,
            arkret_sdk::MessageStreamId::new(
                "ak:message_stream:01964200-0000-7000-8000-000000000003",
            )
            .unwrap(),
            0,
            arkret_sdk::MessageStreamFormat::Markdown,
            "draft",
            false,
        )
        .unwrap(),
    );
    let body: Value = serde_json::from_slice(
        &SignalPayload::MessageStream(frame)
            .to_plaintext(&actor(), SignalSequence::new(8))
            .unwrap(),
    )
    .unwrap();

    assert_eq!(body["kind"], "ak.message.stream");
    assert_eq!(body["payload_sequence"], "8");
    assert!(body.get("actor_id").is_none());
    assert!(body.get("ttl_ms").is_none());
}

#[test]
fn presence_body_rejects_non_canonical_state_and_buckets_last_active_at() {
    let bad = SignalPayload::Presence {
        state: "invisible".to_owned(),
        status_message: None,
        last_active_at: None,
    };
    assert!(bad.to_plaintext(&actor(), SignalSequence::new(0)).is_err());

    let payload = SignalPayload::Presence {
        state: "online".to_owned(),
        status_message: Some("  hi  ".to_owned()),
        last_active_at: Some(
            "2026-05-19T12:34:56Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap(),
        ),
    };
    let body: Value = serde_json::from_slice(
        &payload
            .to_plaintext(&actor(), SignalSequence::new(1))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["state"], "online");
    assert_eq!(body["status_message"], "hi");
    // `<start>/<end>`, both RFC 3339 instants: the schema does not accept
    // an ISO 8601 duration on the right-hand side.
    assert_eq!(
        body["last_active_window"],
        "2026-05-19T12:00:00.000Z/2026-05-19T13:00:00.000Z"
    );
}

#[test]
fn read_receipt_body_carries_the_canonical_receipt_object() {
    let payload = SignalPayload::ReadReceipt {
        strand_id: arkret_sdk::StrandId::new(
            "ak:strand:Aa6k_ga4nHTT-mJwrlDP8oeaq3P1Wg9B6K8RtTXZyUY0".to_owned(),
        )
        .unwrap(),
        event_id: arkret_sdk::EventId::new("ak:event:AdivMIiemZ8QCSxNhw_XxuE2l2aHRyO5pQ9NSob7hLEO")
            .unwrap(),
    };
    let body: Value = serde_json::from_slice(
        &payload
            .to_plaintext(&actor(), SignalSequence::new(2))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["kind"], "ak.receipt.read");
    assert_eq!(body["payload_sequence"], "2");
    // The durable-object leftovers are gone: the receipt is a Signal
    // plaintext, so it restates neither the Realm nor the send time, and
    // has no `receipt_kind` / `schema` / `created_at`.
    for retired in ["receipt_kind", "schema", "realm_id", "created_at", "ttl_ms"] {
        assert!(
            body.get(retired).is_none(),
            "read receipt plaintext must not carry '{retired}': {body}"
        );
    }
    // `ReadReceiptScope` single-sources its target through `object_ref`.
    assert_eq!(body["read_scope"]["kind"], "strand");
    assert_eq!(
        body["read_scope"]["object_ref"],
        "ak:strand:Aa6k_ga4nHTT-mJwrlDP8oeaq3P1Wg9B6K8RtTXZyUY0"
    );
    assert_eq!(body["read_scope"]["track_name"], "discussion");
}

#[test]
fn call_signal_type_drives_the_class_ceiling() {
    let call_id =
        arkret_sdk::CallId::new("ak:call:AV2POYJXMfLYPg5u4jsNfpIyQjrEWx4_pWcsA9U7yXJQ").unwrap();
    let invite = SignalPayload::CallSignal {
        call_id: call_id.clone(),
        sequence: 4,
        signal: arkret_sdk::CallSignalData::Invite(arkret_sdk::CallInviteSignalData {
            lifetime_ms: 60_000,

            media: arkret_sdk::CallMediaSelection {
                audio: true,
                video: true,
                screen: Some(false),
            },
        }),
    };
    assert_eq!(invite.signal_class(), arkret_wire::SignalClass::Setup);
    assert_eq!(invite.signal_class().max_ttl().as_secs(), 120);

    let moderation = SignalPayload::CallSignal {
        call_id: call_id.clone(),
        sequence: 5,
        signal: arkret_sdk::CallSignalData::Moderation(arkret_sdk::CallModerationSignalData {
            action: arkret_sdk::CallModerationAction::EndForAll,
            target_actor_id: None,
            target_endpoint: None,
            reason: None,
        }),
    };
    assert_eq!(
        moderation.signal_class(),
        arkret_wire::SignalClass::Moderation
    );
    assert_eq!(moderation.signal_class().max_ttl().as_secs(), 60);

    let moderator_mute = SignalPayload::CallSignal {
        call_id: call_id.clone(),
        sequence: 6,
        signal: arkret_sdk::CallSignalData::MuteState(arkret_sdk::CallMuteStateSignalData {
            audio_muted: true,
            video_muted: false,
            changed_by: arkret_sdk::MuteChangedBy::Moderator,
            target_actor_id: Some(
                crate::mls_api_helpers::local_account_actor_id("did:web:target.example").unwrap(),
            ),
            target_endpoint: Some(arkret_wire::EndpointId::Device {
                device_id: arkret_sdk::DeviceId::new(
                    "ak:device:01904100-0000-7000-8000-000000000099",
                )
                .unwrap(),
            }),
        }),
    };
    assert_eq!(
        moderator_mute.signal_class(),
        arkret_wire::SignalClass::Moderation
    );

    let candidate = SignalPayload::CallSignal {
        call_id,
        sequence: 6,
        signal: arkret_sdk::CallSignalData::Candidate(arkret_sdk::CallCandidateSignalData {
            candidates: vec![arkret_sdk::IceCandidate {
                candidate: "candidate:1".to_owned(),
                sdp_mid: Some("0".to_owned()),
                sdp_m_line_index: Some(0),
            }],
        }),
    };
    assert_eq!(candidate.signal_class(), arkret_wire::SignalClass::Session);
    let body: Value = serde_json::from_slice(
        &candidate
            .to_plaintext(&actor(), SignalSequence::new(1024))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["payload_sequence"], "1024");
    assert_eq!(
        body["sequence"], "6",
        "per-call sequence is an independent axis"
    );
}

/// Restates the deleted `presence_proof_round_trips_through_ephemeral_sdk_verifier`
/// test. The plaintext ephemeral binding context is gone; the v1 transcript
/// is `ak.signal_proof.v1` over `envelope_digest` plus the sender binding,
/// with the proof timestamp sourced from the header `sent_at`.
///
/// The ciphertext here is opaque filler: this asserts the proof transcript,
/// which commits to the immutable header and ciphertext without opening it.
#[test]
fn signal_proof_binds_the_header_and_verifies_under_the_device_key() {
    use std::sync::Arc;

    use arkret_sdk::signatures::PublicKeyMaterial;
    use ed25519_dalek::SigningKey;

    use crate::event_signer::{ActiveSignerTestGuard, build_ed25519_device_signer};

    let seed = [15u8; 32];
    let actor_did = "did:web:alice.example";
    let device_id = "ak:device:01904100-0000-7000-8000-a11ce0000001";
    let signer = Arc::new(build_ed25519_device_signer(seed, actor_did, device_id));
    let _guard = ActiveSignerTestGuard::replace(Some(signer));

    let header = SignalHeader::new(
        arkret_sdk::ScopeRef::Realm { realm_id: realm() },
        actor(),
        arkret_sdk::DeviceId::new(device_id).unwrap(),
        arkret_sdk::StreamCommitId::from_digest([0xab; 32]),
        arkret_wire::SignalClass::Session,
        crate::clock::now_utc(),
    );
    let encrypted = arkret_wire::SignalEncryptedPayload {
        scheme: arkret_wire::signal::SIGNAL_AEAD_SCHEME.to_owned(),
        key_ref: arkret_wire::SignalKeyRef {
            group_state_ref: "ak:event:AZVgkcivLIz2PjwUcjuT5bTb6295nnowDbSQak0QfNCa".to_owned(),
        },
        purpose: arkret_wire::signal::SIGNAL_AEAD_PURPOSE.to_owned(),
        aead_profile: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned(),
        epoch: 4,
        nonce: "AAAAAAAAAAAAAAAA".to_owned(),
        ciphertext: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
    };

    let envelope = seal_signal_envelope(header, encrypted).unwrap();
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    assert!(arkret_sdk::signatures::verify_ed25519_signal_proof(&envelope, &public_key).is_ok());

    // Rewriting any immutable header member invalidates the producer proof;
    // a real receiver also reconstructs AAD and rejects the AEAD tag.
    let mut tampered = envelope.clone();
    tampered.signal_class = arkret_wire::SignalClass::Setup;
    assert!(arkret_sdk::signatures::verify_ed25519_signal_proof(&tampered, &public_key).is_err());
}

#[test]
fn presence_status_message_over_the_wire_limit_fails_closed() {
    let payload = SignalPayload::Presence {
        state: "dnd".to_owned(),
        status_message: Some("字".repeat(257)),
        last_active_at: None,
    };
    assert!(
        payload
            .to_plaintext(&actor(), SignalSequence::new(0))
            .is_err()
    );
}

#[test]
fn header_ttl_follows_the_class_ceiling() {
    let sent_at = crate::clock::now_utc();
    for (class, seconds) in [
        (arkret_wire::SignalClass::Setup, 120),
        (arkret_wire::SignalClass::Moderation, 60),
        (arkret_wire::SignalClass::Session, 120),
    ] {
        let header = SignalHeader::new(
            arkret_sdk::ScopeRef::Realm { realm_id: realm() },
            actor(),
            arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-a11ce0000001").unwrap(),
            arkret_sdk::StreamCommitId::from_digest([0xab; 32]),
            class,
            sent_at,
        );
        assert_eq!(
            (header.expires_at - header.sent_at).as_secs(),
            seconds,
            "{class:?} TTL"
        );
    }
}

#[test]
fn sequence_domain_preserves_the_complete_sender_actor() {
    let first = actor();
    let mut second = first.as_account_id().unwrap().clone();
    second.station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    let second = arkret_sdk::ActorId::account(second);
    let device =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    let scope = arkret_sdk::ScopeRef::Realm { realm_id: realm() };
    assert_ne!(
        signal_sequence_domain(&first, &device, &scope).unwrap(),
        signal_sequence_domain(&second, &device, &scope).unwrap(),
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sequence_store_rejects_anonymous_other_accounts_and_pending_login() {
    let path = std::env::temp_dir().join(format!(
        "inkson-signal-account-{}-{}.json",
        std::process::id(),
        crate::operation::uuid_v7(),
    ));
    let mut store = crate::state::LocalStateStore::with_path(path);
    assert!(store.signal_sequence_store_context(&actor()).is_err());
    store.switch_test_account("did:web:signal-account.example");
    let authority = store.active_authority().unwrap();
    let sender = arkret_sdk::ActorId::account(authority.clone());
    let context = store.signal_sequence_store_context(&sender).unwrap();
    assert_eq!(
        context.namespace,
        crate::identity::active_account::authority_namespace(&authority).unwrap()
    );
    assert!(context.path.to_string_lossy().contains(&context.namespace));
    let mut other = authority;
    other.station_id = arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    assert!(
        store
            .signal_sequence_store_context(&arkret_sdk::ActorId::account(other))
            .is_err()
    );
    let shared = std::sync::Arc::new(std::sync::Mutex::new(store));
    let read = shared.clone();
    let write = shared.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |callback| callback(&read.lock().unwrap()),
        move |callback| callback(&mut write.lock().unwrap()),
    );
    let device =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    let scope = arkret_sdk::ScopeRef::Realm { realm_id: realm() };
    assert_eq!(
        next_signal_sequence(&handle, &sender, &device, &scope)
            .await
            .unwrap(),
        SignalSequence::new(1),
    );
    shared.lock().unwrap().begin_pending_login(&device, None);
    assert!(
        next_signal_sequence(&handle, &sender, &device, &scope)
            .await
            .is_err()
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn independent_signal_writers_never_reuse_a_lower_block_tail() {
    let path = std::env::temp_dir().join(format!(
        "inkson-signal-writers-{}.json",
        crate::operation::uuid_v7(),
    ));
    let store = crate::state::SignalSequenceStoreContext {
        namespace: "shared-writers".to_owned(),
        path: path.clone(),
    };
    let sender = actor();
    let device =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    let scope = arkret_sdk::ScopeRef::Realm { realm_id: realm() };
    let a = SignalCounters::default();
    let b = SignalCounters::default();
    let restarted = SignalCounters::default();
    for (writer, expected) in [(&a, 1), (&b, 2), (&a, 3), (&restarted, 4), (&b, 5)] {
        assert_eq!(
            writer
                .sequence(&store, &sender, &device, &scope)
                .await
                .unwrap(),
            SignalSequence::new(expected)
        );
    }
    std::fs::remove_file(path).unwrap();
    assert!(a.sequence(&store, &sender, &device, &scope).await.is_err());
    std::fs::remove_file(store.path).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn durable_sequence_reservations_survive_restart_and_allow_crash_gaps() {
    let dir = std::env::temp_dir().join(format!(
        "inkson-signal-sequence-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("high-water.json");

    // Simulate a process that reserves a block and crashes without using
    // its tail. The reopened allocator must skip that tail permanently.
    assert_eq!(
        reserve_signal_sequence_block_in_file(&path, "device-a/scope-a", 256).unwrap(),
        1
    );
    assert_eq!(
        reserve_signal_sequence_block_in_file(&path, "device-a/scope-a", 256).unwrap(),
        257
    );
    // A different scope owns an independent high-water domain.
    assert_eq!(
        reserve_signal_sequence_block_in_file(&path, "device-a/scope-b", 256).unwrap(),
        1
    );

    // An interrupted append cannot erase earlier committed records. Its
    // incomplete tail makes the allocator fail closed instead of guessing
    // a lower high-water and reusing a sequence.
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(br#"{"version":1"#)
        .unwrap();
    let error = reserve_signal_sequence_block_in_file(&path, "device-a/scope-a", 256).unwrap_err();
    assert!(error.to_string().contains("incomplete tail"));

    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(path.with_added_extension("lock")).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_process_style_reservations_never_overlap() {
    let dir = std::env::temp_dir().join(format!(
        "inkson-signal-sequence-concurrent-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("high-water.json");
    let mut threads = Vec::new();
    for _ in 0..8 {
        let path = path.clone();
        threads.push(std::thread::spawn(move || {
            reserve_signal_sequence_block_in_file(&path, "shared-domain", 32).unwrap()
        }));
    }
    let mut starts: Vec<u64> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    starts.sort_unstable();
    assert_eq!(starts, vec![1, 33, 65, 97, 129, 161, 193, 225]);

    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(path.with_added_extension("lock")).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}
