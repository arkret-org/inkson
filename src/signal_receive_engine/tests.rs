#[cfg(not(target_arch = "wasm32"))]
mod read_receipts;

use serde_json::json;

use super::*;

#[test]
fn healthy_signal_windows_do_not_accumulate_failure_backoff() {
    let drain = Ok(SignalStreamStopReason::ReconnectAfter {
        reconnect_after_ms: Some(250),
    });
    let mut backoff = RetrySchedule::new(Duration::from_secs(1), Duration::from_secs(60));
    for _ in 0..12 {
        assert_eq!(
            signal_receive_restart_delay(&drain, true, &mut backoff),
            Duration::from_secs(1)
        );
    }
    for seconds in [2, 4, 8] {
        assert_eq!(
            signal_receive_restart_delay(&drain, false, &mut backoff),
            Duration::from_secs(seconds)
        );
    }
    let failure = Err(garth::Error::Http("fixture disconnect".into()));
    assert_eq!(
        signal_receive_restart_delay(&failure, false, &mut backoff),
        Duration::from_secs(16)
    );
    assert_eq!(
        signal_receive_restart_delay(&drain, true, &mut backoff),
        Duration::from_secs(1)
    );
    let server_hint = Ok(SignalStreamStopReason::ReconnectAfter {
        reconnect_after_ms: Some(5_000),
    });
    assert_eq!(
        signal_receive_restart_delay(&server_hint, true, &mut backoff),
        Duration::from_secs(5)
    );
}

fn at(seconds: i64) -> arkret_canonical::Timestamp {
    arkret_canonical::Timestamp::from_parts(1_800_000_000 + seconds, 0).unwrap()
}

#[test]
fn restarted_projection_expires_without_a_transport_heartbeat() {
    use std::sync::Arc;

    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(crate::LocalStateStore::with_path(
        directory.path().join("presence-clock.json"),
    )));
    let expired = json!({"kind": "ak.presence", "state": "online", "expires_at": at(30)});
    let live = json!({"kind": "ak.presence", "state": "idle", "expires_at": at(45)});
    store
        .lock()
        .unwrap()
        .save_presence_projection(&[expired.clone(), live.clone()]);
    let read = store.clone();
    let write = store.clone();
    let sink = InksonSignalSink {
        call_account: None,
        call_http: None,
        state_store: crate::runtime::input::StateStoreHandle::new(
            move |consume| consume(&read.lock().unwrap()),
            move |consume| consume(&mut write.lock().unwrap()),
        ),
        products: SignalProductRouter::default(),
        live: Mutex::new(Default::default()),
    };
    sink.expire_live_bodies(at(29));
    assert_eq!(
        store.lock().unwrap().load().presence_projection,
        [expired, live.clone()]
    );
    sink.expire_live_bodies(at(30));
    assert_eq!(store.lock().unwrap().load().presence_projection, [live]);
    sink.expire_live_bodies(at(45));
    assert!(store.lock().unwrap().load().presence_projection.is_empty());
}

fn plaintext_of(kind: &str, body: Value) -> AdmittedSignal {
    let Value::Object(mut body) = body else {
        unreachable!("test body must be an object");
    };
    // The registered closed profile the receiver dispatches on. The tests
    // below assert how each route reshapes the typed profile, so admission
    // parses the same object rather than keeping a parallel raw body.
    body.entry("payload_sequence").or_insert(json!("7"));
    if kind == arkret_sdk::SignalPlaintextKind::Presence.as_str() {
        body.entry("actor_id").or_insert(json!({
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:principal.example"
            }
        }));
        body.entry("ttl_ms").or_insert(json!(30_000));
    } else if kind == arkret_sdk::SignalPlaintextKind::Typing.as_str() {
        body.entry("ttl_ms").or_insert(json!(30_000));
    }
    let payload_bytes = arkret_sdk::canonical::canonical_json_bytes(&Value::Object(body))
        .expect("test plaintext is canonicalizable");
    let payload = garth::open_signal_plaintext(&payload_bytes)
        .expect("test plaintext matches its registered closed profile");
    assert_eq!(payload.kind().as_str(), kind);
    AdmittedSignal {
        sent_at: at(0),
        call_invitation: None,
        signer_verification_method: arkret_sdk::DidUrl::new("did:web:alice.example#device-1")
            .unwrap(),
        product_authority: None,
        authority_commit_id: arkret_sdk::StreamCommitId::from_digest([41; 32]),

        expires_at: at(30),
        domain: arkret_sdk::SignalSequenceDomain {
            sender_actor_id: arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            )),
            endpoint: arkret_sdk::SignalSequenceEndpoint::AccountDevice {
                device_id: arkret_sdk::DeviceId::new(
                    "ak:device:01904100-0000-7000-8000-000000000002",
                )
                .unwrap(),
            },
            scope_ref: arkret_sdk::ScopeRef::Realm {
                realm_id: arkret_sdk::RealmId::new(
                    "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                )
                .unwrap(),
            },
        },
        payload,
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn blocklist_call_current_await_cannot_survive_account_reset_or_generation_change() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = crate::LocalStateStore::with_path(directory.path().join("call-attempt.json"));
    store
        .promote_accepted_context_for_test(&arkret_sdk::Did::new("did:web:alice.example").unwrap());
    let authority = store.active_authority().unwrap();
    store.set_current_generation(7);
    assert!(call_current_attempt_matches(&store, &authority, 7));
    store.set_current_generation(8);
    assert!(!call_current_attempt_matches(&store, &authority, 7));
    store.set_current_generation(7);
    store.set_current_reset_required(true);
    assert!(!call_current_attempt_matches(&store, &authority, 7));
    store.set_current_reset_required(false);
    assert!(call_current_attempt_matches(&store, &authority, 7));
    store.promote_accepted_context_for_test(&arkret_sdk::Did::new("did:web:bob.example").unwrap());
    store.set_current_generation(7);
    assert!(!call_current_attempt_matches(&store, &authority, 7));
}

#[test]
fn decrypted_strand_target_requires_exact_realm() {
    let id = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [31; 32],
    ));
    let signal = plaintext_of(
        "ak.typing",
        json!({"kind":"ak.typing", "target_ref":{"kind":"strand","strand_id":id}, "typing":true}),
    );
    assert_eq!(
        plaintext_strand_target(&signal).unwrap().as_ref(),
        Some(&id)
    );
    let realm = signal.scope_ref().require_realm_id().unwrap().clone();
    let strand =
        arkret_sdk::Strand::discussion(id, realm.clone(), "Target", signal.actor_id().clone());
    assert!(strand_scope_matches(&strand, signal.scope_ref()));
    let other =
        arkret_sdk::RealmId::new("ak:realm:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD").unwrap();
    assert!(!strand_scope_matches(
        &strand,
        &arkret_sdk::ScopeRef::Realm { realm_id: other }
    ));
}

fn authorize_typing(signal: &mut AdmittedSignal) {
    let head = arkret_sdk::CommitStreamHead {
        stream_ref: arkret_sdk::StreamRef::from_scope(signal.scope_ref(), None).unwrap(),
        commit_id: signal.authority_commit_id.clone(),
        stream_position: 1,
    };
    let grant: arkret_models_kernel::governance::grant_constraint::CapabilityGrant = serde_json::from_value(serde_json::json!({
        "id":arkret_sdk::GrantId::from_event_id(&arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256,[72;32])),
        "schema":"ak.schema.capability.v1", "realm_id":signal.scope_ref().realm_id(),
        "issuer_actor_id":signal.actor_id(), "subject":signal.actor_id(),
        "actions":[arkret_sdk::CapabilityActionId::TYPING_BROADCAST],
        "resources":[{"kind":"realm", "realm_id":signal.scope_ref().realm_id()}],
        "issuer_authority_refs":[{"kind":"realm_root", "realm_id":signal.scope_ref().realm_id(), "authority_event_id":arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256,[73;32]), "authority_generation":"0"}],
        "authority_root_ref":{"kind":"realm_root", "realm_id":signal.scope_ref().realm_id(), "authority_event_id":arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256,[73;32]), "authority_generation":"0"},
        "authority_depth":1, "status":"active", "issued_at":"2026-01-01T00:00:00.000Z"
    })).unwrap();
    signal.product_authority = Some(Box::new(
        arkret_models_collaboration::SignalProductAuthority::Realm(Box::new(
            arkret_models_collaboration::RealmSignalProductAuthority {
                current_matches_historical: None,

                current_realm_head: head.clone(),
                grants: vec![grant.clone()],
                current_grants: Some(vec![grant]),
                historical_product_policies: vec![],
                current_product_policies: Some(vec![]),
                owner_actions: vec![],
                profile_actions: vec![],
                agent: None,
                applet: None,
            },
        )),
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn typing_authority_revocation_and_restart_clear_old_indicators_without_a_frame() {
    use std::sync::Arc;
    let directory = tempfile::tempdir().unwrap();
    let mut local = crate::LocalStateStore::with_path(directory.path().join("typing-revoke.json"));
    local.promote_accepted_context_for_test(&"did:web:bob.example".parse().unwrap());
    let recipient = arkret_sdk::ActorId::account(local.active_authority().unwrap());
    let index = crate::state::CurrentIndex::open(
        &local.active_authority().unwrap(),
        0,
        local.current_index_location(),
    )
    .await
    .unwrap();
    let store = Arc::new(Mutex::new(local));
    let read = store.clone();
    let write = store.clone();
    let sink = InksonSignalSink {
        call_account: None,
        call_http: None,
        state_store: crate::runtime::input::StateStoreHandle::new(
            move |consume| consume(&read.lock().unwrap()),
            move |consume| consume(&mut write.lock().unwrap()),
        ),
        products: SignalProductRouter::default(),
        live: Mutex::new(Default::default()),
    };
    let strand = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [71; 32],
    ));
    let mut signal = plaintext_of(
        "ak.typing",
        json!({"kind":"ak.typing","target_ref":{"kind":"strand","strand_id":strand},"typing":true}),
    );
    signal.expires_at = crate::clock::now_utc() + jiff::SignedDuration::from_secs(5);
    assert!(!sink.apply_live_body(&signal).unwrap());
    assert!(store.lock().unwrap().load().presence_projection.is_empty());
    authorize_typing(&mut signal);
    let realm = signal.scope_ref().require_realm_id().unwrap().clone();
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let arkret_models_collaboration::SignalProductAuthority::Realm(material) =
        signal.product_authority.as_deref().unwrap()
    else {
        unreachable!()
    };
    let head = material.current_realm_head.clone();
    let row = |selector, value| arkret_sdk::CurrentState::Value {
        selector,
        revision: arkret_sdk::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: 1,
        },
        value,
    };
    let rows = vec![
        row(
            arkret_sdk::CurrentSelector::MemberState {
                actor_id: signal.actor_id().clone(),
            },
            json!({"membership":"join"}),
        ),
        row(
            arkret_sdk::CurrentSelector::MemberState {
                actor_id: recipient,
            },
            json!({"membership":"join"}),
        ),
        row(
            arkret_sdk::CurrentSelector::Strand {
                strand_id: strand.clone(),
            },
            serde_json::to_value(arkret_sdk::Strand::discussion(
                strand.clone(),
                realm.clone(),
                "Target",
                signal.actor_id().clone(),
            ))
            .unwrap(),
        ),
    ];
    let frame = |position, entries: Vec<arkret_sdk::CurrentState>| {
        let head = arkret_sdk::CommitStreamHead {
            stream_ref: stream.clone(),
            commit_id: if position == 1 {
                head.commit_id.clone()
            } else {
                arkret_sdk::StreamCommitId::from_digest([79; 32])
            },
            stream_position: position,
        };
        serde_json::from_value::<arkret_sdk::sync::AccountSubscribeFrame>(json!({
            "kind":"delta", "cursor":if position == 1 {"ak:cursor:YQ"} else {"ak:cursor:Yg"}, "realms_page": {realm.to_string(): {
                "current":{"realm_id":realm,"governance_generation":"1","stream_heads":[head],"entries":entries.iter().map(|entry| entry.compact_for_realm(&realm).unwrap()).collect::<Vec<_>>()},
                "baseline":{"snapshot_cursor":if position == 1 {"ak:cursor:Yg"} else {"ak:cursor:Yw"}, "cut_revision":position,
                    "coverage":{"realm_id":realm,"stream_heads":[head],"complete_for_authorized_streams":true},"complete":true}
            }}
        })).unwrap()
    };
    let stage = index.stage_frame(0, &frame(1, rows)).await.unwrap();
    store
        .lock()
        .unwrap()
        .commit_current_stage_for_test(stage)
        .unwrap();
    store.lock().unwrap().set_current_generation(1);
    assert!(sink.strand_target_at_verified_cut(&signal).await.unwrap());
    assert!(sink.apply_live_body(&signal).unwrap());
    sink.refresh_typing(crate::clock::now_utc()).await;
    assert_eq!(sink.live.lock().unwrap().len(), 1);
    let cached = store.lock().unwrap().load().presence_projection;
    let mut revoked = signal.clone();
    let arkret_models_collaboration::SignalProductAuthority::Realm(material) =
        revoked.product_authority.as_deref_mut().unwrap()
    else {
        unreachable!()
    };
    material.current_grants.as_mut().unwrap().clear();
    assert!(!sink.apply_live_body(&revoked).unwrap());
    // An accepted governance advance invalidates the retained authority cut.
    // No new Typing frame is delivered and the original TTL is still live.
    let stage = index.stage_frame(1, &frame(2, vec![])).await.unwrap();
    store
        .lock()
        .unwrap()
        .commit_current_stage_for_test(stage)
        .unwrap();
    store.lock().unwrap().set_current_generation(2);
    assert!(signal.expires_at > crate::clock::now_utc());
    sink.refresh_typing(crate::clock::now_utc()).await;
    assert!(sink.live.lock().unwrap().is_empty());
    assert!(store.lock().unwrap().load().presence_projection.is_empty());
    store.lock().unwrap().save_presence_projection(&cached);
    sink.expire_live_bodies(crate::clock::now_utc());
    assert!(store.lock().unwrap().load().presence_projection.is_empty());
    // Ending the receiver session also removes its still-live indicators.
    assert!(sink.apply_live_body(&signal).unwrap());
    {
        let _guard = TypingSessionGuard(&sink);
    }
    assert!(sink.live.lock().unwrap().is_empty());
    assert!(store.lock().unwrap().load().presence_projection.is_empty());
}

#[test]
fn typing_blocklist_uses_accepted_device_method_domain_and_verified_handle_only() {
    use arkret_models_collaboration::objects::productivity::{
        AccountBlocklistEntry, AccountBlocklistMode, AccountBlocklistSurface,
    };
    let strand = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [71; 32],
    ));
    let signal = plaintext_of(
        "ak.typing",
        json!({"kind":"ak.typing","target_ref":{"kind":"strand","strand_id":strand},"typing":true}),
    );
    let now = crate::clock::now_utc();
    let device = match signal.sender_endpoint() {
        arkret_sdk::SignalSequenceEndpoint::AccountDevice { device_id } => device_id,
        _ => unreachable!(),
    };
    for target in [
        json!({"kind":"actor","actor_id":signal.actor_id()}),
        json!({"kind":"device","object_ref":device}),
        json!({"kind":"device","value":signal.signer_verification_method}),
        json!({"kind":"domain","value":"alice.example"}),
        json!({"kind":"domain","value":"verified.example"}),
        json!({"kind":"handle","value":"alice:verified.example"}),
    ] {
        let mut entry: AccountBlocklistEntry = serde_json::from_value(json!({
            "target":target,"block_action_kind":"hide","applies_to":["messages"],
            "created_at":"2026-01-01T00:00:00.000Z"}))
        .unwrap();
        let handle = arkret_sdk::Handle::parse("alice:verified.example").unwrap();
        assert!(crate::account_data::hides_typing(
            std::slice::from_ref(&entry),
            &signal,
            std::slice::from_ref(&handle),
            now
        ));
        if target.get("kind") == Some(&json!("handle"))
            || target.get("value") == Some(&json!("verified.example"))
        {
            assert!(!crate::account_data::hides_typing(
                std::slice::from_ref(&entry),
                &signal,
                &[],
                now
            ));
        }
        entry.mode = AccountBlocklistMode::Mute;
        assert!(!crate::account_data::hides_typing(
            std::slice::from_ref(&entry),
            &signal,
            std::slice::from_ref(&handle),
            now
        ));
        entry.mode = AccountBlocklistMode::Block;
        entry.applies_to = vec![AccountBlocklistSurface::Calls];
        assert!(!crate::account_data::hides_typing(
            std::slice::from_ref(&entry),
            &signal,
            std::slice::from_ref(&handle),
            now
        ));
        entry.applies_to = vec![AccountBlocklistSurface::Messages];
        entry.expires_at = Some(now);
        assert!(!crate::account_data::hides_typing(
            &[entry],
            &signal,
            std::slice::from_ref(&handle),
            now
        ));
    }
    for target in [
        json!({"kind":"domain","value":"example"}),
        json!({"kind":"domain","value":"principal.example"}),
        json!({"kind":"keyword","value":"typing"}),
        json!({"kind":"device","value":"did:web:alice.example#other"}),
    ] {
        let entry = serde_json::from_value(json!({"target":target,"block_action_kind":"block","applies_to":["messages"],"created_at":"2026-01-01T00:00:00.000Z"})).unwrap();
        assert!(!crate::account_data::hides_typing(
            &[entry],
            &signal,
            &[],
            now
        ));
    }
    let handles = [
        arkret_sdk::Handle::parse("primary:first.example").unwrap(),
        arkret_sdk::Handle::parse("secondary:second.example").unwrap(),
    ];
    let entry: AccountBlocklistEntry = serde_json::from_value(json!({"target":{"kind":"handle","value":"secondary:second.example"},"block_action_kind":"hide","applies_to":["messages"],"created_at":"2026-01-01T00:00:00.000Z"})).unwrap();
    assert!(crate::account_data::hides_typing(
        &[entry],
        &signal,
        &handles,
        now
    ));
    let entry: AccountBlocklistEntry = serde_json::from_value(json!({"target":{"kind":"domain","value":"alice.example"},"block_action_kind":"hide","applies_to":["dm"],"created_at":"2026-01-01T00:00:00.000Z"})).unwrap();
    assert!(!crate::account_data::hides_typing(
        std::slice::from_ref(&entry),
        &signal,
        &[],
        now
    ));
    let mut direct = signal.clone();
    authorize_typing(&mut direct);
    let arkret_models_collaboration::SignalProductAuthority::Realm(material) =
        direct.product_authority.as_deref_mut().unwrap()
    else {
        unreachable!()
    };
    material.profile_actions = vec![arkret_sdk::CapabilityActionId::TYPING_BROADCAST.into()];
    assert!(crate::account_data::hides_typing(
        &[entry],
        &direct,
        &[],
        now
    ));
    let mut webvh = signal.clone();
    webvh.signer_verification_method =
        arkret_sdk::DidUrl::new("did:webvh:z6mkfixture:alice.example#device-1").unwrap();
    let entry = serde_json::from_value(json!({"target":{"kind":"domain","value":"alice.example"},"block_action_kind":"block","applies_to":["messages"],"created_at":"2026-01-01T00:00:00.000Z"})).unwrap();
    assert!(!crate::account_data::hides_typing(
        &[entry],
        &webvh,
        &[],
        now
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn typing_product_observes_exact_private_blocklist_and_clears_retained_bodies() {
    use std::sync::Arc;
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(crate::LocalStateStore::with_path(
        directory.path().join("typing-block.json"),
    )));
    store
        .lock()
        .unwrap()
        .promote_accepted_context_for_test(&arkret_sdk::Did::new("did:web:bob.example").unwrap());
    let read = store.clone();
    let write = store.clone();
    let sink = InksonSignalSink {
        call_account: None,
        call_http: None,
        state_store: crate::runtime::input::StateStoreHandle::new(
            move |consume| consume(&read.lock().unwrap()),
            move |consume| consume(&mut write.lock().unwrap()),
        ),
        products: SignalProductRouter::default(),
        live: Mutex::new(Default::default()),
    };
    let id = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [31; 32],
    ));
    let mut signal = plaintext_of(
        "ak.typing",
        json!({"kind":"ak.typing", "target_ref":{"kind":"strand","strand_id":id}, "typing":true}),
    );
    signal.expires_at = crate::clock::now_utc() + jiff::SignedDuration::from_secs(30);
    authorize_typing(&mut signal);
    assert!(sink.apply_live_body(&signal).unwrap());
    let entry = crate::account_data::new_blocklist_entry(
        crate::account_data::BlocklistUiTargetKind::Actor,
        &signal.actor_id().to_string(),
        None,
        vec![arkret_models_collaboration::objects::productivity::AccountBlocklistSurface::Messages],
        None,
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    store.lock().unwrap().set_client_blocklist(1, vec![entry]);
    assert!(!sink.apply_live_body(&signal).unwrap());
    sink.expire_live_bodies(crate::clock::now_utc());
    assert!(sink.live.lock().unwrap().is_empty());
    assert!(store.lock().unwrap().load().presence_projection.is_empty());
    if let arkret_sdk::ActorId::Account { account_id } = &mut signal.domain.sender_actor_id {
        account_id.station_id =
            arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    }
    authorize_typing(&mut signal);
    assert!(sink.apply_live_body(&signal).unwrap());
    sink.expire_live_bodies(crate::clock::now_utc());
    assert_eq!(sink.live.lock().unwrap().len(), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn decrypted_typing_without_verified_current_produces_no_live_body() {
    use std::sync::Arc;
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(crate::LocalStateStore::with_path(
        directory.path().join("typing-target.json"),
    )));
    let read = store.clone();
    let write = store.clone();
    let sink = InksonSignalSink {
        call_account: None,
        call_http: None,
        state_store: crate::runtime::input::StateStoreHandle::new(
            move |consume| consume(&read.lock().unwrap()),
            move |consume| consume(&mut write.lock().unwrap()),
        ),
        products: SignalProductRouter::default(),
        live: Mutex::new(Default::default()),
    };
    let id = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [31; 32],
    ));
    let signal = plaintext_of(
        "ak.typing",
        json!({"kind":"ak.typing", "target_ref":{"kind":"strand","strand_id":id}, "typing":true}),
    );
    // Accepted fixture isolates product containment; it claims no transport/MLS proof.
    sink.handle(SignalReceiveOutcome::Accepted {
        sent_at: signal.sent_at,
        call_invitation: None,
        domain: Box::new(signal.domain),
        authority_commit_id: signal.authority_commit_id,

        signer_verification_method: signal.signer_verification_method,
        product_authority: signal.product_authority,
        plaintext: Box::new(signal.payload),
        effective_expires_at: crate::clock::now_utc() + jiff::SignedDuration::from_secs(5),
    })
    .await
    .unwrap();
    assert!(sink.live.lock().unwrap().is_empty());
    assert!(store.lock().unwrap().load().presence_projection.is_empty());
}

// These are product-layer regression checks. The already-admitted profile
// fixture does not claim transport, producer proof or accepted CallCreate.
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn blocklist_call_invite_product_tracks_private_revision_and_exact_actor() {
    use std::sync::Arc;
    async fn private_invite_allowance(
        state_store: crate::runtime::input::StateStoreHandle,
        outcome: SignalReceiveOutcome,
    ) -> anyhow::Result<usize> {
        use std::cell::Cell;
        use std::rc::Rc;
        struct Calls(Cell<usize>);
        impl SignalProductSink for Calls {
            fn call_signal<'a>(
                &'a self,
                _: &'a AdmittedSignal,
                _: Value,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
                self.0.set(self.0.get() + 1);
                Box::pin(async {})
            }
            fn message_stream<'a>(
                &'a self,
                _: &'a AdmittedSignal,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
                Box::pin(async {})
            }
            fn read_receipt(&self, _: &AdmittedSignal, _: &arkret_sdk::ReadReceiptPolicy) {}
            fn advance_clock(&self, _: Timestamp) {}
        }
        let calls = Rc::new(Calls(Cell::new(0)));
        let products = SignalProductRouter::default();
        products.install(calls.clone());
        let sink = InksonSignalSink {
            call_account: None,
            call_http: None,
            state_store,
            products,
            live: Mutex::new(Default::default()),
        };
        let SignalReceiveOutcome::Accepted {
            sent_at,
            domain,
            plaintext,
            effective_expires_at,
            authority_commit_id,

            product_authority,
            call_invitation,
            signer_verification_method,
        } = outcome
        else {
            return Ok(0);
        };
        let signal = AdmittedSignal {
            sent_at,
            domain: *domain,
            authority_commit_id,

            product_authority,
            call_invitation,
            signer_verification_method,
            payload: *plaintext,
            expires_at: effective_expires_at,
        };
        // The private filter does not supply Call current or Consent.
        // Its allowance must never release this unbound fixture invite.
        let blocked = sink.state_store.read(|store| {
            crate::account_data::blocks_call_invite(&store.client_blocklist(), signal.actor_id())
        });
        assert!(!sink.call_exists_at_verified_cut(&signal).await?);
        sink.dispatch_call_product(&signal).await?;
        assert_eq!(calls.0.get(), 0, "unbound invite bypassed current Consent");
        Ok(usize::from(!blocked))
    }
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(crate::LocalStateStore::with_path(
        directory.path().join("call-product.json"),
    )));
    let read = store.clone();
    let write = store.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |consume| consume(&read.lock().unwrap()),
        move |consume| consume(&mut write.lock().unwrap()),
    );
    let call = arkret_sdk::CallSignalPlaintext::new(
        7,
        arkret_sdk::CallId::new("ak:call:ASJkvorx6tEzdxoAC5naL70uFcivCk9bMINhB1IWdS80").unwrap(),
        7,
        arkret_sdk::CallSignalData::Invite(arkret_sdk::CallInviteSignalData {
            lifetime_ms: 30_000,

            media: arkret_sdk::CallMediaSelection {
                audio: true,
                video: false,
                screen: None,
            },
        }),
    )
    .unwrap();
    let admitted = plaintext_of(
        arkret_sdk::SignalPlaintextKind::CallSignal.as_str(),
        serde_json::to_value(call).unwrap(),
    );
    let mut entry = crate::account_data::new_blocklist_entry(
        crate::account_data::BlocklistUiTargetKind::Actor,
        &admitted.actor_id().to_string(),
        None,
        vec![arkret_models_collaboration::objects::productivity::AccountBlocklistSurface::Calls],
        None,
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(120),
    )
    .unwrap();
    let outcome = |signal: AdmittedSignal| SignalReceiveOutcome::Accepted {
        call_invitation: None,
        domain: Box::new(signal.domain),
        authority_commit_id: signal.authority_commit_id,

        signer_verification_method: signal.signer_verification_method,
        product_authority: signal.product_authority,
        plaintext: Box::new(signal.payload),
        sent_at: signal.sent_at,
        effective_expires_at: signal.expires_at,
    };
    store
        .lock()
        .unwrap()
        .set_client_blocklist(1, vec![entry.clone()]);
    assert_eq!(
        private_invite_allowance(handle.clone(), outcome(admitted.clone()))
            .await
            .unwrap(),
        0
    );
    let mut other_station = admitted.clone();
    other_station.domain.sender_actor_id =
        arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            admitted
                .actor_id()
                .as_account_id()
                .unwrap()
                .principal_id
                .clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        ));
    assert_eq!(
        private_invite_allowance(handle.clone(), outcome(other_station))
            .await
            .unwrap(),
        1
    );
    entry.expires_at =
        Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1));
    store
        .lock()
        .unwrap()
        .set_client_blocklist(2, vec![entry.clone()]);
    assert_eq!(
        private_invite_allowance(handle.clone(), outcome(admitted.clone()))
            .await
            .unwrap(),
        1
    );
    entry.expires_at = None;
    for (revision, mode) in [
        (
            3,
            arkret_models_collaboration::objects::productivity::AccountBlocklistMode::Hide,
        ),
        (
            4,
            arkret_models_collaboration::objects::productivity::AccountBlocklistMode::Mute,
        ),
    ] {
        entry.mode = mode;
        store
            .lock()
            .unwrap()
            .set_client_blocklist(revision, vec![entry.clone()]);
        assert_eq!(
            private_invite_allowance(handle.clone(), outcome(admitted.clone()))
                .await
                .unwrap(),
            1
        );
    }
    entry.mode = arkret_models_collaboration::objects::productivity::AccountBlocklistMode::Block;
    store.lock().unwrap().set_client_blocklist(5, vec![entry]);
    assert_eq!(
        private_invite_allowance(handle.clone(), outcome(admitted.clone()))
            .await
            .unwrap(),
        0
    );
    store.lock().unwrap().set_client_blocklist(6, Vec::new());
    assert_eq!(
        private_invite_allowance(handle, outcome(admitted))
            .await
            .unwrap(),
        1
    );
}

/// `CallSignalPlaintext` is `deny_unknown_fields`, so the call route MUST
/// hand the router the decrypted body verbatim. Merging the envelope-derived
/// fields the presence projection wants would make every inbound call
/// signal fail to decode — silently, because a signal that cannot be
/// decoded is simply dropped.
#[test]
fn the_call_route_body_still_parses_as_the_closed_call_plaintext() {
    let call_plaintext = arkret_sdk::CallSignalPlaintext::new(
        7,
        arkret_sdk::CallId::new("ak:call:ASJkvorx6tEzdxoAC5naL70uFcivCk9bMINhB1IWdS80".to_owned())
            .unwrap(),
        7,
        arkret_sdk::CallSignalData::Invite(arkret_sdk::CallInviteSignalData {
            lifetime_ms: 30_000,

            media: arkret_sdk::CallMediaSelection {
                audio: true,
                video: true,
                screen: None,
            },
        }),
    )
    .unwrap();
    let plaintext = plaintext_of(
        arkret_sdk::SignalPlaintextKind::CallSignal.as_str(),
        serde_json::to_value(call_plaintext).unwrap(),
    );

    let body = decrypted_body_value(&plaintext).unwrap();
    serde_json::from_value::<arkret_sdk::CallSignalPlaintext>(body)
        .expect("the call route must not add fields to the closed plaintext");

    assert!(
        serde_json::from_value::<arkret_sdk::CallSignalPlaintext>(
            live_body_value(&plaintext).unwrap()
        )
        .is_err(),
        "the presence-shaped body is deliberately not the call shape"
    );
}

#[test]
fn the_live_presence_projection_preserves_actor_identity_and_expiry() {
    let plaintext = plaintext_of(
        arkret_sdk::SignalPlaintextKind::Presence.as_str(),
        json!({"kind": "ak.presence", "state": "online"}),
    );

    let body = live_body_value(&plaintext).unwrap();
    assert_eq!(
        serde_json::from_value::<arkret_sdk::ActorId>(body["actor_id"].clone()).unwrap(),
        plaintext.actor_id().clone(),
    );
    assert_eq!(
        body["device_id"],
        json!("ak:device:01904100-0000-7000-8000-000000000002")
    );
    // The chat projection reads `expires_at` directly instead of
    // recombining the outer TTL with the plaintext `ttl_ms`.
    assert_eq!(
        body["expires_at"],
        json!(arkret_sdk::canonical::format_timestamp_canonical(at(30)))
    );
}
