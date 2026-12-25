use super::*;

const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

fn scope() -> arkret_sdk::ScopeRef {
    arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM.to_owned()).unwrap(),
    }
}

fn event(seed: u8) -> arkret_sdk::EventId {
    arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [seed; 32])
}

fn current(epoch: u64, current_revision: u64, covered: u64) -> arkret_wire::MlsGroupValue {
    arkret_wire::MlsGroupValue {
        effective_scope: scope(),
        genesis_event_ref: event(1),
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_mls_commit_event_ref: event(2),
        epoch,
        current_key_access_revision: current_revision,
        covered_key_access_revision: covered,
        public_tree_ref: arkret_sdk::BlobRef::from_sha256([0x33; 32]),
    }
}

fn local(epoch: u64, seed: u8) -> LocalMlsGroup {
    LocalMlsGroup {
        epoch,
        group_state_ref: Some(event(seed)),
    }
}

#[test]
fn an_incomplete_cut_is_not_ready_rather_than_plaintext() {
    let gate = decide_mls_send_gate(Err(anyhow::anyhow!("no baseline")), None);
    assert!(matches!(gate, Err(MlsSendGateBlocked::NotReady(_))));
    let body = check_application_body_against(
        Err(anyhow::anyhow!("no baseline")),
        None,
        ApplicationBody::Plaintext,
    );
    assert!(matches!(body, Err(MlsSendGateBlocked::NotReady(_))));
}

#[test]
fn a_complete_cut_without_mls_group_is_plaintext() {
    assert_eq!(
        decide_mls_send_gate(Ok(None), None),
        Ok(MlsSendGate::Plaintext)
    );
    assert_eq!(
        check_application_body_against(Ok(None), None, ApplicationBody::Plaintext),
        Ok(())
    );
}

#[test]
fn a_local_group_without_accepted_genesis_blocks_plaintext() {
    assert_eq!(
        decide_mls_send_gate(Ok(None), Some(&local(0, 2))),
        Err(MlsSendGateBlocked::GenesisPending)
    );
    assert_eq!(
        check_application_body_against(Ok(None), Some(&local(0, 2)), ApplicationBody::Plaintext),
        Err(MlsSendGateBlocked::GenesisPending)
    );
}

#[test]
fn an_activated_scope_encrypts_only_at_the_exact_current_state() {
    assert_eq!(
        decide_mls_send_gate(Ok(Some(current(3, 1, 1))), Some(&local(3, 2))),
        Ok(MlsSendGate::Encrypted(current(3, 1, 1)))
    );
    assert_eq!(
        decide_mls_send_gate(Ok(Some(current(3, 1, 1))), Some(&local(2, 2))),
        Err(MlsSendGateBlocked::LocalGroupBehind { current_epoch: 3 })
    );
    assert_eq!(
        decide_mls_send_gate(Ok(Some(current(3, 1, 1))), Some(&local(3, 9))),
        Err(MlsSendGateBlocked::LocalGroupBehind { current_epoch: 3 })
    );
    assert_eq!(
        decide_mls_send_gate(Ok(Some(current(3, 1, 1))), None),
        Err(MlsSendGateBlocked::LocalGroupBehind { current_epoch: 3 })
    );
    assert_eq!(
        decide_mls_send_gate(Ok(Some(current(3, 2, 1))), Some(&local(3, 2))),
        Err(MlsSendGateBlocked::EpochUpdateRequired)
    );
}

const STRAND: &str = "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";
const SPACE: &str = "ak:space:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";

fn actor() -> arkret_sdk::ActorId {
    crate::test_support::account_actor("ak:did_core:web:alice.example")
}

fn draft() -> arkret_sdk::TypedEventDraft<arkret_sdk::event_spec::MessageCreate> {
    arkret_sdk::TypedEventDraft::new(
        scope(),
        actor(),
        arkret_sdk::MessageCreatePayload::with_content(
            arkret_sdk::StrandId::new(STRAND).unwrap(),
            "discussion",
            arkret_sdk::ContentBlock::text("message"),
        ),
    )
    .unwrap()
}

// The persisted intent boundary can receive malformed JSON; authored
// Events can likewise be recovered from storage. Exercise both actual
// SDK readers, without replacing the production payload dispatch.
fn assert_payload_body(
    kind: arkret_sdk::EventKind,
    payload: serde_json::Value,
    expected: Option<ApplicationBody>,
) {
    let mut intent =
        serde_json::to_value(draft().into_intent(crate::clock::now_utc()).unwrap()).unwrap();
    intent["kind"] = serde_json::to_value(&kind).unwrap();
    intent["payload"] = payload.clone();
    let intent: arkret_sdk::EventIntent = serde_json::from_value(intent).unwrap();
    let mut authored = draft()
        .author_with_digest_suite(crate::clock::now_utc(), arkret_sdk::DigestSuite::Sha256)
        .unwrap()
        .event()
        .clone();
    authored.kind = kind;
    authored.payload = payload.as_object().unwrap().clone().into_iter().collect();
    assert_eq!(ApplicationBody::of_event(&intent).unwrap(), expected);
    assert_eq!(ApplicationBody::of_event(&authored).unwrap(), expected);
}

fn assert_payload_rejected(kind: arkret_sdk::EventKind, payload: serde_json::Value) {
    let mut intent =
        serde_json::to_value(draft().into_intent(crate::clock::now_utc()).unwrap()).unwrap();
    intent["kind"] = serde_json::to_value(&kind).unwrap();
    intent["payload"] = payload.clone();
    let intent: arkret_sdk::EventIntent = serde_json::from_value(intent).unwrap();
    let mut authored = draft()
        .author_with_digest_suite(crate::clock::now_utc(), arkret_sdk::DigestSuite::Sha256)
        .unwrap()
        .event()
        .clone();
    authored.kind = kind;
    authored.payload = payload.as_object().unwrap().clone().into_iter().collect();
    assert!(ApplicationBody::of_event(&intent).is_err());
    assert!(ApplicationBody::of_event(&authored).is_err());
}

fn encrypted(kind: &str) -> arkret_sdk::EncryptedEnvelope {
    let identity = arkret_sdk::ArkretMlsIdentity::new_test_human_device(
        actor(),
        crate::test_support::device_id("ak:device:01904100-0000-7000-8000-000000000001"),
    )
    .unwrap();
    let mut group = identity.create_group(&scope()).unwrap();
    group
        .install_local_creator_binding(
            actor(),
            Some(arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [0x71; 32],
            )),
        )
        .unwrap();
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        scope(),
        kind,
        group.epoch(),
        (event(2)).clone(),
        group.local_content_sender_domain().unwrap(),
        if kind == arkret_sdk::EventKind::ReactionAdd.as_str()
            || kind == arkret_sdk::EventKind::ReactionRemove.as_str()
        {
            arkret_sdk::EventContentRoutingContext::Reaction {
                target_ref: arkret_sdk::MessageId::from_event_id(&event(3)),
                routing_window: 0,
                routing_tag: arkret_sdk::base64url_encode([7u8; 32]),
            }
        } else {
            arkret_sdk::EventContentRoutingContext::None
        },
        crate::test_support::content::material(&group, kind, &(event(2))),
    )
    .unwrap();
    let payload = group.encrypt_payload(header, b"{}").unwrap();
    arkret_sdk::mls::encrypted_envelope_from_payload(&payload).unwrap()
}

#[test]
fn only_message_content_and_encrypted_reactions_are_gated() {
    use arkret_sdk::EventKind;
    use serde_json::json;
    assert_payload_body(
        EventKind::MessageCreate,
        json!({
            "strand_id": STRAND, "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "message"}
        }),
        Some(ApplicationBody::Plaintext),
    );
    assert_payload_body(
        EventKind::MessageRevise,
        json!({
            "message_id": arkret_sdk::MessageId::from_event_id(&event(3)),
            "creation_context": {"strand_id":STRAND,"created_by":actor(),"created_at":"2026-05-22T10:00:00.000Z"},
            "expected_commit_id": arkret_sdk::StreamCommitId::from_digest([3; 32]),
            "content": {"kind": "ak.content.text", "body": "revised"}
        }),
        Some(ApplicationBody::Plaintext),
    );
    assert_payload_body(
        EventKind::ReactionAdd,
        json!({
            "target_ref": arkret_sdk::MessageId::from_event_id(&event(3)), "key": "+1"
        }),
        None,
    );
    assert_payload_body(
        EventKind::ReactionRemove,
        json!({
            "target_ref": arkret_sdk::MessageId::from_event_id(&event(3)),
            "key":arkret_sdk::base64url_encode([7;32]),
            "expected_reaction_event_id":event(4)
        }),
        None,
    );
    assert_payload_body(EventKind::MemberState, json!({}), None);
    assert_payload_rejected(EventKind::MessageCreate, json!({"encrypted_metadata": {}}));
}

#[test]
fn typed_payload_readers_reject_wrong_kind_and_malformed_message_carriers() {
    use arkret_sdk::EventKind;
    use serde_json::json;
    let message = json!({"strand_id": STRAND, "track_name": "discussion", "content": {
        "kind": "ak.content.text", "body": "message"
    }});
    assert_payload_rejected(EventKind::MessageRevise, message.clone());
    assert_payload_rejected(EventKind::ReactionAdd, message.clone());
    assert_payload_rejected(EventKind::ReactionRemove, message.clone());
    assert_payload_rejected(EventKind::SpaceCreate, message.clone());
    assert_payload_rejected(EventKind::StrandCreate, message.clone());
    let mut absent = message.clone();
    absent.as_object_mut().unwrap().remove("content");
    assert_payload_rejected(EventKind::MessageCreate, absent);
    let mut both = message.clone();
    both["encrypted_content"] =
        serde_json::to_value(encrypted(EventKind::MessageCreate.as_str())).unwrap();
    assert_payload_rejected(EventKind::MessageCreate, both);
    let mut unknown = message;
    unknown["example_extension"] = json!(true);
    assert_payload_rejected(EventKind::MessageCreate, unknown);
}

#[test]
fn encrypted_message_revise_and_reaction_preserve_all_epoch_references() {
    use arkret_sdk::EventKind;
    use serde_json::json;
    for kind in [EventKind::MessageCreate, EventKind::MessageRevise] {
        let envelope = encrypted(kind.as_str());
        let mut payload = json!({"encrypted_content": envelope, "encrypted_metadata": envelope});
        if kind == EventKind::MessageCreate {
            payload["strand_id"] = json!(STRAND);
            payload["track_name"] = json!("discussion");
        } else {
            payload["message_id"] = json!(arkret_sdk::MessageId::from_event_id(&event(3)));
            payload["creation_context"] = json!({"strand_id":STRAND,"created_by":actor(),"created_at":"2026-05-22T10:00:00.000Z"});
            payload["expected_commit_id"] = json!(arkret_sdk::StreamCommitId::from_digest([3; 32]));
        }
        let body = ApplicationBody::Encrypted(vec![envelope.clone(), envelope]);
        assert_payload_body(kind, payload, Some(body.clone()));
        assert_eq!(
            check_application_body_against(Ok(Some(current(0, 1, 1))), None, body.clone()),
            Ok(())
        );
        assert_eq!(
            check_application_body_against(Ok(Some(current(1, 1, 1))), None, body),
            Err(MlsSendGateBlocked::EpochMismatch)
        );
    }
    for kind in [EventKind::ReactionAdd, EventKind::ReactionRemove] {
        let envelope = encrypted(kind.as_str());
        let routing = envelope
            .encryption_context
            .routing_context()
            .expect("encrypted reaction fixture has routing context");
        assert_eq!(
            routing.target_ref,
            arkret_sdk::MessageId::from_event_id(&event(3))
        );
        let payload = json!({
            "target_ref": routing.target_ref,
            "key": routing.routing_tag,
            "encrypted_payload": envelope,
        });
        assert_payload_body(
            kind,
            payload,
            Some(ApplicationBody::Encrypted(vec![envelope])),
        );
    }
}

#[test]
fn metadata_create_and_patch_use_sdk_objects_and_whole_envelopes() {
    use arkret_sdk::EventKind;
    use serde_json::json;
    let space = arkret_sdk::Space::create_object(
        arkret_sdk::RealmId::new(REALM).unwrap(),
        "list",
        "title",
        actor(),
    );
    let strand =
        arkret_sdk::Strand::new_create(arkret_sdk::RealmId::new(REALM).unwrap(), "title", actor());
    assert_payload_body(
        EventKind::SpaceCreate,
        json!({"object": space}),
        Some(ApplicationBody::Plaintext),
    );
    assert_payload_body(
        EventKind::StrandCreate,
        json!({"object": strand}),
        Some(ApplicationBody::Plaintext),
    );
    for (key, value) in [
        ("title", json!(null)),
        ("summary", json!(null)),
        ("labels", json!([])),
        ("avatar_blob_ref", json!(null)),
    ] {
        let mut private_space = space.clone();
        private_space.title = None;
        private_space.encrypted_metadata = Some(encrypted(EventKind::SpaceCreate.as_str()));
        let mut payload = json!({"object": private_space});
        payload["object"][key] = value;
        assert_payload_rejected(EventKind::SpaceCreate, payload);
    }
    let mut null_metadata = json!({"object": strand});
    null_metadata["object"]["metadata"] = json!(null);
    null_metadata["object"]["encrypted_metadata"] =
        json!(encrypted(EventKind::StrandCreate.as_str()));
    assert_payload_rejected(EventKind::StrandCreate, null_metadata);
    let mut private = strand.clone();
    private.metadata = None;
    let envelope = encrypted(EventKind::StrandCreate.as_str());
    private.encrypted_metadata = Some(envelope.clone());
    assert_payload_body(
        EventKind::StrandCreate,
        json!({"object": private}),
        Some(ApplicationBody::Encrypted(vec![envelope])),
    );
    for kind in [EventKind::SpaceUpdate, EventKind::StrandUpdate] {
        let target = if kind == EventKind::SpaceUpdate {
            "space_id"
        } else {
            "strand_id"
        };
        let id = if kind == EventKind::SpaceUpdate {
            SPACE
        } else {
            STRAND
        };
        let cid = arkret_sdk::StreamCommitId::from_digest([5; 32]);
        let envelope = encrypted(kind.as_str());
        let mut payload =
            json!({"expected_commit_id": cid, "patch": {"encrypted_metadata": {"$op": "set", "value": envelope}}});
        payload[target] = json!(id);
        assert_payload_body(
            kind.clone(),
            payload,
            Some(ApplicationBody::Encrypted(vec![envelope])),
        );
        let plain_path = if kind == EventKind::SpaceUpdate {
            "title"
        } else {
            "metadata.title"
        };
        let mut plain = json!({"expected_commit_id": cid, "patch": {}});
        plain["patch"][plain_path] = json!({"$op": "set", "value": "new"});
        plain[target] = json!(id);
        assert_payload_body(kind.clone(), plain, Some(ApplicationBody::Plaintext));
        let structural_patch = if kind == EventKind::SpaceUpdate {
            json!({"rank": "U"})
        } else {
            json!({"schema_refs": []})
        };
        let mut structural = json!({"expected_commit_id": cid, "patch": structural_patch});
        structural[target] = json!(id);
        assert_payload_body(kind, structural, None);
    }
}

#[test]
fn metadata_patches_reject_malformed_mixed_and_partial_envelopes() {
    use arkret_sdk::EventKind;
    use serde_json::json;
    for kind in [EventKind::SpaceUpdate, EventKind::StrandUpdate] {
        let target = if kind == EventKind::SpaceUpdate {
            "space_id"
        } else {
            "strand_id"
        };
        let id = if kind == EventKind::SpaceUpdate {
            SPACE
        } else {
            STRAND
        };
        let envelope = encrypted(kind.as_str());
        let plain_path = if kind == EventKind::SpaceUpdate {
            "title"
        } else {
            "metadata.title"
        };
        let mut mixed = json!({"encrypted_metadata": {"$op": "set", "value": envelope}});
        mixed[plain_path] = json!("plaintext");
        for patch in [
            json!(null),
            json!([]),
            json!({}),
            json!({"encrypted_metadata": {"$op": "unset"}}),
            json!({"encrypted_metadata": envelope}),
            json!({"encrypted_metadata": {"$op": "set", "value": {}}}),
            json!({"encrypted_metadata.ciphertext": {"$op": "set", "value": "AA"}}),
            mixed,
        ] {
            let mut payload = json!({
                "expected_commit_id": arkret_sdk::StreamCommitId::from_digest([5; 32]),
                "patch": patch
            });
            payload[target] = json!(id);
            assert_payload_rejected(kind.clone(), payload);
        }
        let mut missing = json!({});
        missing[target] = json!(id);
        assert_payload_rejected(kind, missing);
    }
}

#[test]
fn plaintext_into_an_activated_scope_is_activation_required() {
    assert_eq!(
        check_application_body_against(
            Ok(Some(current(0, 0, 0))),
            None,
            ApplicationBody::Plaintext
        ),
        Err(MlsSendGateBlocked::ActivationRequired)
    );
    assert_eq!(
        check_application_body_against(Ok(None), None, ApplicationBody::Encrypted(Vec::new())),
        Err(MlsSendGateBlocked::NotActivated)
    );
}
