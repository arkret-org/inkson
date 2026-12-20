use super::*;

#[tokio::test]
async fn selected_dek_requires_exact_original_slot_and_reader_without_a_root() {
    // This isolates local custody and AEAD. Native admission and public
    // roster verification are exercised at their independent boundaries.
    let account = crate::test_support::authority("did:web:alice.example");
    let device = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap();
    let actor = arkret_sdk::ActorId::account(account.clone());
    let endpoint = arkret_sdk::EndpointId::Device {
        device_id: device.clone(),
    };
    let identity =
        arkret_sdk::ArkretMlsIdentity::new_test_human_device(actor.clone(), device.clone())
            .unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [81; 32],
        )),
    };
    let mut group = identity.create_group(&scope).unwrap();
    let reference = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [82; 32]);
    let material = crate::test_support::content::material(&group, "ak.message.create", &reference);
    let root = group
        .export_content_root(&material.content_context.root_context)
        .unwrap();
    let key = arkret_crypto::content_history::derive_content_key(&root, &material.content_context)
        .unwrap();
    let header = arkret_models_crypto::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        "ak.message.create",
        group.epoch(),
        reference.clone(),
        group.local_content_sender_domain().unwrap(),
        arkret_models_crypto::EventContentRoutingContext::None,
        material.clone(),
    )
    .unwrap();
    let payload = group
        .encrypt_payload(header, b"old original after reload")
        .unwrap();
    drop(group);
    let source = arkret_sdk::CommittedEventRef {
        event_id: reference.clone(),
        commit_id: arkret_sdk::StreamCommitId::from_digest([83; 32]),
        stream_ref: arkret_sdk::StreamRef::from_scope(
            &scope,
            Some(scope.require_realm_id().unwrap().clone()),
        )
        .unwrap(),
        stream_position: 4,
    };
    let secure = crate::secure_key_store::MemorySecureKeyStore::new();
    let vault = garth::mls::content_history::HistoryExchangeVault::new(&secure, &actor, &endpoint);
    let retained = garth::mls::content_history::RetainedHistoryContentKey::new(
        source,
        "/payload/encrypted_content".into(),
        garth::mls::content_history::RetainedHistoryKeyContext::Body {
            material: material.clone(),
        },
        material.key_commitment,
        key.as_ref(),
    )
    .unwrap();
    vault.retain_key(&retained).await.unwrap();
    let state = crate::state::LocalStateStore::default();
    let mut bound = OriginalBoundContentPayload {
        payload,
        source: reference,
        content_path: "/payload/encrypted_content".into(),
    };
    let sender = bound
        .pre_encryption_header
        .sender_domain
        .as_bytes()
        .to_vec();
    let open = |bound: &OriginalBoundContentPayload| {
        decrypt_application_payload_for_scope_from_verified_sender(
            &state,
            &secure,
            scope.effective_scope_key().unwrap(),
            &account,
            &device,
            bound,
            &scope,
            &sender,
        )
    };
    assert_eq!(
        open(&bound).as_deref(),
        Some(b"old original after reload".as_slice())
    );
    assert!(
        decrypt_application_payload_for_scope_from_verified_sender(
            &state,
            &secure,
            scope.effective_scope_key().unwrap(),
            &account,
            &device,
            &bound.payload,
            &scope,
            &sender
        )
        .is_none()
    );
    bound.content_path = "/payload/other".into();
    assert!(open(&bound).is_none());
    bound.content_path = "/payload/encrypted_content".into();
    bound.source = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [84; 32]);
    assert!(open(&bound).is_none());
    assert!(state.mls_checkpoint_for_scope(&scope).is_none());
}
