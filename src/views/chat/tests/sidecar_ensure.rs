use super::*;

fn attach_request() -> arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry {
    let realm = "ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5";
    let account = local_fixture_account("did:web:alice.example");
    let owner = json!(arkret_sdk::ActorId::account(account.clone()));
    let create = garth::sidecar_founding::create_intent(
        &account,
        arkret_sdk::RealmId::new(realm).unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        "2026-07-08T01:44:38.000Z".parse().unwrap(),
    )
    .unwrap();
    let create_event: arkret_sdk::Event = serde_json::from_value(signed_chat_event_in_scope(
        "ak.realm.create",
        json!(arkret_sdk::ScopeRef::RealmGenesis),
        owner.clone(),
        "2026-07-08T01:44:38.000Z",
        json!(create.payload()),
    ))
    .unwrap();
    let realm_id = arkret_sdk::RealmId::from_event_id(&create_event.event_id);
    let main_strand_event = serde_json::from_value(signed_chat_event_in_scope(
        "ak.strand.create",
        json!(arkret_sdk::ScopeRef::Realm{realm_id: realm_id.clone()}),
        owner.clone(),
        "2026-07-08T01:44:39.000Z",
        json!({"object":arkret_models_collaboration::sidecar_operations::main_strand(realm_id.clone(),create_event.actor_id.clone(),"2026-07-08T01:44:39.000Z".parse().unwrap())}),
    )).unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(realm_id, None, 0, 0, 0).unwrap();
    let (_, summary) = crate::mls::runtime::generate_creator_epoch_zero(
        &scope,
        create_event.actor_id.as_account_id().unwrap(),
        &arkret_sdk::DeviceId::new(CHAT_FIXTURE_DEVICE).unwrap(),
        &binding,
        "sidecar-ensure-fixture",
        Some(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [29; 32],
        )),
    )
    .unwrap();
    let payload = crate::mls::runtime::build_mls_genesis_payload(&summary, &binding).unwrap();
    let genesis = arkret_models_collaboration::sidecar_operations::SidecarMlsGenesisSubmission {
        event: serde_json::from_value(signed_chat_event_in_scope(
            "ak.mls.genesis",
            json!(scope),
            owner,
            "2026-07-08T01:44:40.000Z",
            json!(payload),
        ))
        .unwrap(),
        mls_group_state_material: summary.public_material(),
    };
    arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry {
        idempotency_key: arkret_sdk::IdempotencyKey::new("sidecar-frozen-fixture").unwrap(),

        body: arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody {
            create_event: Some(create_event),
            main_strand_event: Some(main_strand_event),
            mls_genesis_submission: Some(genesis),
            ..Default::default()
        },
    }
}

#[test]
fn private_creation_restores_three_original_proofs_and_idempotency_key() {
    let pending = PendingNativeSidecarCommit {
        request: attach_request(),
    };
    let bytes = serde_json::to_vec(&pending).unwrap();
    let restored: PendingNativeSidecarCommit = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);
    restored.request.validate_shape().unwrap();
    assert_eq!(restored.request.events().len(), 3);
    let mut incomplete = restored.request;
    incomplete.body.mls_genesis_submission = None;
    assert!(incomplete.validate_shape().is_err());
}
