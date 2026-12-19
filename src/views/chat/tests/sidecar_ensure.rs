use super::*;

fn attach_request() -> arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry {
    let realm = "ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5";
    let owner = serde_json::to_value(local_fixture_actor("did:web:alice.example")).unwrap();
    let create_event: arkret_sdk::Event = serde_json::from_value(signed_chat_event_in_scope(
        "ak.realm.create",
        json!(arkret_sdk::ScopeRef::RealmGenesis),
        owner.clone(),
        "2026-07-08T01:44:38.000Z",
        json!({"object":{"schema":"ak.schema.realm_genesis.v1","purpose":"sidecar","source_realm_id":realm,
            "genesis_salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","trust_domain":"ak:trust_domain:station.example",
            "security_class":"standard","governance_station_id":owner["account_id"]["station_id"],
            "initial_join_rule":"closed","initial_history_access":"since_join","initial_discoverability":"invite_only",
            "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1","encryption_mode":"mls_required"}}),
    )).unwrap();
    let realm_id = arkret_sdk::RealmId::from_event_id(&create_event.event_id);
    let main_strand_event = serde_json::from_value(signed_chat_event_in_scope(
        "ak.strand.create",
        json!(arkret_sdk::ScopeRef::Realm{realm_id: realm_id.clone()}),
        owner,
        "2026-07-08T01:44:39.000Z",
        json!({"object":arkret_models_collaboration::sidecar_operations::main_strand(realm_id,create_event.actor_id.clone(),"2026-07-08T01:44:39.000Z".parse().unwrap())}),
    )).unwrap();
    arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry {
        idempotency_key: arkret_sdk::IdempotencyKey::new("sidecar-frozen-fixture").unwrap(),
        create_event,
        main_strand_event,
    }
}

fn accepted(
    request: &arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry,
) -> arkret_sdk::SidecarEnsureResponseBody {
    let committed = |event: &arkret_sdk::Event, position: u8| arkret_sdk::CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: arkret_sdk::StreamCommitId::from_digest([position + 1; 32]),
        stream_ref: event.stream_ref().unwrap(),
        stream_position: u64::from(position),
    };
    arkret_sdk::SidecarEnsureResponseBody::Committed {
        committed_event_refs: [
            committed(&request.create_event, 0),
            committed(&request.main_strand_event, 1),
        ],
    }
}

#[test]
fn private_creation_restores_both_original_proofs_and_idempotency_key() {
    let pending = PendingNativeSidecarCommit {
        request: attach_request(),
    };
    let bytes = serde_json::to_vec(&pending).unwrap();
    let restored: PendingNativeSidecarCommit = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);
    restored.request.validate_shape().unwrap();
    accepted(&restored.request)
        .validate_for_request(&pending.request)
        .unwrap();
}
