use serde_json::json;

use super::*;

fn realm_id() -> arkret_sdk::RealmId {
    arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned())
        .unwrap()
}

fn event(kind: arkret_sdk::EventKind, scope_ref: arkret_sdk::ScopeRef) -> arkret_sdk::Event {
    arkret_sdk::Event {
        event_id: arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [7; 32]),
        kind,

        scope_ref,
        actor_id: arkret_sdk::ActorId::service(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
        ),
        executed_by: None,
        authorization_ref: None,
        applet_id: None,
        external_ref: None,
        created_at: arkret_canonical::Timestamp::now(),
        semantic_refs: Vec::new(),
        payload: BTreeMap::from([("object".to_owned(), json!({}))]),
        producer_proof: None,
    }
}

#[test]
fn realm_create_authority_reads_the_founding_actor() {
    let realm_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id(),
    };
    let create = event(arkret_sdk::EventKind::RealmCreate, realm_scope);
    let expected = create.actor_id.clone();

    assert_eq!(
        realm_create_authority_from_events(&[create], realm_id().as_str()),
        Some(RealmCreateAuthority::Root {
            controller: expected
        })
    );
}

#[test]
fn direct_conversation_purpose_is_not_an_ordinary_realm_owner() {
    let realm_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id(),
    };
    let mut create = event(arkret_sdk::EventKind::RealmCreate, realm_scope);
    create.payload.insert(
        "object".to_owned(),
        json!({ "purpose": "direct_conversation" }),
    );

    let founder = create.actor_id.clone();
    assert_eq!(
        realm_create_authority_from_events(&[create], realm_id().as_str()),
        Some(RealmCreateAuthority::DirectConversation { founder })
    );
}
