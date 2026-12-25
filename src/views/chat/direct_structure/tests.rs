use super::*;

#[test]
fn direct_reply_preference_requires_the_complete_controller_account() {
    let account = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let agent = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
        account.station_id.clone(),
    );
    let peer = arkret_sdk::contact_operations::ContactPeer::Agent {
        actor_id: arkret_sdk::ActorId::account(agent.clone()),
        controller_account_id: account.clone(),
    };
    assert_eq!(owned_direct_agent(&peer, &account), Some(agent));
    let mut another_station = account.clone();
    another_station.station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert_eq!(owned_direct_agent(&peer, &another_station), None);
    assert_eq!(
        owned_direct_agent(
            &arkret_sdk::contact_operations::ContactPeer::Human {
                account_id: account.clone(),
            },
            &account
        ),
        None
    );
    assert_eq!(
        owned_direct_agent(
            &arkret_sdk::contact_operations::ContactPeer::Agent {
                actor_id: arkret_sdk::ActorId::service(account.principal_id.clone()),
                controller_account_id: account.clone(),
            },
            &account
        ),
        None
    );
}

fn sample_write(action: &str) -> StructureWrite {
    let token = "ASOv-EoZPg5yuM1Pv__u1K8vD3Q9342GxwoWmkKwjqOn";
    let realm = arkret_sdk::RealmId::new(format!("ak:realm:{token}")).unwrap();
    let chat = arkret_sdk::StrandId::new(format!("ak:strand:{token}")).unwrap();
    let topic = arkret_sdk::SpaceId::new(format!("ak:space:{token}")).unwrap();
    let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let mut view = garth::direct_structure::DirectStructureView::default();
    let mut strand =
        arkret_sdk::Strand::discussion(chat.clone(), realm.clone(), "Chat", actor.clone());
    strand.topic = Some(arkret_sdk::StrandTopic {
        space_id: topic.clone(),
        rank: "a0".into(),
    });
    view.chats.insert(chat.clone(), strand);
    view.chat_revisions.insert(
        chat.clone(),
        arkret_sdk::StreamCommitId::from_digest([8; 32]),
    );
    view.spaces.insert(
        topic.clone(),
        arkret_sdk::Space::new(topic.clone(), realm, "topic", "Topic", actor),
    );
    let mut space_revisions = std::collections::BTreeMap::new();
    space_revisions.insert(
        topic.clone(),
        arkret_sdk::StreamCommitId::from_digest([9; 32]),
    );
    StructureWrite {
        action: action.into(),
        title: "Title".into(),
        chat: chat.to_string(),
        topic: topic.to_string(),
        topic_target: topic.to_string(),
        view,
        space_revisions,
    }
}

#[test]
fn direct_structure_classifies_and_unsets_with_exact_current_cas() {
    let write = sample_write("place");
    let realm = write
        .view
        .chats
        .values()
        .next()
        .unwrap()
        .realm_id
        .to_string();
    let actor = "ak:did_core:web:alice.example";
    let builder = builder_for(&write, &realm, actor).unwrap();
    let intent = builder.intent().unwrap();
    assert_eq!(intent.kind(), &arkret_sdk::EventKind::StrandUpdate);
    let payload = intent
        .typed_payload::<arkret_sdk::event_spec::StrandUpdate>()
        .unwrap();
    assert_eq!(payload.strand_id.as_str(), write.chat);
    assert_eq!(
        payload.expected_commit_id.as_ref().unwrap(),
        write.view.chat_revisions.values().next().unwrap()
    );
    assert_eq!(
        serde_json::to_value(&payload).unwrap()["patch"]["topic"]["value"]["space_id"],
        write.topic
    );
    let clear = StructureWrite {
        action: "unplace".into(),
        ..write
    };
    let clear_builder = builder_for(&clear, &realm, actor).unwrap();
    let clear = clear_builder.intent().unwrap();
    assert_eq!(clear.payload()["patch"]["topic"], json!({"$op":"unset"}));
    assert!(!clear.payload().contains_key("board_space_id"));
}

#[test]
fn direct_structure_rejects_missing_current_and_preserves_topic_on_reorder() {
    let mut write = sample_write("place");
    let realm = write
        .view
        .chats
        .values()
        .next()
        .unwrap()
        .realm_id
        .to_string();
    let actor = "ak:did_core:web:alice.example";
    write.view.chat_revisions.clear();
    assert!(builder_for(&write, &realm, actor).is_err());
    let write = StructureWrite {
        action: "reorder".into(),
        ..sample_write("place")
    };
    let builder = builder_for(&write, &realm, actor).unwrap();
    let payload = builder.intent().unwrap();
    assert_eq!(
        payload.payload()["patch"]["topic"]["value"]["space_id"],
        write.topic
    );

    for action in [
        "rename_chat",
        "reorder_topic",
        "rename_topic_target",
        "delete_topic_target",
    ] {
        let mut ok_write = sample_write(action);
        let builder = builder_for(&ok_write, &realm, actor).unwrap();
        let built = builder.intent().unwrap();
        assert!(built.payload().get("expected_commit_id").is_some());
        ok_write.view.chat_revisions.clear();
        ok_write.space_revisions.clear();
        assert!(builder_for(&ok_write, &realm, actor).is_err());
    }
}
