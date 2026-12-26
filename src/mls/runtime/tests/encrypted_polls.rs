//! Real MLS epoch-content AEAD reaches the accepted client poll reducer.
use arkret_sdk::{
    CommittedEventView, ReadableFloor, ReadableFloorReason, StreamScanDirection,
    StreamScanRequestBody, StreamScanResponseBody,
};
use serde_json::json;

use super::message::two_member_group_with_bob_snapshot;
use crate::secure_key_store::{DefaultSecureKeyStoreTestGuard, MemorySecureKeyStore};
use crate::test_support as fixture;
use crate::test_support::committed_event::{
    FixtureStation, fixture_time, verified_realm_fixture_as,
};

#[test]
fn accepted_encrypted_poll_is_counted_only_after_receiver_aead() {
    let seed = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN"
        .parse()
        .unwrap();
    let alice_device = "ak:device:01904100-0000-7000-8000-0000000000a1";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000b2";
    let (mut bundle, keys, mut rows) = verified_realm_fixture_as(
        seed,
        vec![
            (
                "ak.message.create".into(),
                json!({"strand_id":strand(),"content":{"kind":"ak.content.text","body":"definition placeholder"}}),
            ),
            (
                "ak.message.create".into(),
                json!({"strand_id":strand(),"content":{"kind":"ak.content.text","body":"response placeholder"}}),
            ),
        ],
        "alice.example",
        alice_device,
    );
    let realm = bundle.current_assertion.realm_id.clone();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let mut store = crate::state::isolated_store_for_tests("accepted-encrypted-poll");
    let secure = std::sync::Arc::new(MemorySecureKeyStore::new());
    let _secure = DefaultSecureKeyStoreTestGuard::replace(secure.clone());
    let account = fixture::authority("did:web:bob.example");
    let device = fixture::device_id(bob_device);
    store.promote_accepted_context_for_test(&"did:web:bob.example".parse().unwrap());
    let (mut alice, _) = two_member_group_with_bob_snapshot(
        &mut store,
        &secure,
        realm.as_str(),
        "did:web:bob.example",
        bob_device,
    );
    let reference = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [61; 32]);
    let checkpoint = store.mls_checkpoint_for_scope(&scope).unwrap();
    store
        .record_mls_group_state_ref_for_scope(
            &scope,
            &checkpoint.group_id,
            checkpoint.epoch,
            reference.clone(),
        )
        .unwrap();
    fixture::install_accepted_mls_group_at_epoch(&mut store, &scope, checkpoint.epoch, 0);
    let signer = arkret_test_kit::keys::seeded_signer(
        "did:web:alice.example".parse().unwrap(),
        arkret_sdk::DidUrl::new(format!("did:web:alice.example#{alice_device}")).unwrap(),
    );
    let definition = json!({"kind":"ak.content.poll","body":"Ship?","poll":{"kind":"disclosed","max_selection_count":1,
        "answers":[{"option_key":"yes","text":{"kind":"ak.content.text","body":"Yes"}},
            {"option_key":"no","text":{"kind":"ak.content.text","body":"No"}}]}});
    let mut definition_id = None;
    for (index, row) in rows.iter_mut().enumerate() {
        let content = if index == 0 {
            definition.clone()
        } else {
            json!({"kind":"ak.content.poll.response","body":"Vote","poll_response":{
                "poll_message_id":arkret_sdk::MessageId::from_event_id(definition_id.as_ref().unwrap()),"selections":["yes"]}})
        };
        let event = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
            "ak.message.create",
            scope.clone(),
            fixture::account_actor("did:web:alice.example"),
            json!({"strand_id":strand(),"track_name":"discussion","content":content}),
        )
        .with_created_at(fixture_time(2 + index as i64))
        .build_unsigned()
        .unwrap();
        let mut material = fixture::content::material(&alice, "ak.message.create", &reference);
        material.outer_event =
            arkret_models_crypto::EventContentMaterial::outer_event_for(&event).unwrap();
        fixture::content::retain_root(
            secure.as_ref(),
            &account,
            &device,
            &alice,
            &material.content_context.root_context,
        );
        let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
            "1.0",
            "application/json",
            arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
            scope.clone(),
            "ak.message.create",
            alice.epoch(),
            reference.clone(),
            alice.local_content_sender_domain().unwrap(),
            arkret_sdk::EventContentRoutingContext::None,
            material,
        )
        .unwrap();
        let encrypted = alice
            .encrypt_payload(header, &serde_json::to_vec(&content).unwrap())
            .unwrap();
        let envelope = arkret_sdk::mls::encrypted_envelope_from_payload(&encrypted).unwrap();
        let mut event = event;
        event.payload = serde_json::from_value(
            json!({"strand_id":strand(),"track_name":"discussion","encrypted_content":envelope}),
        )
        .unwrap();
        row.event = arkret_test_kit::signed_event::sign_verifiable_event(
            event,
            &signer,
            arkret_sdk::DigestSuite::Sha256,
        )
        .unwrap()
        .expect_verifiable();
        if index == 0 {
            definition_id = Some(row.event.event_id.clone());
        }
        row.commit.event_ref = row.event.event_id.clone();
        assert!(!row.event.payload.contains_key("poll_response_heads"));
    }
    let station = FixtureStation::did_web();
    let mut previous = bundle.genesis_commit.commit_id.clone();
    for row in &mut rows {
        row.commit.previous_commit_ref = Some(previous);
        row.commit = station.seal_commit(row.commit.clone());
        previous = row.commit.commit_id.clone();
    }
    bundle.current_assertion.realm_stream_head.commit_id = previous;

    let nonce = bundle.current_assertion.nonce.clone();
    station.reassert_for_nonce(&mut bundle, nonce.clone(), fixture_time(50));
    let freshness = arkret_identity::RealmAuthorityFreshness::new(fixture_time(100), nonce.clone());
    let mut replica = garth::RealmReplica::new(realm.clone());
    replica
        .install_verified_authority(
            &arkret_sdk::RealmAuthorityBundleRequestBody {
                realm_id: realm.clone(),
                nonce,
            },
            bundle.clone(),
            &freshness,
            &keys,
        )
        .unwrap();
    let mut committed = vec![CommittedEventView::Full(
        arkret_sdk::CommittedEventFullView {
            event: bundle.genesis_event.clone(),
            commit: bundle.genesis_commit.clone(),
        },
    )];
    committed.extend(rows.iter().cloned().map(CommittedEventView::Full));
    let page = replica
        .apply_verified_scan(
            &StreamScanRequestBody {
                stream_ref: bundle
                    .current_assertion
                    .realm_stream_head
                    .stream_ref
                    .clone(),
                direction: StreamScanDirection::After(None),
                limit: 100,
            },
            StreamScanResponseBody {
                endpoint_auth_bundles: vec![],
                committed_events: committed,
                readable_floor: Some(ReadableFloor {
                    oldest_position: 0,
                    floor_commit_id: bundle.genesis_commit.commit_id,
                    floor_reason: ReadableFloorReason::StreamStart,
                }),
                truncated: false,
            },
            &freshness,
            &keys,
        )
        .unwrap();
    store.ingest_verified_message_commits(&page).unwrap();
    let visible = vec![serde_json::to_value(&rows[0].event).unwrap()];
    {
        let missing = std::sync::Arc::new(MemorySecureKeyStore::new());
        let _missing = DefaultSecureKeyStoreTestGuard::replace(missing);
        let inaccessible = crate::views::chat::model::poll_cards_from_events_with_sidecar(
            &realm,
            &visible,
            Some(&store),
            Some((&account, "did:web:bob.example", &device)),
        );
        assert!(
            inaccessible.is_empty()
                || inaccessible
                    .iter()
                    .all(|card| card.provisional && card.total_votes() == 0)
        );
    }
    let cards = crate::views::chat::model::poll_cards_from_events_with_sidecar(
        &realm,
        &visible,
        Some(&store),
        Some((&account, "did:web:bob.example", &device)),
    );
    assert_eq!(cards.len(), 1);
    assert!(!cards[0].provisional);
    assert_eq!(
        (
            cards[0].votes_for(0),
            cards[0].votes_for(1),
            cards[0].total_votes()
        ),
        (1, 0, 1)
    );
}

fn strand() -> &'static str {
    "ak:strand:AWXzIPVUImfYgHnXgbHa3_vgjelzSn9R639KPlpGif5c"
}
