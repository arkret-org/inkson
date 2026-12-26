use arkret_identity::RealmAuthorityFreshness;
use arkret_sdk::{
    CommittedEventView, EventId, ReadableFloor, ReadableFloorReason, RealmId, StreamScanDirection,
    StreamScanRequestBody, StreamScanResponseBody,
};

use super::*;
use crate::test_support::committed_event::{
    FixtureStation, fixture_time, verified_realm_fixture_as,
};

const REALM: &str = "ak:realm:ATwcYH9whQqNBoigPl_CUBVI-Uq5clybecpwS8awgc1Q";
const STRAND: &str = "ak:strand:AWXzIPVUImfYgHnXgbHa3_vgjelzSn9R639KPlpGif5c";
const DEVICE: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

fn definition_payload() -> Value {
    json!({"strand_id":STRAND,"track_name":"discussion","content":{
        "kind":"ak.content.poll","body":"Ship?","poll":{
            "kind":"disclosed","max_selection_count":1,"answers":[
                {"option_key":"yes","text":{"kind":"ak.content.text","body":"Yes"}},
                {"option_key":"no","text":{"kind":"ak.content.text","body":"No"}}
            ]
        }
    }})
}

fn response_payload(
    poll: &arkret_sdk::EventId,
    choice: &str,
    prior: Option<&arkret_sdk::EventId>,
) -> Value {
    let mut payload = json!({"strand_id":STRAND,"track_name":"discussion","content":{
        "kind":"ak.content.poll.response","body":"Vote","poll_response":{
            "poll_message_id":arkret_sdk::MessageId::from_event_id(poll),"selections":[choice]
        }
    }});
    if let Some(prior) = prior {
        payload["poll_response_heads"] = json!([{"poll_event_id":poll,"response_event_id":prior}]);
    }
    payload
}

fn verified_page(
    foreign_last_station: bool,
    start_at_poll: bool,
) -> (garth::VerifiedScanPage, Vec<Value>) {
    verified_page_variant(foreign_last_station, start_at_poll, false, false)
}

fn verified_page_variant(
    foreign_last_station: bool,
    start_at_poll: bool,
    invalid_last_head: bool,
    withhold_first_response: bool,
) -> (garth::VerifiedScanPage, Vec<Value>) {
    verified_page_with_edit(
        foreign_last_station,
        start_at_poll,
        invalid_last_head,
        withhold_first_response,
        None,
    )
}

fn verified_page_with_edit(
    foreign_last_station: bool,
    start_at_poll: bool,
    invalid_last_head: bool,
    withhold_first_response: bool,
    edit: Option<&str>,
) -> (garth::VerifiedScanPage, Vec<Value>) {
    let realm = arkret_sdk::RealmId::new(REALM).unwrap();
    let make = |entries| verified_realm_fixture_as(realm.clone(), entries, "alice.example", DEVICE);
    let kind = "ak.message.create".to_owned();
    let (_, _, first) = make(vec![(kind.clone(), definition_payload())]);
    let poll = first[0].event.event_id.clone();
    let response = response_payload(&poll, "yes", None);
    let (_, _, second) = make(vec![
        (kind.clone(), definition_payload()),
        (kind.clone(), response.clone()),
    ]);
    let prior = second[1].event.event_id.clone();
    let mut last_response =
        response_payload(&poll, "no", (!foreign_last_station).then_some(&prior));
    if invalid_last_head {
        last_response["poll_response_heads"] = json!([{
            "poll_event_id": arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [9;32]),
            "response_event_id": prior,
        }]);
    }
    let mut entries = vec![
        (kind.clone(), definition_payload()),
        (kind.clone(), response),
        (kind, last_response),
    ];
    let (mut bundle, mut keys, mut rows) = make(entries.clone());
    if let Some(edit) = edit {
        let target_index = match edit {
            "definition_redact" | "definition_revise" | "close" | "close_pending_target" => 0,
            "close_nonpoll" => 1,
            _ => 2,
        };
        let target = arkret_sdk::MessageId::from_event_id(&rows[target_index].event.event_id);
        let context = json!({"strand_id":STRAND,"created_at":rows[target_index].event.created_at,
            "created_by":rows[target_index].event.actor_id});
        let (kind, payload) = match edit {
            "close" | "close_pending_target" | "close_nonpoll" => (
                "ak.poll.close",
                json!({"strand_id":STRAND,"poll_message_id":target}),
            ),
            "revise" => (
                "ak.message.revise",
                json!({
                    "message_id": target,
                    "creation_context": context,
                    "expected_commit_id": rows[target_index].commit.commit_id,
                    "content": response_payload(&poll, "yes", None)["content"]
                }),
            ),
            "nonpoll" | "definition_revise" => (
                "ak.message.revise",
                json!({
                    "message_id": target,
                    "creation_context": context,
                    "expected_commit_id": rows[target_index].commit.commit_id,
                    "content": {"kind": "ak.content.text", "body": "Vote withdrawn"}
                }),
            ),
            _ => ("ak.message.redact", json!({"message_id":target})),
        };
        let entry = (kind.to_owned(), payload);
        if kind == "ak.poll.close" {
            entries.insert(2, entry);
        } else {
            entries.push(entry);
        }
        (bundle, keys, rows) = make(entries);
    }
    let realm = bundle.current_assertion.realm_id.clone();
    if foreign_last_station {
        let mut actor = rows[2].event.actor_id.as_account_id().unwrap().clone();
        actor.station_id = arkret_sdk::DidCoreId::new(REMOTE_STATION_ID).unwrap();
        let signer = arkret_test_kit::keys::seeded_signer(
            arkret_sdk::Did::new("did:web:alice.example").unwrap(),
            arkret_sdk::DidUrl::new(format!("did:web:alice.example#{DEVICE}")).unwrap(),
        );
        rows[2].event = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
            "ak.message.create",
            rows[2].event.scope_ref.clone(),
            arkret_sdk::ActorId::account(actor),
            serde_json::to_value(&rows[2].event.payload).unwrap(),
        )
        .with_created_at(rows[2].event.created_at)
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        rows[2].commit.event_ref = rows[2].event.event_id.clone();
        rows[2].commit = FixtureStation::did_web().seal_commit(rows[2].commit.clone());
        bundle.current_assertion.realm_stream_head.commit_id = rows[2].commit.commit_id.clone();

        FixtureStation::did_web().reassert_for_nonce(
            &mut bundle,
            arkret_sdk::Base64UrlString::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
                .unwrap(),
            fixture_time(50),
        );
    }
    let visible = rows
        .iter()
        .map(|row| serde_json::to_value(&row.event).unwrap())
        .collect();
    let mut committed = if start_at_poll {
        Vec::new()
    } else {
        vec![CommittedEventView::Full(
            arkret_sdk::CommittedEventFullView {
                event: bundle.genesis_event.clone(),
                commit: bundle.genesis_commit.clone(),
            },
        )]
    };
    committed.extend(rows.into_iter().map(CommittedEventView::Full));
    if withhold_first_response {
        let position = if edit == Some("close_pending_target") {
            1
        } else {
            2
        };
        let row = committed
            .iter_mut()
            .find(|row| row.commit().stream_position == position)
            .unwrap();
        *row = CommittedEventView::Withheld(arkret_sdk::CommittedEventWithheldView {
            commit: row.commit().clone(),
            event_disclosure: arkret_sdk::EventDisclosure {
                status: arkret_sdk::EventDisclosureStatus::Withheld,
            },
        });
    }
    let stream = bundle
        .current_assertion
        .realm_stream_head
        .stream_ref
        .clone();
    let nonce = bundle.current_assertion.nonce.clone();
    let freshness = RealmAuthorityFreshness::new(fixture_time(100), nonce.clone());
    let mut replica = garth::RealmReplica::new(realm.clone());
    replica
        .install_verified_authority(
            &arkret_sdk::RealmAuthorityBundleRequestBody {
                realm_id: realm.clone(),
                nonce,
            },
            bundle,
            &freshness,
            &keys,
        )
        .unwrap();
    let first = committed[0].commit();
    let floor = ReadableFloor {
        oldest_position: first.stream_position,
        floor_commit_id: first.commit_id.clone(),
        floor_reason: if start_at_poll {
            ReadableFloorReason::MembershipJoin
        } else {
            ReadableFloorReason::StreamStart
        },
    };
    let request = StreamScanRequestBody {
        stream_ref: stream,
        direction: StreamScanDirection::After(None),
        limit: 100,
    };
    let page = replica
        .apply_verified_scan(
            &request,
            StreamScanResponseBody {
                endpoint_auth_bundles: vec![],
                committed_events: committed,
                readable_floor: Some(floor),
                truncated: false,
            },
            &freshness,
            &keys,
        )
        .unwrap();
    (page, visible)
}

#[test]
fn local_poll_projection_uses_the_selected_realm() {
    let (page, visible) = verified_page(false, false);
    let realm: RealmId =
        serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap();
    let poll_id: EventId = serde_json::from_value(visible[0]["event_id"].clone()).unwrap();
    let other_realm = RealmId::from_event_id(&poll_id);
    assert_ne!(realm, other_realm);
    let mut store = crate::state::isolated_store_for_tests("poll-selected-realm");
    store.ingest_verified_message_commits(&page).unwrap();
    let state = ClientLocalState {
        raw_operations: vec![crate::state::RawOperationRecord {
            operation_id: poll_id.to_string(),
            realm_id: Some(realm.to_string()),
            received_at: fixture_time(0),
            payload: visible[0].clone(),
        }]
        .into(),
        ..ClientLocalState::default()
    };
    let cards = poll_cards_from_local_state_with_sidecar(&realm, &state, Some(&store), None);
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].votes_for(1), 1);
    assert!(
        poll_cards_from_local_state_with_sidecar(&other_realm, &state, Some(&store), None)
            .is_empty()
    );
}

#[test]
fn verified_poll_revote_survives_reverse_replay_and_durable_reopen() {
    let (page, visible) = verified_page(false, false);
    let realm: RealmId =
        serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap();
    let path = std::env::temp_dir().join(format!("inkson-verified-poll-replay-{}.json", uuid_v7()));
    let mut store = LocalStateStore::with_path(&path);
    store.ingest_verified_message_commits(&page).unwrap();
    store.ingest_verified_message_commits(&page).unwrap();
    let cards = poll_cards_from_events_with_sidecar(&realm, &visible[..1], Some(&store), None);
    assert_eq!(cards.len(), 1);
    assert!(!cards[0].provisional);
    assert_eq!(
        (
            cards[0].votes_for(0),
            cards[0].votes_for(1),
            cards[0].total_votes()
        ),
        (0, 1, 1)
    );
    let actor = page
        .rows()
        .last()
        .unwrap()
        .reducer_input()
        .unwrap()
        .actor_id
        .clone();
    let winner = &cards[0].response_heads[&actor];
    assert_eq!(
        winner.response_event_ref,
        page.rows().last().unwrap().commit().event_ref
    );
    let heads = super::super::poll_submission::verified_poll_response_heads(
        &cards[0],
        cards[0].poll_ref.as_ref().unwrap(),
        &actor,
    )
    .unwrap();
    let operation = crate::messaging::polls::build_poll_vote_op_with_heads(
        realm.as_str(),
        actor.signing_principal_id().unwrap().as_str(),
        STRAND,
        cards[0].poll_ref.as_ref().unwrap().as_str(),
        &["yes".to_owned()],
        heads.clone(),
    )
    .unwrap();
    assert_eq!(operation.payload()["poll_response_heads"], json!(heads));
    let mut state = store.load();
    assert_eq!(state.verified_poll_inputs.len(), 3);
    state.verified_poll_inputs.reverse();
    store.save(state);
    drop(store);
    let reopened = LocalStateStore::with_path(&path);
    assert_eq!(
        poll_cards_from_events_with_sidecar(&realm, &visible[..1], Some(&reopened), None),
        cards
    );
    std::fs::remove_file(path).ok();
}

#[test]
fn poll_created_at_authorized_join_floor_is_complete_and_full_account_partitions_stay_distinct() {
    let (page, visible) = verified_page(true, true);
    let realm: RealmId =
        serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap();
    let mut store = crate::state::isolated_store_for_tests("verified-poll-membership-floor");
    store.ingest_verified_message_commits(&page).unwrap();
    let cards = poll_cards_from_events_with_sidecar(&realm, &visible[..1], Some(&store), None);
    assert_eq!(cards.len(), 1);
    assert!(!cards[0].provisional);
    assert_eq!(
        (
            cards[0].votes_for(0),
            cards[0].votes_for(1),
            cards[0].total_votes()
        ),
        (1, 1, 2)
    );
    assert_eq!(cards[0].response_heads.len(), 2);
}

#[test]
fn shape_only_rows_never_supply_poll_tally_or_revote_heads() {
    let (_page, visible) = verified_page(false, false);
    let realm: RealmId =
        serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap();
    let store = crate::state::isolated_store_for_tests("unverified-poll-timeline");
    let cards = poll_cards_from_events_with_sidecar(&realm, &visible, Some(&store), None);
    assert_eq!(cards.len(), 1);
    assert!(cards[0].provisional);
    assert_eq!(cards[0].total_votes(), 0);
    assert!(cards[0].response_heads.is_empty());
    let actor =
        serde_json::from_value::<arkret_sdk::ActorId>(visible[0]["actor_id"].clone()).unwrap();
    assert!(
        super::super::poll_submission::verified_poll_response_heads(
            &cards[0],
            cards[0].poll_ref.as_ref().unwrap(),
            &actor
        )
        .is_err()
    );
}

#[test]
fn invalid_signed_replacement_head_is_quarantined_and_withheld_history_retracts_the_vote() {
    let (invalid, visible) = verified_page_variant(false, false, true, false);
    let realm: RealmId =
        serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap();
    let mut store = crate::state::isolated_store_for_tests("verified-poll-invalid-head");
    store.ingest_verified_message_commits(&invalid).unwrap();
    let cards = poll_cards_from_events_with_sidecar(&realm, &visible[..1], Some(&store), None);
    assert_eq!((cards[0].votes_for(0), cards[0].votes_for(1)), (1, 0));
    assert_eq!(
        cards[0]
            .response_heads
            .values()
            .next()
            .unwrap()
            .response_event_ref,
        invalid
            .rows()
            .iter()
            .find(|row| row.commit().stream_position == 2)
            .unwrap()
            .commit()
            .event_ref
    );
    let (withheld, visible) = verified_page_variant(false, false, true, true);
    store.ingest_verified_message_commits(&withheld).unwrap();
    let cards = poll_cards_from_events_with_sidecar(&realm, &visible[..1], Some(&store), None);
    assert!(cards[0].provisional);
    assert_eq!(cards[0].total_votes(), 0);
    assert!(cards[0].response_heads.is_empty());
    assert_eq!(store.verified_poll_inputs().len(), 2);
}

#[test]
fn accepted_poll_revisions_and_redactions_rebuild_only_effective_messages() {
    for edit in ["revise", "redact", "nonpoll", "definition_redact"] {
        let (page, visible) = verified_page_with_edit(false, false, false, false, Some(edit));
        let mut store = crate::state::isolated_store_for_tests(&format!("poll-effective-{edit}"));
        store.ingest_verified_message_commits(&page).unwrap();
        let cards = poll_cards_from_events_with_sidecar(
            &serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap(),
            &visible[..1],
            Some(&store),
            None,
        );
        if edit == "definition_redact" {
            assert!(cards.is_empty());
        } else {
            assert_eq!(cards.len(), 1, "{edit}");
            assert!(!cards[0].provisional, "{edit}");
            assert_eq!(
                (cards[0].votes_for(0), cards[0].votes_for(1)),
                if edit == "nonpoll" { (0, 1) } else { (1, 0) },
                "{edit}"
            );
        }
    }
}

#[test]
fn poll_close_applies_at_the_accepted_position_after_original_backfill() {
    let (pending, visible) =
        verified_page_with_edit(false, false, false, true, Some("close_pending_target"));
    let realm = serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap();
    let mut store = crate::state::isolated_store_for_tests("poll-close-backfilled-target");
    store.ingest_verified_message_commits(&pending).unwrap();
    assert!(poll_cards_from_events_with_sidecar(&realm, &visible, Some(&store), None).is_empty());

    let (complete, _) =
        verified_page_with_edit(false, false, false, false, Some("close_pending_target"));
    store.ingest_verified_message_commits(&complete).unwrap();
    let cards = poll_cards_from_events_with_sidecar(&realm, &visible, Some(&store), None);
    assert_eq!(cards.len(), 1);
    assert!(cards[0].closed);
    assert_eq!((cards[0].votes_for(0), cards[0].votes_for(1)), (1, 0));
}

#[test]
fn close_of_nonpoll_and_revisions_of_poll_definitions_leave_the_poll_open() {
    for edit in ["close_nonpoll", "definition_revise"] {
        let (page, visible) = verified_page_with_edit(false, false, false, false, Some(edit));
        let realm = serde_json::from_value(visible[0]["scope_ref"]["realm_id"].clone()).unwrap();
        let mut store = crate::state::isolated_store_for_tests(&format!("poll-not-closed-{edit}"));
        store.ingest_verified_message_commits(&page).unwrap();
        let cards = poll_cards_from_events_with_sidecar(&realm, &visible, Some(&store), None);
        assert_eq!(cards.len(), 1, "{edit}");
        assert!(!cards[0].closed && !cards[0].provisional, "{edit}");
        assert_eq!(
            (cards[0].votes_for(0), cards[0].votes_for(1)),
            (0, 1),
            "{edit}"
        );
    }
}

#[test]
fn closes_at_auto_closes_on_first_strictly_later_stream_commit_and_blocks_expired_local_votes() {
    let definition_with_closes_at = |closes_at: arkret_canonical::Timestamp| {
        let mut payload = definition_payload();
        payload["content"]["poll"]["closes_at"] =
            json!(arkret_sdk::canonical::format_timestamp_canonical(closes_at));
        payload
    };
    let seed_realm = RealmId::new(REALM).unwrap();
    let kind = "ak.message.create".to_owned();
    // Fixture commit positions 1..=4 receive committed_at = fixture_time(51..=54).
    // Setting closes_at = fixture_time(52) keeps position 2 (committed_at == closes_at)
    // eligible, auto-closes at position 3 (unrelated text commit, committed_at > closes_at),
    // and excludes position 4.
    let closes_at = fixture_time(52);
    let (_, _, first) = verified_realm_fixture_as(
        seed_realm.clone(),
        vec![(kind.clone(), definition_with_closes_at(closes_at))],
        "alice.example",
        DEVICE,
    );
    let poll = first[0].event.event_id.clone();
    let vote_at_boundary = response_payload(&poll, "yes", None);
    let (_, _, second) = verified_realm_fixture_as(
        seed_realm.clone(),
        vec![
            (kind.clone(), definition_with_closes_at(closes_at)),
            (kind.clone(), vote_at_boundary.clone()),
        ],
        "alice.example",
        DEVICE,
    );
    let prior = second[1].event.event_id.clone();

    // 1. When the stream head is at position 2 (committed_at == closes_at), the poll stays open.
    {
        let (bundle, keys, rows) = verified_realm_fixture_as(
            seed_realm.clone(),
            vec![
                (kind.clone(), definition_with_closes_at(closes_at)),
                (kind.clone(), vote_at_boundary.clone()),
            ],
            "alice.example",
            DEVICE,
        );
        let realm = bundle.current_assertion.realm_id.clone();
        let visible = vec![serde_json::to_value(&rows[0].event).unwrap()];
        let mut committed = vec![CommittedEventView::Full(
            arkret_sdk::CommittedEventFullView {
                event: bundle.genesis_event.clone(),
                commit: bundle.genesis_commit.clone(),
            },
        )];
        committed.extend(rows.into_iter().map(CommittedEventView::Full));
        let first_commit = committed[0].commit().clone();
        let stream = bundle
            .current_assertion
            .realm_stream_head
            .stream_ref
            .clone();
        let nonce = bundle.current_assertion.nonce.clone();
        let freshness = RealmAuthorityFreshness::new(fixture_time(100), nonce.clone());
        let mut replica = garth::RealmReplica::new(realm.clone());
        replica
            .install_verified_authority(
                &arkret_sdk::RealmAuthorityBundleRequestBody {
                    realm_id: realm.clone(),
                    nonce,
                },
                bundle,
                &freshness,
                &keys,
            )
            .unwrap();
        let page = replica
            .apply_verified_scan(
                &StreamScanRequestBody {
                    stream_ref: stream,
                    direction: StreamScanDirection::After(None),
                    limit: 100,
                },
                StreamScanResponseBody {
                    endpoint_auth_bundles: vec![],
                    committed_events: committed,
                    readable_floor: Some(ReadableFloor {
                        oldest_position: first_commit.stream_position,
                        floor_commit_id: first_commit.commit_id,
                        floor_reason: ReadableFloorReason::StreamStart,
                    }),
                    truncated: false,
                },
                &freshness,
                &keys,
            )
            .unwrap();
        let mut store = crate::state::isolated_store_for_tests("poll-closes-at-equal-boundary");
        store.ingest_verified_message_commits(&page).unwrap();
        let cards = poll_cards_from_events_with_sidecar(&realm, &visible, Some(&store), None);
        assert_eq!(cards.len(), 1);
        assert!(!cards[0].closed);
        assert!(!cards[0].provisional);
        assert_eq!((cards[0].votes_for(0), cards[0].votes_for(1)), (1, 0));
    }

    // 2. An unrelated plain-text commit at position 3 (committed_at > closes_at) closes the poll
    //    and excludes position 4, even when position 4 is withheld.
    {
        let unrelated_text = json!({
            "strand_id": STRAND,
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "Unrelated chatter"}
        });
        let late_vote = response_payload(&poll, "no", Some(&prior));
        let (bundle, keys, rows) = verified_realm_fixture_as(
            seed_realm.clone(),
            vec![
                (kind.clone(), definition_with_closes_at(closes_at)),
                (kind.clone(), vote_at_boundary),
                (kind.clone(), unrelated_text),
                (kind.clone(), late_vote),
            ],
            "alice.example",
            DEVICE,
        );
        let realm = bundle.current_assertion.realm_id.clone();
        let visible = vec![serde_json::to_value(&rows[0].event).unwrap()];
        let mut committed = vec![CommittedEventView::Full(
            arkret_sdk::CommittedEventFullView {
                event: bundle.genesis_event.clone(),
                commit: bundle.genesis_commit.clone(),
            },
        )];
        committed.extend(rows.into_iter().map(CommittedEventView::Full));
        let post_cutoff = committed.last_mut().unwrap();
        *post_cutoff = CommittedEventView::Withheld(arkret_sdk::CommittedEventWithheldView {
            commit: post_cutoff.commit().clone(),
            event_disclosure: arkret_sdk::EventDisclosure {
                status: arkret_sdk::EventDisclosureStatus::Withheld,
            },
        });
        let first_commit = committed[0].commit().clone();
        let stream = bundle
            .current_assertion
            .realm_stream_head
            .stream_ref
            .clone();
        let nonce = bundle.current_assertion.nonce.clone();
        let freshness = RealmAuthorityFreshness::new(fixture_time(100), nonce.clone());
        let mut replica = garth::RealmReplica::new(realm.clone());
        replica
            .install_verified_authority(
                &arkret_sdk::RealmAuthorityBundleRequestBody {
                    realm_id: realm.clone(),
                    nonce,
                },
                bundle,
                &freshness,
                &keys,
            )
            .unwrap();
        let page = replica
            .apply_verified_scan(
                &StreamScanRequestBody {
                    stream_ref: stream,
                    direction: StreamScanDirection::After(None),
                    limit: 100,
                },
                StreamScanResponseBody {
                    endpoint_auth_bundles: vec![],
                    committed_events: committed,
                    readable_floor: Some(ReadableFloor {
                        oldest_position: first_commit.stream_position,
                        floor_commit_id: first_commit.commit_id,
                        floor_reason: ReadableFloorReason::StreamStart,
                    }),
                    truncated: false,
                },
                &freshness,
                &keys,
            )
            .unwrap();
        let mut store = crate::state::isolated_store_for_tests("poll-closes-at-unrelated-cutoff");
        store.ingest_verified_message_commits(&page).unwrap();
        let cards = poll_cards_from_events_with_sidecar(&realm, &visible, Some(&store), None);
        assert_eq!(cards.len(), 1);
        assert!(cards[0].closed);
        assert!(!cards[0].provisional);
        assert!(!cards[0].time_expired_awaiting_commit);
        assert_eq!((cards[0].votes_for(0), cards[0].votes_for(1)), (1, 0));
    }

    // 3. When wall-clock time is past closes_at without any strictly later stream commit, the poll
    //    remains open in projection but blocks local vote authoring.
    {
        let past_closes_at = fixture_time(-300_000_000);
        let station = FixtureStation::did_web();
        let (mut bundle, keys, mut rows) = verified_realm_fixture_as(
            seed_realm,
            vec![(kind, definition_with_closes_at(past_closes_at))],
            "alice.example",
            DEVICE,
        );
        bundle.genesis_commit.committed_at = fixture_time(-300_000_010);
        bundle.genesis_commit = station.seal_commit(bundle.genesis_commit);
        rows[0].commit.previous_commit_ref = Some(bundle.genesis_commit.commit_id.clone());
        rows[0].commit.committed_at = past_closes_at;
        rows[0].commit = station.seal_commit(rows[0].commit.clone());
        bundle.current_assertion.realm_stream_head.commit_id = rows[0].commit.commit_id.clone();

        let nonce = bundle.current_assertion.nonce.clone();
        station.reassert_for_nonce(&mut bundle, nonce.clone(), fixture_time(100));

        let realm = bundle.current_assertion.realm_id.clone();
        let actor = rows[0].event.actor_id.clone();
        let visible = vec![serde_json::to_value(&rows[0].event).unwrap()];
        let committed = vec![
            CommittedEventView::Full(arkret_sdk::CommittedEventFullView {
                event: bundle.genesis_event.clone(),
                commit: bundle.genesis_commit.clone(),
            }),
            CommittedEventView::Full(rows.into_iter().next().unwrap()),
        ];
        let first_commit = committed[0].commit().clone();
        let stream = bundle
            .current_assertion
            .realm_stream_head
            .stream_ref
            .clone();
        let freshness = RealmAuthorityFreshness::new(fixture_time(100), nonce.clone());
        let mut replica = garth::RealmReplica::new(realm.clone());
        replica
            .install_verified_authority(
                &arkret_sdk::RealmAuthorityBundleRequestBody {
                    realm_id: realm.clone(),
                    nonce,
                },
                bundle,
                &freshness,
                &keys,
            )
            .unwrap();
        let page = replica
            .apply_verified_scan(
                &StreamScanRequestBody {
                    stream_ref: stream,
                    direction: StreamScanDirection::After(None),
                    limit: 100,
                },
                StreamScanResponseBody {
                    endpoint_auth_bundles: vec![],
                    committed_events: committed,
                    readable_floor: Some(ReadableFloor {
                        oldest_position: first_commit.stream_position,
                        floor_commit_id: first_commit.commit_id,
                        floor_reason: ReadableFloorReason::StreamStart,
                    }),
                    truncated: false,
                },
                &freshness,
                &keys,
            )
            .unwrap();
        let mut store = crate::state::isolated_store_for_tests("poll-closes-at-awaiting-commit");
        store.ingest_verified_message_commits(&page).unwrap();
        let cards = poll_cards_from_events_with_sidecar(&realm, &visible, Some(&store), None);
        assert_eq!(cards.len(), 1);
        assert!(!cards[0].closed);
        assert!(!cards[0].provisional);
        assert!(cards[0].time_expired_awaiting_commit);
        assert!(
            super::super::poll_submission::verified_poll_response_heads(
                &cards[0],
                cards[0].poll_ref.as_ref().unwrap(),
                &actor,
            )
            .is_err()
        );
    }
}
