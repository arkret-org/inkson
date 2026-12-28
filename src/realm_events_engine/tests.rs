use arkret_wire::CurrentState;
use garth::CursorScope;
use serde_json::json;

use super::*;

#[tokio::test]
async fn retry_backoff_stops_after_route_cancellation() {
    let active = std::cell::Cell::new(true);
    let mut backoff = RetrySchedule::new(Duration::from_secs(10), Duration::from_secs(10));
    let error = garth::Error::Http("cancelled route".into());
    let waiting = async { retry_after(&mut backoff, &|| active.get(), &error).await };
    let cancel = async {
        crate::runtime_helpers::sleep_for(Duration::from_millis(25)).await;
        active.set(false);
    };
    let (continued, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        futures_util::future::join(waiting, cancel).await
    })
    .await
    .expect("route cancellation must not wait for a ten-second reconnect backoff");
    assert!(!continued);
}

const REALM_ID: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
const STRAND_ID: &str = "ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1";
const ACTOR_ID: &str = "ak:did_core:web:alice.example";
const ACTOR_CONTROLLER: &str = "did:web:alice.example";
const DEVICE_ID: &str = "ak:device:01904100-0000-7000-8000-000000000003";

fn collaboration_genesis(salt: &str) -> arkret_sdk::RealmGenesis {
    arkret_sdk::RealmGenesis::new(
        arkret_sdk::RealmPurpose::Collaboration,
        arkret_sdk::GenesisSalt::new(salt).unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
        arkret_sdk::SecurityClass::Standard,
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        arkret_sdk::JoinRule::Invite,
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::Listed,
        None,
        None,
    )
    .unwrap()
}

const GENESIS_SALT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn collaboration_fixture_realm_id() -> arkret_sdk::RealmId {
    crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        arkret_sdk::RealmId::new(REALM_ID).unwrap(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        Vec::new(),
        "alice.example",
        DEVICE_ID,
    )
    .0
    .current_assertion
    .realm_id
}

#[test]
fn holder_pcr_root_is_exact_immutable_genesis_and_never_collaboration_owner() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../arkret/spec/v1/artifacts/fixtures/pcr-genesis-fixture.json"
    ))
    .unwrap();
    let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let genesis = arkret_sdk::RealmGenesis::new(
        arkret_sdk::RealmPurpose::PrincipalControl,
        arkret_sdk::GenesisSalt::new(GENESIS_SALT).unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
        arkret_sdk::SecurityClass::HighAssurance,
        actor.as_account_id().unwrap().station_id.clone(),
        arkret_sdk::JoinRule::Invite,
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::InviteOnly,
        Some(serde_json::from_value(fixture["founding_device_descriptor"].clone()).unwrap()),
        Some(arkret_sdk::ResolutionCommitment {
            did: arkret_sdk::Did::new(ACTOR_CONTROLLER).unwrap(),
            method_history_head: format!("sha256:{}", "a".repeat(64)),
            version_id: "1-fixture".to_owned(),
        }),
    )
    .unwrap();
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_sdk::Did::new(ACTOR_CONTROLLER).unwrap(),
        arkret_sdk::DidUrl::new(format!("{ACTOR_CONTROLLER}#{DEVICE_ID}")).unwrap(),
    );
    let event = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        arkret_sdk::EventKind::RealmCreate.as_str(),
        arkret_sdk::ScopeRef::RealmGenesis,
        actor.clone(),
        json!({"object":genesis}),
    )
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    let realm = event.require_realm_id().unwrap().clone();
    let (mut bundle, ..) =
        crate::test_support::committed_event::verified_realm_fixture_from_genesis(
            &crate::test_support::committed_event::FixtureStation::did_web(),
            event.clone(),
            Vec::new(),
            "alice.example",
            DEVICE_ID,
        );
    bundle.genesis_event = event.clone();
    bundle.genesis_commit.event_ref = event.event_id.clone();
    assert_eq!(
        holder_pcr_root_authorization(&bundle, &realm, &actor)
            .unwrap()
            .as_str(),
        event.event_id.as_str()
    );

    let other_account = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        actor.as_account_id().unwrap().principal_id.clone(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
    ));
    assert!(holder_pcr_root_authorization(&bundle, &realm, &other_account).is_err());
    let other_realm = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    assert!(holder_pcr_root_authorization(&bundle, &other_realm, &actor).is_err());
    let mut wrong_commit = bundle.clone();
    wrong_commit.genesis_commit.stream_position = 1;
    assert!(holder_pcr_root_authorization(&wrong_commit, &realm, &actor).is_err());
    wrong_commit = bundle.clone();
    wrong_commit.genesis_commit.event_ref =
        arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [7; 32]);
    assert!(holder_pcr_root_authorization(&wrong_commit, &realm, &actor).is_err());
    let mut collaboration = bundle;
    collaboration.genesis_event.payload.insert(
        "object".to_owned(),
        json!(collaboration_genesis(GENESIS_SALT)),
    );
    assert!(holder_pcr_root_authorization(&collaboration, &realm, &actor).is_err());
}

fn set_row_value(row: &mut CurrentState, next: serde_json::Value) {
    let CurrentState::Value { value, .. } = row;
    *value = next;
}

#[test]
fn signed_floor_watch_rows_admit_written_null_and_closed_object_but_reject_open_value() {
    use crate::test_support::committed_event::FixtureStation;
    let realm_id = collaboration_fixture_realm_id();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let station = FixtureStation::did_web();
    let chain = |tail: Vec<(String, serde_json::Value)>| {
        crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &station,
            realm_id.clone(),
            json!({"object":collaboration_genesis(GENESIS_SALT)}),
            ordinary_bootstrap_entries(&creator)
                .into_iter()
                .chain(tail)
                .collect(),
            "alice.example",
            DEVICE_ID,
        )
    };
    let strand = strand_create_entry(
        &realm_id,
        &creator,
        crate::test_support::committed_event::fixture_time(8),
    );
    let (_, _, probe) = chain(vec![strand.clone()]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&probe[3].event.event_id);
    for level in [None, Some(arkret_sdk::StrandWatchLevel::All)] {
        let watch = match level {
            Some(level) => {
                arkret_sdk::StrandWatchSetPayload::set(strand_id.clone(), level, Some(true))
            }
            None => arkret_sdk::StrandWatchSetPayload::clear(strand_id.clone()),
        };
        let (bundle, keys, items) = chain(vec![
            strand.clone(),
            ("ak.strand.watch.set".to_owned(), json!(watch)),
        ]);
        let mut snapshot = snapshot_at(
            &bundle,
            &items,
            bundle.current_assertion.signature.created_at,
        );
        station.sign_snapshot(&mut snapshot);
        let request = arkret_sdk::RealmAuthorityBundleRequestBody {
            realm_id: realm_id.clone(),
            nonce: bundle.current_assertion.nonce.clone(),
        };
        let freshness = arkret_identity::RealmAuthorityFreshness::new(
            bundle.current_assertion.signature.created_at + jiff::SignedDuration::from_secs(50),
            request.nonce.clone(),
        );
        let mut replica = RealmReplica::new(realm_id.clone());
        replica
            .install_verified_authority(&request, bundle.clone(), &freshness, &keys)
            .unwrap();
        replica
            .install_verified_current_snapshot_heads(&snapshot, &freshness, &keys)
            .unwrap();
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            &snapshot.visible_stream_heads[0],
            arkret_sdk::HistoryAccess::SinceJoin,
            &snapshot.current_state_entries,
        )
        .unwrap();
        let watch_row = snapshot
            .current_state_entries
            .iter()
            .find(|row| {
                matches!(
                    row,
                    CurrentState::Value {
                        selector: arkret_sdk::CurrentSelector::StrandWatch { .. },
                        ..
                    }
                )
            })
            .unwrap();
        let CurrentState::Value { value, .. } = watch_row;
        assert_eq!(
            *value,
            if level.is_some() {
                json!({"level":"all","level_public":true})
            } else {
                json!(null)
            }
        );
        let mut open_snapshot = snapshot.clone();
        let row = open_snapshot
            .current_state_entries
            .iter_mut()
            .find(|row| {
                matches!(
                    row,
                    CurrentState::Value {
                        selector: arkret_sdk::CurrentSelector::StrandWatch { .. },
                        ..
                    }
                )
            })
            .unwrap();
        set_row_value(
            row,
            json!({"level":"all","level_public":true,"unknown":true}),
        );
        station.sign_snapshot(&mut open_snapshot);
        let mut open_replica = RealmReplica::new(realm_id.clone());
        open_replica
            .install_verified_authority(&request, bundle.clone(), &freshness, &keys)
            .unwrap();
        open_replica
            .install_verified_current_snapshot_heads(&open_snapshot, &freshness, &keys)
            .unwrap();
        assert!(
            validate_signed_floor_rows(
                &realm_id,
                &bundle,
                &open_snapshot.visible_stream_heads[0],
                arkret_sdk::HistoryAccess::SinceJoin,
                &open_snapshot.current_state_entries
            )
            .is_err()
        );
    }
}

#[test]
fn signed_floor_space_cut_requires_closed_structural_siblings_and_acyclic_parents() {
    use arkret_wire::CurrentSelector;
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        vec![(
            "ak.realm.profile".to_owned(),
            json!({"expected_commit_id": null, "profile": {"schema": "ak.schema.realm_profile.v1", "title": "Tail"}}),
        )],
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let snapshot = snapshot_at(
        &bundle,
        &items,
        bundle.current_assertion.signature.created_at,
    );
    let head = &snapshot.visible_stream_heads[0];
    let space_id = arkret_sdk::SpaceId::from_event_id(&items[0].event.event_id);
    let space = arkret_models_collaboration::objects::space::Space::new(
        space_id.clone(),
        realm_id.clone(),
        "board",
        "Board",
        bundle.genesis_event.actor_id.clone(),
    );
    let row = |selector, value| CurrentState::Value {
        selector,
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value,
    };
    let mut rows = snapshot.current_state_entries.clone();
    rows.extend([
        row(
            CurrentSelector::Space {
                space_id: space_id.clone(),
            },
            json!(space),
        ),
        row(
            CurrentSelector::SpaceParent {
                space_id: space_id.clone(),
            },
            json!({"parent_space_id": null}),
        ),
    ]);
    let validate = |rows: &[CurrentState]| {
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            head,
            arkret_sdk::HistoryAccess::SinceJoin,
            rows,
        )
    };
    // These checks exercise the current-value boundary after snapshot authentication.
    validate(&rows).unwrap();
    let mut incomplete = rows.clone();
    incomplete.pop();
    assert!(validate(&incomplete).is_err());
    let mut cyclic = rows.clone();
    let parent_index = cyclic.iter().position(|row| matches!(
        row, CurrentState::Value { selector: CurrentSelector::SpaceParent { space_id: id }, .. } if id == &space_id
    )).unwrap();
    set_row_value(
        &mut cyclic[parent_index],
        json!({"parent_space_id": space_id}),
    );
    assert!(validate(&cyclic).is_err());
    let mut extra = rows.clone();
    set_row_value(
        &mut extra[parent_index],
        json!({"parent_space_id": null, "unexpected": true}),
    );
    assert!(validate(&extra).is_err());
    let mut duplicate = rows.clone();
    duplicate.push(rows.last().unwrap().clone());
    assert!(validate(&duplicate).is_err());
    let mut foreign = rows.clone();
    let metadata_index = foreign.iter().position(|row| matches!(
        row, CurrentState::Value { selector: CurrentSelector::Space { space_id: id }, .. } if id == &space_id
    )).unwrap();
    let mut foreign_space = space;
    foreign_space.realm_id = arkret_sdk::RealmId::from_event_id(&items[0].event.event_id);
    assert_ne!(foreign_space.realm_id, realm_id);
    set_row_value(&mut foreign[metadata_index], json!(foreign_space));
    assert!(validate(&foreign).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn signed_sidecar_history_binds_the_defining_create_and_its_closed_value() {
    use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
    let (snapshot, rows) = private_cut(2);
    let CommittedEventView::Full(original) = &rows[0] else {
        unreachable!()
    };
    snapshot.validate_sidecar_history_create(original).unwrap();
    for (field, invalid) in [
        (
            "id",
            json!(arkret_sdk::RealmId::from_event_id(
                &rows[1].commit().event_ref
            )),
        ),
        (
            "source_realm_id",
            json!(arkret_sdk::RealmId::from_event_id(
                &rows[1].commit().event_ref
            )),
        ),
        ("schema", json!(arkret_sdk::SchemaId::STRAND_V1)),
        ("controller_account_id", json!({"principal_id": ACTOR_ID})),
        ("state", json!("suspended")),
        ("extra", json!(true)),
    ] {
        let mut forged = snapshot.clone();
        let CurrentState::Value { value, .. } = forged.current_state_entries.first_mut().unwrap();
        value[field] = invalid;
        assert!(
            forged.validate_sidecar_history_create(original).is_err(),
            "accepted invalid {field}"
        );
    }
}

#[test]
fn signed_floor_genesis_rows_require_the_verified_genesis_commit_and_closed_value() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let genesis = collaboration_genesis(GENESIS_SALT);
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": genesis}),
        vec![(
            "ak.realm.profile".to_owned(),
            json!({"expected_commit_id": null, "profile": {"schema": "ak.schema.realm_profile.v1", "title": "Tail"}}),
        )],
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let stream_ref = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let head = arkret_wire::CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: 0,
        commit_id: bundle.genesis_commit.commit_id.clone(),
    };
    let genesis_revision = arkret_wire::CurrentRevision {
        commit_id: bundle.genesis_commit.commit_id.clone(),
        stream_position: 0,
    };
    let row = CurrentState::Value {
        selector: arkret_wire::CurrentSelector::RealmGenesis,
        revision: genesis_revision.clone(),
        value: serde_json::to_value(&genesis).unwrap(),
    };
    let root = CurrentState::Value {
        selector: arkret_wire::CurrentSelector::RealmAuthorityRoot,
        revision: genesis_revision,
        value: json!({
            "controller_actor_id": bundle.genesis_event.actor_id,
            "controller_epoch": 0,
            "authority_generation": "0",
            "authority_event_id": realm_id.event_id(),
        }),
    };
    let since_join = arkret_sdk::HistoryAccess::SinceJoin;
    let installed_rows = vec![row.clone(), root.clone()];
    validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &installed_rows).unwrap();

    let mut forged_rows = Vec::new();
    let mut bad_value = row.clone();
    let CurrentState::Value { value, .. } = &mut bad_value;
    value.as_object_mut().unwrap().remove("schema");
    forged_rows.push(vec![bad_value, root.clone()]);
    let mut extra_member = row.clone();
    let CurrentState::Value { value, .. } = &mut extra_member;
    value["unknown"] = json!(true);
    forged_rows.push(vec![extra_member, root.clone()]);
    let mut other_genesis = row.clone();
    set_row_value(
        &mut other_genesis,
        serde_json::to_value(collaboration_genesis(
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA",
        ))
        .unwrap(),
    );
    forged_rows.push(vec![other_genesis, root.clone()]);
    let mut unsupported = row.clone();
    let CurrentState::Value { selector, .. } = &mut unsupported;
    *selector = arkret_wire::CurrentSelector::DeviceGeneration;
    forged_rows.push(vec![unsupported, root.clone()]);
    let mut readable_revision = row.clone();
    let CurrentState::Value { revision, .. } = &mut readable_revision;
    revision.stream_position = 1;
    revision.commit_id = items[0].commit.commit_id.clone();
    forged_rows.push(vec![readable_revision, root.clone()]);
    let mut other_controller = root.clone();
    set_row_value(
        &mut other_controller,
        json!({
            "controller_actor_id": {"kind":"service", "service_id":"ak:did_core:web:wrong.example"},
            "controller_epoch": 0,
            "authority_generation": "0",
            "authority_event_id": realm_id.event_id(),
        }),
    );
    forged_rows.push(vec![row.clone(), other_controller]);
    let mut rotated = root.clone();
    set_row_value(
        &mut rotated,
        json!({
            "controller_actor_id": bundle.genesis_event.actor_id,
            "controller_epoch": 1,
            "authority_generation": "0",
            "authority_event_id": realm_id.event_id(),
        }),
    );
    forged_rows.push(vec![row.clone(), rotated]);
    forged_rows.push(vec![row.clone()]);
    for rows in forged_rows {
        assert!(
            validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &rows).is_err(),
            "{rows:?}"
        );
    }

    // A later registered owner transfer/reset changes this mutable current
    // root. Its immutable Realm genesis projection remains at position 0.
    let later_head = arkret_wire::CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: items[0].commit.stream_position,
        commit_id: items[0].commit.commit_id.clone(),
    };
    for (epoch, generation) in [(1, 0), (0, 1)] {
        let mut advanced = root.clone();
        let CurrentState::Value {
            revision, value, ..
        } = &mut advanced;
        *revision = arkret_wire::CurrentRevision {
            commit_id: later_head.commit_id.clone(),
            stream_position: later_head.stream_position,
        };
        value["controller_epoch"] = json!(epoch);
        value["authority_generation"] = json!(generation.to_string());
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            &later_head,
            since_join,
            &[row.clone(), advanced.clone()],
        )
        .unwrap();
        let CurrentState::Value { value, .. } = &mut advanced;
        value["controller_epoch"] = json!(9_007_199_254_740_992_u64);
        assert!(
            validate_signed_floor_rows(
                &realm_id,
                &bundle,
                &later_head,
                since_join,
                &[row.clone(), advanced]
            )
            .is_err()
        );
    }
}

/// A Direct Conversation is a Collaboration Realm founded with genesis
/// purpose `direct_conversation` (`models/realm-and-space.md` 2.8.2); a
/// control-plane genesis never installs as a collaboration floor.
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn own_station_genesis_persists_role_without_readable_position_zero() {
    use crate::test_support::committed_event::{FixtureStation, fixture_time};
    for purpose in [
        arkret_sdk::RealmPurpose::DirectConversation,
        arkret_sdk::RealmPurpose::Collaboration,
    ] {
        let station = FixtureStation::did_web();
        let direct = purpose == arkret_sdk::RealmPurpose::DirectConversation;
        let genesis = arkret_sdk::RealmGenesis::new(
            purpose,
            arkret_sdk::GenesisSalt::new(GENESIS_SALT).unwrap(),
            arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
            arkret_sdk::SecurityClass::Standard,
            station.service_id().clone(),
            if direct {
                arkret_sdk::JoinRule::Closed
            } else {
                arkret_sdk::JoinRule::Invite
            },
            arkret_sdk::HistoryAccess::SinceJoin,
            if direct {
                arkret_sdk::Discoverability::InviteOnly
            } else {
                arkret_sdk::Discoverability::Listed
            },
            None,
            None,
        )
        .unwrap();
        let signer = arkret_test_kit::keys::seeded_signer(
            arkret_sdk::Did::new("did:web:alice.example").unwrap(),
            arkret_sdk::DidUrl::new(format!("did:web:alice.example#{DEVICE_ID}")).unwrap(),
        );
        let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            station.service_id().clone(),
        ));
        let event = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
            arkret_sdk::EventKind::RealmCreate.as_str(),
            arkret_sdk::ScopeRef::RealmGenesis,
            actor,
            json!({"object": genesis}),
        )
        .with_created_at(fixture_time(0))
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        let realm = event.require_realm_id().unwrap().clone();
        let (mut bundle, _keys, _) =
            crate::test_support::committed_event::verified_realm_fixture_from_genesis(
                &station,
                event.clone(),
                Vec::new(),
                "alice.example",
                DEVICE_ID,
            );
        bundle.genesis_event = event.clone();
        bundle.genesis_commit.event_ref = event.event_id.clone();
        bundle.genesis_commit.authority_ref =
            arkret_sdk::StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone());
        bundle.genesis_commit = station.seal_commit(bundle.genesis_commit);
        bundle.current_assertion.realm_stream_head.commit_id =
            bundle.genesis_commit.commit_id.clone();

        let nonce = bundle.current_assertion.nonce.clone();
        station.reassert_for_nonce(&mut bundle, nonce.clone(), fixture_time(50));
        let stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let mut snapshot = arkret_sdk::RealmStateSnapshot {
            snapshot_id: arkret_sdk::RealmSnapshotId::from_digest([0; 32]),
            realm_id: realm.clone(),
            governance_generation: 0,
            visible_stream_heads: vec![arkret_wire::CommitStreamHead {
                stream_ref: stream.clone(),
                stream_position: 5,
                commit_id: arkret_sdk::StreamCommitId::from_digest([42; 32]),
            }],
            current_state_entries: coland_bootstrap_rows(&bundle, &[]),
            retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
                history_access: arkret_wire::HistoryAccess::SinceJoin,
                stream_floors: vec![arkret_wire::StreamHistoryFloor {
                    stream_ref: stream,
                    oldest_position: 3,
                }],
            },
            created_at: fixture_time(50),
            signature: bundle.genesis_commit.signature.clone(),
        };
        station.sign_snapshot(&mut snapshot);
        let account = event.actor_id.as_account_id().unwrap().clone();
        let (client, server) = crate::transport::own_station_results::test_http::client(
            &account,
            vec![crate::test_support::committed_event::snapshot_response(
                &snapshot,
            )],
        );
        let frame: arkret_sdk::sync::AccountSubscribeFrame = serde_json::from_value(json!({
            "kind": "delta", "cursor": "ak:cursor:YQ",
            "realms_page": {realm.as_str(): {"current": {
                "realm_id": realm, "governance_generation": "0",
                "stream_heads": snapshot.visible_stream_heads,
                "entries": snapshot.current_state_entries.iter().map(|entry| entry.compact_for_realm(&snapshot.realm_id).unwrap()).collect::<Vec<_>>(),
            }}}
        }))
        .unwrap();
        let verified = own_station::account_frame(client, &frame, &mut Default::default())
            .await
            .unwrap();
        server.join().unwrap();
        assert!(
            verified.own_pages().is_empty(),
            "current role needs no readable genesis replay"
        );
        let expected = (purpose == arkret_sdk::RealmPurpose::DirectConversation)
            .then_some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("current-role.json");
        let mut store = crate::state::LocalStateStore::with_path(&path);
        let active = crate::test_support::AccountFixture::new("did:web:alice.example")
            .station(account.station_id.as_str())
            .build();
        store.switch_active_account(&active).unwrap();
        store.save_realm_collaboration_role(
            realm.to_string(),
            Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation),
        );
        store
            .verified_projection_transaction(|store| {
                for (realm, role) in verified.genesis_roles() {
                    store.save_realm_collaboration_role(realm.clone(), *role);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            crate::state::LocalStateStore::with_path(&path)
                .load()
                .realm_collaboration_roles
                .get(realm.as_str())
                .copied(),
            expected
        );
        let mut tampered = snapshot.clone();
        let row = tampered
            .current_state_entries
            .iter_mut()
            .find(|row| {
                matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::RealmGenesis,
                        ..
                    }
                )
            })
            .unwrap();
        let arkret_wire::CurrentState::Value { value, .. } = row;
        let original = value.clone();
        *value = json!({"purpose": "direct_conversation"});
        assert!(serde_json::to_value(&tampered).is_err());
        let row = tampered
            .current_state_entries
            .iter_mut()
            .find(|row| {
                matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::RealmGenesis,
                        ..
                    }
                )
            })
            .unwrap();
        let mut changed = original;
        changed["purpose"] = json!(if direct {
            "collaboration"
        } else {
            "direct_conversation"
        });
        set_row_value(row, changed);
        station.sign_snapshot(&mut tampered);
        let (client, server) = crate::transport::own_station_results::test_http::client(
            &account,
            vec![serde_json::to_value(tampered).unwrap()],
        );
        assert!(
            own_station::account_frame(client, &frame, &mut Default::default())
                .await
                .is_err()
        );
        server.join().unwrap();
    }
}

#[test]
fn signed_floor_genesis_admits_both_collaboration_purposes_only() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    for (purpose, admitted) in [
        (arkret_sdk::RealmPurpose::Collaboration, true),
        (arkret_sdk::RealmPurpose::DirectConversation, true),
        (arkret_sdk::RealmPurpose::PrincipalControl, false),
        (arkret_sdk::RealmPurpose::Sidecar, false),
    ] {
        let genesis = if purpose == arkret_sdk::RealmPurpose::Sidecar {
            Ok(arkret_sdk::RealmGenesis::sidecar(
                arkret_sdk::GenesisSalt::new(GENESIS_SALT).unwrap(),
                arkret_sdk::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
                arkret_sdk::SecurityClass::Standard,
                &arkret_sdk::AccountId::new(
                    arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                    arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                ),
                realm_id.clone(),
            )
            .unwrap())
        } else {
            arkret_sdk::RealmGenesis::new(
                purpose,
                arkret_sdk::GenesisSalt::new(GENESIS_SALT).unwrap(),
                arkret_sdk::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
                arkret_sdk::SecurityClass::Standard,
                arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                arkret_sdk::JoinRule::Invite,
                arkret_sdk::HistoryAccess::SinceJoin,
                arkret_sdk::Discoverability::Listed,
                None,
                None,
            )
        };
        let Ok(genesis) = genesis else {
            assert!(!admitted, "{purpose:?} genesis must be constructible");
            continue;
        };
        let (bundle, ..) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &crate::test_support::committed_event::FixtureStation::did_web(),
            realm_id.clone(),
            json!({"object": genesis}),
            Vec::new(),
            "alice.example",
            DEVICE_ID,
        );
        let realm_id = bundle.current_assertion.realm_id.clone();
        let stream_ref = StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let head = arkret_wire::CommitStreamHead {
            stream_ref: stream_ref.clone(),
            stream_position: 0,
            commit_id: bundle.genesis_commit.commit_id.clone(),
        };
        let revision = arkret_wire::CurrentRevision {
            commit_id: bundle.genesis_commit.commit_id.clone(),
            stream_position: 0,
        };
        let rows = vec![
            CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmGenesis,
                revision: revision.clone(),
                value: serde_json::to_value(&genesis).unwrap(),
            },
            CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmAuthorityRoot,
                revision,
                value: json!({
                        "controller_actor_id": bundle.genesis_event.actor_id,
                        "controller_epoch": 0,
                        "authority_generation": "0",
                "authority_event_id": realm_id.event_id(),
                    }),
            },
        ];
        assert_eq!(
            validate_signed_floor_rows(
                &realm_id,
                &bundle,
                &head,
                arkret_sdk::HistoryAccess::SinceJoin,
                &rows,
            )
            .is_ok(),
            admitted,
            "{purpose:?}"
        );
        // Direct history is fixed by the genesis object. A separate settings
        // row cannot borrow the creation revision, even with the same value.
        let mut with_history = rows.clone();
        let CurrentState::Value { revision, .. } = rows[0].clone();
        with_history.push(CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmSettings,
            revision,
            value: crate::test_support::realm_settings(),
        });
        assert!(
            validate_signed_floor_rows(
                &realm_id,
                &bundle,
                &head,
                arkret_sdk::HistoryAccess::SinceJoin,
                &with_history,
            )
            .is_err(),
            "{purpose:?} genesis cannot cover settings"
        );
        if purpose == arkret_sdk::RealmPurpose::DirectConversation {
            assert!(
                validate_signed_floor_rows(
                    &realm_id,
                    &bundle,
                    &head,
                    arkret_sdk::HistoryAccess::AllHistoryForCurrentMembers,
                    &rows,
                )
                .is_err(),
                "Direct history must not widen"
            );
        }
    }
}

/// Coland discloses the founder's cut after messages and bootstrap facets:
/// alias, plaintext-visible services and each created message's
/// `message_revision` are installable closed rows, and a message must name
/// a Strand present in the same signed cut, including after later updates.
#[test]
fn signed_floor_rows_admit_bootstrap_facets_and_messages_of_earlier_strands() {
    let realm_id = collaboration_fixture_realm_id();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let chain = |tail: Vec<(String, serde_json::Value)>| {
        crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &crate::test_support::committed_event::FixtureStation::did_web(),
            realm_id.clone(),
            json!({"object": collaboration_genesis(GENESIS_SALT)}),
            ordinary_bootstrap_entries(&creator)
                .into_iter()
                .chain(tail)
                .collect(),
            "alice.example",
            DEVICE_ID,
        )
    };
    let strand = strand_create_entry(
        &realm_id,
        &creator,
        crate::test_support::committed_event::fixture_time(8),
    );
    let (_, _, probe) = chain(vec![strand.clone()]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&probe[3].event.event_id);
    let (bundle, _, items) = chain(vec![
        strand,
        default_strand_entry(&strand_id, &probe[1].commit.commit_id),
        message_create_entry(&strand_id, "discussion"),
        (
            "ak.strand.update".to_owned(),
            json!({
                "strand_id": strand_id,
                "expected_commit_id": probe[3].commit.commit_id,
                "patch": {"metadata": {"op": "set", "value": {"title": "Renamed"}}}
            }),
        ),
    ]);
    let head_commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: head_commit.stream_ref.clone(),
        stream_position: head_commit.stream_position,
        commit_id: head_commit.commit_id.clone(),
    };
    let facet = |selector, value| CurrentState::Value {
        selector,
        revision: arkret_wire::CurrentRevision {
            commit_id: items[0].commit.commit_id.clone(),
            stream_position: items[0].commit.stream_position,
        },
        value,
    };
    let mut rows = coland_bootstrap_rows(&bundle, &items[..items.len() - 1]);
    let media_index = rows
        .iter()
        .position(|row| {
            matches!(
                row,
                CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::RealmSettings,
                    ..
                }
            )
        })
        .unwrap();
    let CurrentState::Value { value, .. } = &mut rows[media_index];
    value["media_service"] = json!({
        "service_id": "ak:did_core:web:station.example",
        "foci": [{
            "focus_handle": "call-focus",
            "focus_kind": "livekit",
            "token_endpoint": "https://station.example/token",
            "connect_url": "wss://station.example/rtc"
        }]
    });
    value["plaintext_visible_services"] = json!([{
        "service_id": "ak:did_core:web:station.example",
        "service_kind": "station",
        "purposes": ["search"],
        "data_classes": ["message_content"],
        "visibility": "private_plaintext"
    }]);
    rows.push(facet(
        arkret_wire::CurrentSelector::RealmAlias,
        json!({"tombstone": true}),
    ));
    let since_join = arkret_sdk::HistoryAccess::SinceJoin;
    validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &rows).unwrap();

    let mut updated = rows.clone();
    let row = updated.iter_mut().find(|row| matches!(row,
        CurrentState::Value { selector: arkret_wire::CurrentSelector::Strand { strand_id: id }, .. } if id == &strand_id
    )).unwrap();
    let CurrentState::Value {
        revision, value, ..
    } = row;
    *revision = arkret_wire::CurrentRevision {
        commit_id: head_commit.commit_id.clone(),
        stream_position: head_commit.stream_position,
    };
    value["metadata"]["title"] = json!("Renamed");
    validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &updated).unwrap();

    let message_index = rows
        .iter()
        .position(|row| {
            matches!(
                row,
                CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::MessageRevision { .. },
                    ..
                }
            )
        })
        .unwrap();
    let mut forged = Vec::new();
    for invalid in [
        json!({"service_id": "ak:did_core:web:station.example", "foci": []}),
        json!({"service_id": "ak:did_core:web:station.example", "foci": [], "unknown": true}),
    ] {
        let mut invalid_media = rows.clone();
        let CurrentState::Value { value, .. } = &mut invalid_media[media_index];
        value["media_service"] = invalid;
        forged.push(invalid_media);
    }
    let mut insecure_media = rows.clone();
    let CurrentState::Value { value, .. } = &mut insecure_media[media_index];
    value["media_service"]["foci"][0]["token_endpoint"] = json!("http://station.example/token");
    forged.push(insecure_media);
    let mut unknown_strand = rows.clone();
    let CurrentState::Value { value, .. } = &mut unknown_strand[message_index];
    value["strand_id"] = json!(arkret_sdk::StrandId::from_event_id(
        &bundle.genesis_event.event_id
    ));
    forged.push(unknown_strand);
    let mut open_message = rows.clone();
    let CurrentState::Value { value, .. } = &mut open_message[message_index];
    value["unknown"] = json!(true);
    forged.push(open_message);
    let mut future_message = rows.clone();
    let CurrentState::Value { revision, .. } = &mut future_message[message_index];
    revision.stream_position = head.stream_position + 1;
    forged.push(future_message);
    let mut open_alias = rows.clone();
    let last = open_alias.len() - 1;
    set_row_value(&mut open_alias[last], json!({"tombstone": false}));
    forged.push(open_alias);
    let mut open_services = rows.clone();
    let CurrentState::Value { value, .. } = &mut open_services[media_index];
    value["plaintext_visible_services"][0]["extra"] = json!(true);
    forged.push(open_services);
    for rows in forged {
        assert!(validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &rows).is_err());
    }
}

#[test]
fn signed_floor_call_state_preserves_creation_and_rejects_invalid_current_or_stream() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let creator = crate::test_support::account_actor(ACTOR_ID);
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        ordinary_bootstrap_entries(&creator),
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    };
    let rows_with = |value| {
        let mut rows = coland_bootstrap_rows(&bundle, &items);
        rows.push(CurrentState::Value {
            selector: arkret_wire::CurrentSelector::CallState {
                call_id: arkret_sdk::CallId::from_event_id(&items[1].event.event_id),
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: head.commit_id.clone(),
                stream_position: head.stream_position,
            },
            value,
        });
        rows
    };
    let access = arkret_sdk::HistoryAccess::SinceJoin;
    for value in [
        json!({"from":null,"to":"ringing"}),
        json!({"from":null,"to":"connecting"}),
        json!({"from":"connecting","to":"active"}),
    ] {
        validate_signed_floor_rows(&realm_id, &bundle, &head, access, &rows_with(value)).unwrap();
    }
    for value in [
        json!({"to":"ringing"}),
        json!({"from":null,"to":"active"}),
        json!({"from":"active","to":"failed"}),
        json!({"from":null,"to":"ringing","extra":true}),
        json!({"from":"unknown","to":"active"}),
    ] {
        assert!(
            validate_signed_floor_rows(&realm_id, &bundle, &head, access, &rows_with(value))
                .is_err()
        );
    }
}

#[test]
fn signed_floor_rsvp_keeps_closed_entry_and_stream_binding() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let creator = crate::test_support::account_actor(ACTOR_ID);
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        ordinary_bootstrap_entries(&creator),
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    };
    let mut rows = coland_bootstrap_rows(&bundle, &items[..items.len() - 1]);
    rows.push(CurrentState::Value {
        selector: arkret_wire::CurrentSelector::Rsvp {
            event_ref: arkret_sdk::StrandId::from_event_id(&items[1].event.event_id),
            occurrence: None,
            responder_actor_id: creator,
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value: json!({
            "schedule_basis_event_ids": [bundle.genesis_event.event_id],
            "response": {"status":"accepted"},
        }),
    });
    let access = arkret_sdk::HistoryAccess::SinceJoin;
    validate_signed_floor_rows(&realm_id, &bundle, &head, access, &rows).unwrap();
    for (key, invalid) in [
        ("schedule_basis_event_ids", json!([])),
        ("response", json!({"status":"unknown"})),
        ("encrypted_response", json!({})),
        ("scope_ref", json!({"realm_id": realm_id})),
    ] {
        let mut forged = rows.clone();
        let CurrentState::Value { value, .. } = forged.last_mut().unwrap();
        value[key] = invalid;
        assert!(validate_signed_floor_rows(&realm_id, &bundle, &head, access, &forged).is_err());
    }
    let CurrentState::Value { selector, .. } = rows.last_mut().unwrap();
    let arkret_wire::CurrentSelector::Rsvp { occurrence, .. } = selector else {
        unreachable!()
    };
    *occurrence = Some("2026-10-07T09:00:00Z".to_owned());
    assert!(validate_signed_floor_rows(&realm_id, &bundle, &head, access, &rows).is_err());
}

#[test]
fn signed_floor_agent_interaction_keeps_closed_modes_and_stream_binding() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let controller = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let creator = arkret_sdk::ActorId::account(controller.clone());
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        ordinary_bootstrap_entries(&creator),
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    };
    let agent = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
        controller.station_id.clone(),
    );
    let mut rows = coland_bootstrap_rows(&bundle, &items);
    rows.push(CurrentState::Value {
        selector: arkret_wire::CurrentSelector::AgentInteraction {
            agent_account_id: agent,
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value: json!({
            "controller_account_id": controller,
            "interaction_mode": "public",
        }),
    });
    let access = arkret_sdk::HistoryAccess::SinceJoin;
    for mode in ["public", "private"] {
        let CurrentState::Value { value, .. } = rows.last_mut().unwrap();
        value["interaction_mode"] = json!(mode);
        validate_signed_floor_rows(&realm_id, &bundle, &head, access, &rows).unwrap();
    }
    for (key, invalid) in [
        ("interaction_mode", json!("unknown")),
        ("interaction_mode", serde_json::Value::Null),
        ("controller_account_id", json!({"principal_id": ACTOR_ID})),
        ("scope_ref", json!({"realm_id": realm_id})),
    ] {
        let mut forged = rows.clone();
        let CurrentState::Value { value, .. } = forged.last_mut().unwrap();
        value[key] = invalid;
        assert!(validate_signed_floor_rows(&realm_id, &bundle, &head, access, &forged).is_err());
    }
}

#[test]
fn signed_floor_reactions_admit_active_metadata_without_old_add_bytes() {
    let realm_id = collaboration_fixture_realm_id();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let chain = |tail: Vec<(String, serde_json::Value)>| {
        crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &crate::test_support::committed_event::FixtureStation::did_web(),
            realm_id.clone(),
            json!({"object": collaboration_genesis(GENESIS_SALT)}),
            ordinary_bootstrap_entries(&creator)
                .into_iter()
                .chain(tail)
                .collect(),
            "alice.example",
            DEVICE_ID,
        )
    };
    let strand = strand_create_entry(
        &realm_id,
        &creator,
        crate::test_support::committed_event::fixture_time(8),
    );
    let (_, _, probe) = chain(vec![strand.clone()]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&probe[3].event.event_id);
    let prefix = vec![
        strand,
        default_strand_entry(&strand_id, &probe[1].commit.commit_id),
        message_create_entry(&strand_id, "discussion"),
    ];
    let (_, _, probe) = chain(prefix.clone());
    let message = arkret_sdk::MessageId::from_event_id(&probe.last().unwrap().event.event_id);
    let mut tail = prefix;
    tail.push((
        "ak.reaction.add".to_owned(),
        json!({"target_ref":message,"key":"thumbsup"}),
    ));
    let (bundle, _, items) = chain(tail);
    let accepted = items.last().unwrap();
    let head = arkret_wire::CommitStreamHead {
        stream_ref: accepted.commit.stream_ref.clone(),
        stream_position: accepted.commit.stream_position,
        commit_id: accepted.commit.commit_id.clone(),
    };
    let mut rows = coland_bootstrap_rows(&bundle, &items[..items.len() - 1]);
    rows.push(CurrentState::Value {
        selector: arkret_wire::CurrentSelector::MessageReactions {
            target_ref: message.to_string(),
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value: json!({"entries":[{
            "actor_id":accepted.event.actor_id,"key":"thumbsup",
            "source":{"event_id":accepted.event.event_id,"commit_id":accepted.commit.commit_id,
                "stream_ref":accepted.commit.stream_ref,"stream_position":accepted.commit.stream_position}
        }]}),
    });
    validate_signed_floor_rows(
        &realm_id,
        &bundle,
        &head,
        arkret_sdk::HistoryAccess::SinceJoin,
        &rows,
    )
    .unwrap();
    let active = json!({"actor_id":accepted.event.actor_id,"key":"thumbsup",
        "source":{"event_id":accepted.event.event_id,"commit_id":accepted.commit.commit_id,
            "stream_ref":accepted.commit.stream_ref,"stream_position":accepted.commit.stream_position}});
    let mut future = active.clone();
    future["source"]["stream_position"] = json!(accepted.commit.stream_position + 1);
    for invalid in [
        json!({"assertions":[]}),
        json!({"entries":[active],"count":1}),
        json!({"entries":[active,active]}),
        json!({"entries":[future]}),
        json!({"entries":[{"actor_id":{"principal_id":ACTOR_ID},"key":"thumbsup","source":active["source"]}]}),
    ] {
        let mut forged = rows.clone();
        let CurrentState::Value { value, .. } = forged.last_mut().unwrap();
        *value = invalid;
        assert!(
            validate_signed_floor_rows(
                &realm_id,
                &bundle,
                &head,
                arkret_sdk::HistoryAccess::SinceJoin,
                &forged
            )
            .is_err()
        );
    }
}

#[test]
fn signed_floor_pins_install_the_effective_roster_without_old_events() {
    let realm_id = collaboration_fixture_realm_id();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let chain = |tail: Vec<(String, serde_json::Value)>| {
        crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &crate::test_support::committed_event::FixtureStation::did_web(),
            realm_id.clone(),
            json!({"object": collaboration_genesis(GENESIS_SALT)}),
            ordinary_bootstrap_entries(&creator)
                .into_iter()
                .chain(tail)
                .collect(),
            "alice.example",
            DEVICE_ID,
        )
    };
    let strand = strand_create_entry(
        &realm_id,
        &creator,
        crate::test_support::committed_event::fixture_time(8),
    );
    let (_, _, probe) = chain(vec![strand.clone()]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&probe[3].event.event_id);
    let prefix = vec![
        strand,
        default_strand_entry(&strand_id, &probe[1].commit.commit_id),
        message_create_entry(&strand_id, "discussion"),
    ];
    let (_, _, probe) = chain(prefix.clone());
    let message = arkret_sdk::MessageId::from_event_id(&probe.last().unwrap().event.event_id);
    let mut tail = prefix;
    tail.push((
        "ak.pin.add".to_owned(),
        json!({"pin_scope":{"kind":"realm","id":realm_id},"target_ref":message,"rank":"m"}),
    ));
    let (bundle, _, items) = chain(tail);
    let accepted = items.last().unwrap();
    let head = arkret_wire::CommitStreamHead {
        stream_ref: accepted.commit.stream_ref.clone(),
        stream_position: accepted.commit.stream_position,
        commit_id: accepted.commit.commit_id.clone(),
    };
    let mut rows = coland_bootstrap_rows(&bundle, &items[..items.len() - 1]);
    rows.push(CurrentState::Value {
        selector: arkret_wire::CurrentSelector::Pin {
            pin_scope: arkret_sdk::PinScope::Realm {
                id: realm_id.clone(),
            },
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value: json!({"entries":[{"target_ref":message,"rank":"m"}]}),
    });
    validate_signed_floor_rows(
        &realm_id,
        &bundle,
        &head,
        arkret_sdk::HistoryAccess::SinceJoin,
        &rows,
    )
    .unwrap();
    for invalid in [
        json!({"assertions":[]}),
        json!({"entries":[{"target_ref":message,"rank":"m","pin_scope":{"kind":"strand","id":strand_id}}]}),
        json!({"entries":[],"count":1}),
    ] {
        let mut forged = rows.clone();
        let CurrentState::Value { value, .. } = forged.last_mut().unwrap();
        *value = invalid;
        assert!(
            validate_signed_floor_rows(
                &realm_id,
                &bundle,
                &head,
                arkret_sdk::HistoryAccess::SinceJoin,
                &forged
            )
            .is_err()
        );
    }
}

/// Coland's founder cut after an edit and a retraction: the edited
/// Message's `message_revision` is the revise carrier naming that Message,
/// and a retracted Message is disclosed as its `object_redaction` row, each
/// assertion redacting exactly that Message. A revise naming another
/// Message, an open or foreign redaction and an unsupported object
/// subject reject the whole snapshot. Event crops remain independent of
/// the Message lifecycle and preserve their exact assertion.
#[test]
fn signed_floor_snapshot_installs_message_revise_and_redaction() {
    let realm_id = collaboration_fixture_realm_id();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let chain = |tail: Vec<(String, serde_json::Value)>| {
        crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &crate::test_support::committed_event::FixtureStation::did_web(),
            realm_id.clone(),
            json!({"object": collaboration_genesis(GENESIS_SALT)}),
            ordinary_bootstrap_entries(&creator)
                .into_iter()
                .chain(tail)
                .collect(),
            "alice.example",
            DEVICE_ID,
        )
    };
    let strand = strand_create_entry(
        &realm_id,
        &creator,
        crate::test_support::committed_event::fixture_time(8),
    );
    let (_, _, probe) = chain(vec![strand.clone()]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&probe[3].event.event_id);
    let (bundle, _, items) = chain(vec![
        strand,
        default_strand_entry(&strand_id, &probe[1].commit.commit_id),
        message_create_entry(&strand_id, "discussion"),
        message_create_entry(&strand_id, "discussion"),
    ]);
    let head_commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: head_commit.stream_ref.clone(),
        stream_position: head_commit.stream_position,
        commit_id: head_commit.commit_id.clone(),
    };
    let mut rows = coland_bootstrap_rows(&bundle, &items);
    let message_index = rows
        .iter()
        .position(|row| {
            matches!(
                row,
                CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::MessageRevision { .. },
                    ..
                }
            )
        })
        .unwrap();
    let CurrentState::Value {
        selector: arkret_wire::CurrentSelector::MessageRevision { message_id },
        ..
    } = rows[message_index].clone()
    else {
        unreachable!()
    };
    set_row_value(
        &mut rows[message_index],
        json!({
            "message_id": message_id,
            "expected_commit_id": head.commit_id,
            "creation_context":{"strand_id":strand_id,"created_by":items.last().unwrap().event.actor_id,"created_at":items.last().unwrap().event.created_at},
            "content": {"kind": "ak.content.text", "body": "edited", "format": "plain"}
        }),
    );
    let retracted = arkret_sdk::MessageId::from_event_id(&items.last().unwrap().event.event_id);
    assert_ne!(message_id, retracted);
    let redaction_tag = format!("{}:0", items.last().unwrap().event.event_id);
    let redaction = |target: &str, value: serde_json::Value| CurrentState::Value {
        selector: arkret_wire::CurrentSelector::ObjectRedaction {
            target_ref: target.to_owned(),
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value,
    };
    rows.push(redaction(
        retracted.as_str(),
        json!({"assertions": [{
            "tag_id": redaction_tag,
            "value": {"message_id": retracted, "reason": "retracted"}
        }]}),
    ));
    let since_join = arkret_sdk::HistoryAccess::SinceJoin;
    validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &rows).unwrap();

    let redaction_index = rows.len() - 1;
    let mut forged = Vec::new();
    let mut foreign_revision = rows.clone();
    let CurrentState::Value { value, .. } = &mut foreign_revision[message_index];
    value["message_id"] = json!(retracted);
    forged.push(foreign_revision);
    let mut open_revision = rows.clone();
    let CurrentState::Value { value, .. } = &mut open_revision[message_index];
    value["unknown"] = json!(true);
    forged.push(open_revision);
    let mut foreign_redaction = rows.clone();
    set_row_value(
        &mut foreign_redaction[redaction_index],
        json!({"assertions": [{
            "tag_id": redaction_tag,
            "value": {"message_id": message_id}
        }]}),
    );
    forged.push(foreign_redaction);
    let mut open_redaction = rows.clone();
    set_row_value(
        &mut open_redaction[redaction_index],
        json!({"assertions": [{
            "tag_id": redaction_tag,
            "value": {"message_id": retracted}
        }], "redaction_event_id": redaction_tag}),
    );
    forged.push(open_redaction);
    let mut empty_redaction = rows.clone();
    set_row_value(
        &mut empty_redaction[redaction_index],
        json!({"assertions": []}),
    );
    forged.push(empty_redaction);
    let mut event_subject = rows.clone();
    let event_target = items.last().unwrap().event.event_id.to_string();
    event_subject[redaction_index] = redaction(
        &event_target,
        json!({"assertions": [{
            "tag_id": redaction_tag,
            "value": {"target_ref": event_target}
        }]}),
    );
    validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &event_subject).unwrap();
    let mut wrong_event_target = event_subject.clone();
    set_row_value(
        &mut wrong_event_target[redaction_index],
        json!({"assertions":[{
            "tag_id":redaction_tag,"value":{"target_ref":items[4].event.event_id}
        }]}),
    );
    forged.push(wrong_event_target);
    let mut event_with_message_payload = event_subject.clone();
    set_row_value(
        &mut event_with_message_payload[redaction_index],
        json!({"assertions":[{
            "tag_id":redaction_tag,"value":{"message_id":retracted}
        }]}),
    );
    forged.push(event_with_message_payload);
    let mut unsupported_subject = event_subject;
    let target =
        arkret_wire::SpaceId::from_event_id(&items.last().unwrap().event.event_id).to_string();
    unsupported_subject[redaction_index] = redaction(
        &target,
        json!({"assertions":[{
            "tag_id":redaction_tag,"value":{"target_ref":target}
        }]}),
    );
    forged.push(unsupported_subject);
    for rows in forged {
        assert!(
            validate_signed_floor_rows(&realm_id, &bundle, &head, since_join, &rows).is_err(),
            "{rows:?}"
        );
    }
}

#[test]
fn signed_floor_reactions_require_message_identity_without_a_body_row() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        ordinary_bootstrap_entries(&creator),
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    };
    let target = arkret_sdk::MessageId::from_event_id(&items[1].event.event_id);
    let value = json!({"entries":[]});
    let mut rows = coland_bootstrap_rows(&bundle, &items);
    rows.push(CurrentState::Value {
        selector: arkret_wire::CurrentSelector::MessageReactions {
            target_ref: target.to_string(),
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value: value.clone(),
    });
    let validate = |rows: &[CurrentState]| {
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            &head,
            arkret_sdk::HistoryAccess::SinceJoin,
            rows,
        )
    };
    // Pages no longer contain Message bodies. This checks the structural
    // selector only. The governor must verify target visibility at issuance.
    assert!(validate(&rows).is_ok());
    let mut unsupported = rows.clone();
    let CurrentState::Value { selector, .. } = unsupported.last_mut().unwrap();
    *selector = arkret_wire::CurrentSelector::MessageReactions {
        target_ref: items[1].event.event_id.to_string(),
    };
    assert!(validate(&unsupported).is_err());
}

#[test]
fn signed_floor_pin_entries_are_closed_and_scope_bound() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        ordinary_bootstrap_entries(&creator),
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    };
    let event_id = &items[2].event.event_id;
    let target = arkret_sdk::MessageId::from_event_id(&items[1].event.event_id);
    let validate = |rows: &[CurrentState]| {
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            &head,
            arkret_sdk::HistoryAccess::SinceJoin,
            rows,
        )
    };
    let scope = arkret_wire::PinScope::Realm {
        id: realm_id.clone(),
    };
    let entry = json!({"target_ref":target,"rank":"a0"});
    let mut rows = coland_bootstrap_rows(&bundle, &items);
    rows.push(CurrentState::Value {
        selector: arkret_wire::CurrentSelector::Pin { pin_scope: scope },
        revision: arkret_wire::CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: head.stream_position,
        },
        value: json!({"entries":[entry]}),
    });
    validate(&rows).unwrap();
    for bad in [
        json!({"entries":[entry,entry]}),
        json!({"entries":[{"target_ref":target}]}),
        json!({"entries":[{"target_ref":target,"rank":"!"}]}),
        json!({"entries":[{"target_ref":"hidden","rank":"a0"}]}),
        json!({"entries":[{"target_ref":target,"rank":"a0","note":"plaintext"}]}),
        json!({"assertions":[{"tag_id":format!("{event_id}:0"),"value":entry}]}),
    ] {
        let mut forged = rows.clone();
        set_row_value(forged.last_mut().unwrap(), bad);
        assert!(validate(&forged).is_err());
    }
    for hidden_scope in [
        arkret_wire::PinScope::Realm {
            id: arkret_sdk::RealmId::from_event_id(event_id),
        },
        arkret_wire::PinScope::Strand {
            id: arkret_sdk::StrandId::from_event_id(event_id),
        },
        arkret_wire::PinScope::Space {
            id: arkret_sdk::SpaceId::from_event_id(event_id),
        },
    ] {
        let mut hidden = rows.clone();
        let CurrentState::Value { selector, .. } = hidden.last_mut().unwrap();
        *selector = arkret_wire::CurrentSelector::Pin {
            pin_scope: hidden_scope,
        };
        assert!(validate(&hidden).is_err());
    }
    let mut empty = rows;
    set_row_value(empty.last_mut().unwrap(), json!({"entries": []}));
    validate(&empty).unwrap();
}

/// A restricted founder Realm: the Station evaluated the join policy at
/// admission, so its signed bundle and restricted join rule install; a
/// restricted rule without an automatic gate in that bundle does not.
#[test]
fn signed_floor_rows_admit_a_join_policy_and_its_restricted_join_rule() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        ordinary_bootstrap_entries(&creator),
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let head_commit = &items.last().unwrap().commit;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: head_commit.stream_ref.clone(),
        stream_position: head_commit.stream_position,
        commit_id: head_commit.commit_id.clone(),
    };
    let since_join = arkret_sdk::HistoryAccess::SinceJoin;
    let rows_with = |join_policy: Option<serde_json::Value>, rule: &str| {
        let mut rows = coland_bootstrap_rows(&bundle, &items);
        for row in &mut rows {
            let CurrentState::Value {
                selector, value, ..
            } = row;
            match selector {
                arkret_wire::CurrentSelector::RealmSettings => {
                    value["join_rule"] = json!(rule);
                    if let Some(join_policy) = &join_policy {
                        value["policy_components"]["join_policy"] = join_policy.clone();
                    }
                }
                _ => {}
            }
        }
        rows
    };
    let claim_gate = json!({"gates": [{
        "gate_key": "employee",
        "kind": "claim_required",
        "required_claims": ["employee"],
        "trusted_issuer_ids": ["ak:did_core:web:issuer.example"]
    }], "combinator": "all"});
    let hard_only = json!({"gates": [{
        "gate_key": "cooldown",
        "kind": "cooldown",
        "min_interval_since_leave_ms": 86_400_000
    }], "combinator": "all"});
    for (join_policy, rule) in [
        (Some(claim_gate.clone()), "restricted"),
        (Some(claim_gate.clone()), "knock_restricted"),
        (Some(hard_only.clone()), "invite"),
        (None, "invite"),
    ] {
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            &head,
            since_join,
            &rows_with(join_policy, rule),
        )
        .unwrap();
    }
    for (join_policy, rule) in [
        (None, "restricted"),
        (Some(hard_only), "knock_restricted"),
        (
            Some(json!({"gates": [], "combinator": "all", "extra": 1})),
            "invite",
        ),
    ] {
        assert!(
            validate_signed_floor_rows(
                &realm_id,
                &bundle,
                &head,
                since_join,
                &rows_with(join_policy, rule),
            )
            .is_err(),
            "{rule}"
        );
    }
}

pub(in crate::realm_events_engine) fn coland_bootstrap_rows(
    bundle: &arkret_sdk::RealmAuthorityBundle,
    items: &[arkret_sdk::CommittedEventFullView],
) -> Vec<CurrentState> {
    use arkret_wire::CurrentSelector;
    let row = |selector, commit: &arkret_sdk::StreamCommit, value| CurrentState::Value {
        selector,
        revision: arkret_wire::CurrentRevision {
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
        },
        value,
    };
    let genesis = serde_json::to_value(&bundle.genesis_event.payload).unwrap();
    let mut genesis_value = genesis["object"].clone();
    genesis_value["schema"] = json!(arkret_wire::SchemaId::REALM_GENESIS_V1);
    let mut rows = vec![
        row(
            CurrentSelector::RealmGenesis,
            &bundle.genesis_commit,
            genesis_value,
        ),
        row(
            CurrentSelector::RealmAuthorityRoot,
            &bundle.genesis_commit,
            json!({
                "controller_actor_id": bundle.genesis_event.actor_id,
                "controller_epoch": 0,
                "authority_generation": "0",
            "authority_event_id": bundle.current_assertion.realm_id.event_id(),
            }),
        ),
    ];
    for item in items {
        let payload = serde_json::to_value(&item.event.payload).unwrap();
        let commit = &item.commit;
        if item.event.kind == arkret_wire::EventKind::RealmSettingsUpdate {
            rows.retain(|entry| {
                !matches!(
                    entry,
                    arkret_wire::CurrentState::Value {
                        selector: CurrentSelector::RealmSettings,
                        ..
                    }
                )
            });
        }
        rows.push(match item.event.kind.as_str() {
            "ak.realm.profile" => row(
                CurrentSelector::RealmProfile,
                commit,
                payload["profile"].clone(),
            ),
            "ak.realm.settings.update" => row(
                CurrentSelector::RealmSettings,
                commit,
                payload["settings"].clone(),
            ),
            "ak.member.state" => row(
                CurrentSelector::MemberState {
                    actor_id: serde_json::from_value(payload["member_actor_id"].clone()).unwrap(),
                },
                commit,
                json!({"membership": "join"}),
            ),
            "ak.sidecar.create" => {
                let realm_id = arkret_sdk::RealmId::from_event_id(&item.event.event_id);
                let sidecar = arkret_sdk::Sidecar {
                    id: realm_id.clone(),
                    schema: arkret_sdk::SchemaId::SIDECAR_V1.to_owned(),

                    source_realm_id: serde_json::from_value(payload["source_realm_id"].clone())
                        .expect("signed Sidecar source"),
                    controller_account_id: item.event.actor_id.as_account_id().unwrap().clone(),
                    state: arkret_sdk::SidecarState::Active,
                    state_changed_at: None,
                    created_at: item.event.created_at,
                    updated_at: None,
                };
                row(
                    CurrentSelector::Sidecar { realm_id },
                    commit,
                    json!(sidecar),
                )
            }
            "ak.strand.create" => {
                let strand_id = arkret_sdk::StrandId::from_event_id(&item.event.event_id);
                let mut value = payload["object"].clone();
                value["id"] = json!(strand_id);
                value["state"] = json!("active");
                row(CurrentSelector::Strand { strand_id }, commit, value)
            }
            "ak.strand.watch.set" => {
                let watch: arkret_sdk::StrandWatchSetPayload =
                    serde_json::from_value(payload).unwrap();
                let value = match watch.level {
                    Some(level) => {
                        arkret_sdk::StrandWatchValue::Set(arkret_sdk::StrandWatchExpectedValue {
                            level,
                            level_public: watch.level_public,
                        })
                    }
                    None => arkret_sdk::StrandWatchValue::Cleared(()),
                };
                row(
                    CurrentSelector::StrandWatch {
                        strand_id: watch.strand_id,
                        watcher_actor_id: item.event.actor_id.clone(),
                    },
                    commit,
                    json!(value),
                )
            }
            // Coland's `message_revision` writer: the create payload at
            // the Event-derived MessageId.
            "ak.message.create" => row(
                CurrentSelector::MessageRevision {
                    message_id: arkret_sdk::MessageId::from_event_id(&item.event.event_id),
                },
                commit,
                payload,
            ),
            other => panic!("{other} is outside the Coland bootstrap cut"),
        });
    }
    rows
}

fn ordinary_bootstrap_entries(creator: &arkret_sdk::ActorId) -> Vec<(String, serde_json::Value)> {
    vec![
        (
            "ak.realm.profile".to_owned(),
            json!({"expected_commit_id": null, "profile": {"schema": "ak.schema.realm_profile.v1", "title": "Bootstrap"}}),
        ),
        (
            "ak.realm.settings.update".to_owned(),
            json!({"expected_commit_id":null,"settings":crate::test_support::realm_settings()}),
        ),
        (
            "ak.member.state".to_owned(),
            json!({
                "realm_id": REALM_ID,
                "member_actor_id": creator,
                "membership": "join",
                "reason": "creator_membership"
            }),
        ),
    ]
}

fn account_scope() -> garth::CursorScope {
    garth::CursorScope::Account {
        service_id: None,
        actor_id: arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )),
        device_id: arkret_sdk::DeviceId::new(DEVICE_ID).unwrap(),
    }
}

#[test]
fn creator_current_cut_replay_forks_authority_before_genesis_scan() {
    use crate::test_support::committed_event::FixtureStation;
    let realm = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let owner = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let station = FixtureStation::did_web();
    let (bundle, keys, items) =
        crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &station,
            realm.clone(),
            json!({"object": collaboration_genesis(GENESIS_SALT)}),
            ordinary_bootstrap_entries(&owner),
            "alice.example",
            DEVICE_ID,
        );
    let realm = bundle.current_assertion.realm_id.clone();
    let request = arkret_sdk::RealmAuthorityBundleRequestBody {
        realm_id: realm.clone(),
        nonce: bundle.current_assertion.nonce.clone(),
    };
    let freshness = arkret_identity::RealmAuthorityFreshness::new(
        bundle.current_assertion.signature.created_at + jiff::SignedDuration::from_secs(50),
        request.nonce.clone(),
    );
    let mut snapshot = snapshot_at(
        &bundle,
        &items,
        bundle.current_assertion.signature.created_at,
    );
    station.sign_snapshot(&mut snapshot);
    let mut replica = RealmReplica::new(realm.clone());
    replica
        .install_verified_authority(&request, bundle.clone(), &freshness, &keys)
        .unwrap();
    replica
        .install_verified_current_snapshot_heads(&snapshot, &freshness, &keys)
        .unwrap();
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let scan = StreamScanRequestBody {
        stream_ref: stream.clone(),
        direction: arkret_sdk::StreamScanDirection::After(None),
        limit: 200,
    };
    let outcome = arkret_sdk::StreamScanResponseBody {
        endpoint_auth_bundles: vec![],
        committed_events: std::iter::once(arkret_sdk::CommittedEventFullView {
            event: bundle.genesis_event.clone(),
            commit: bundle.genesis_commit.clone(),
        })
        .chain(items)
        .map(CommittedEventView::Full)
        .collect(),
        readable_floor: Some(arkret_sdk::ReadableFloor {
            oldest_position: 0,
            floor_commit_id: bundle.genesis_commit.commit_id.clone(),
            floor_reason: arkret_sdk::ReadableFloorReason::StreamStart,
        }),
        truncated: false,
    };
    assert!(
        replica
            .apply_verified_scan(&scan, outcome.clone(), &freshness, &keys)
            .is_err()
    );
    let mut replay = replica.fork_verified_authority().unwrap();
    let mut forged = outcome.clone();
    let CommittedEventView::Full(last) = forged.committed_events.last_mut().unwrap() else {
        unreachable!()
    };
    last.commit.signature.signature = arkret_sdk::Base64UrlString::new("AA").unwrap();
    assert!(
        replay
            .apply_verified_scan(&scan, forged, &freshness, &keys)
            .is_err()
    );
    let page = replay
        .apply_verified_scan(&scan, outcome, &freshness, &keys)
        .unwrap();
    assert!(!page.rows().is_empty());
    assert_eq!(
        replay.verified_head(&stream),
        snapshot
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == stream)
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn verified_native_sidecar_prefix_survives_restart_and_requires_the_signed_head() {
    use crate::state::LocalStateStore;
    let _guard = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let (native, first, next, missing_tail, page, tail_page, mls_current, _session) =
        own_live::sidecar_tests::verified_prefix().await;
    let actor = native[0].event.actor_id.clone();
    let controller = actor.as_account_id().unwrap().clone();
    let sidecar = arkret_sdk::RealmId::from_event_id(&native[0].event.event_id);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let stream = native[0].commit.stream_ref.clone();
    let source_realm: arkret_sdk::RealmId =
        serde_json::from_value(native[0].event.payload["object"]["source_realm_id"].clone())
            .unwrap();
    let source_strand =
        serde_json::from_value(native[2].event.payload["source_context_ref"]["strand_id"].clone())
            .unwrap();
    let directory = std::env::temp_dir().join(format!(
        "inkson-sidecar-replay-{}",
        crate::operation::uuid_v7()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("state.json");
    fn open(path: impl AsRef<std::path::Path>) -> LocalStateStore {
        let mut store = LocalStateStore::with_path(path.as_ref());
        if store.active_authority().is_none() {
            let anchor = crate::test_support::committed_event::endpoint_anchor();
            let account = crate::test_support::AccountFixture::new(anchor.resolution.did.as_str())
                .station(anchor.account.station_id.as_str())
                .device(anchor.device_id.as_str())
                .build();
            store.switch_active_account(&account).unwrap();
        }
        store
    }
    let mut store = open(&path);
    let snapshot = first;
    store
        .install_verified_sidecar_current(&VerifiedCurrentSnapshot {
            snapshot: snapshot.clone(),
        })
        .unwrap();
    assert!(store.verified_sidecar_inputs(sidecar.as_str()).is_err());
    assert!(store.current_mls_group_for_scope(&scope).is_none());
    let checkpoint_scope = garth::CursorScope::Account {
        service_id: None,
        actor_id: actor.clone(),
        device_id: crate::test_support::committed_event::endpoint_anchor()
            .device_id
            .clone(),
    };
    let old_checkpoint = garth::AccountCursorCheckpoint {
        cursor: "ak:cursor:verified-sidecar-old-cut".to_owned(),
        station_cas: garth::StationCasProjection::default(),
    };
    store
        .verified_projection_transaction(|store| {
            store.ingest_verified_message_history(&page)?;
            store
                .save_account_checkpoint(&checkpoint_scope, old_checkpoint.clone())
                .map_err(|error| error.to_string())
        })
        .unwrap();
    store.flush().unwrap();
    assert!(std::fs::read_dir(&directory).unwrap().next().is_some());
    drop(store);
    let mut reopened = open(&path);
    assert_eq!(
        reopened.current_mls_group_for_scope(&scope),
        Some(mls_current.clone())
    );
    let group_id = scope.canonical_mls_group_id().unwrap();
    let checkpoint = garth::mls::checkpoint::encrypt_state(
        sidecar.as_str(),
        group_id.as_str(),
        0,
        b"provider state",
        "test-secret",
        &[7; 16],
    );
    reopened
        .install_accepted_mls_transition(&scope, checkpoint, &native[0].event.event_id)
        .unwrap();
    assert_eq!(
        reopened.mls_scopes_needing_tail_recovery(),
        vec![scope.clone()]
    );
    assert_eq!(
        reopened
            .verified_sidecar_for_source(&controller, source_realm.as_str(), &source_strand)
            .unwrap()
            .unwrap()
            .id,
        sidecar
    );
    let other_strand = arkret_sdk::StrandId::from_event_id(&native[0].event.event_id);
    assert!(
        reopened
            .verified_sidecar_for_source(&controller, source_realm.as_str(), &other_strand)
            .unwrap()
            .is_none()
    );
    let mut other_station = controller.clone();
    other_station.station_id = arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(
        reopened
            .verified_sidecar_for_source(&other_station, source_realm.as_str(), &source_strand)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reopened
            .verified_sidecar_inputs(sidecar.as_str())
            .unwrap()
            .1[sidecar.as_str()],
        native[..3]
    );
    let old = snapshot;
    let snapshot = next;
    let before_new_cut = reopened.load();
    let prior_position = reopened
        .verified_sidecar_inputs(sidecar.as_str())
        .unwrap()
        .1[sidecar.as_str()]
    .last()
    .unwrap()
    .commit
    .stream_position;
    let stream_kind = serde_json::to_value(&stream).unwrap()["kind"].clone();
    let position = |candidate: &arkret_sdk::RealmStateSnapshot| {
        candidate
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == stream)
            .unwrap()
            .stream_position
    };
    let missing_position = position(&missing_tail);
    let next_position = position(&snapshot);
    assert_eq!(missing_position.checked_sub(prior_position), Some(2));
    assert_eq!(next_position.checked_sub(prior_position), Some(1));
    assert!(!reopened.has_pending_sidecar_history(sidecar.as_str()));
    let missing_before = serde_json::to_value(reopened.load()).unwrap();
    let mut missing_staged = false;
    let missing_result = reopened.verified_projection_transaction(|store| {
        store.install_verified_sidecar_current(&VerifiedCurrentSnapshot {
            snapshot: missing_tail.clone(),
        })?;
        store
            .save_account_checkpoint(
                &checkpoint_scope,
                garth::AccountCursorCheckpoint {
                    cursor: "ak:cursor:c2lkZWNhci1wb3NpdGlvbi0y".into(),
                    station_cas: garth::StationCasProjection::default(),
                },
            )
            .map_err(|error| error.to_string())?;
        missing_staged = true;
        store
            .sidecar_history_at_snapshot(&missing_tail)
            .map_err(|error| error.to_string())?;
        Ok(())
    });
    assert!(missing_result.is_err());
    assert!(
        missing_staged,
        "the refusal must come from missing authenticated history"
    );
    assert_eq!(
        serde_json::to_value(reopened.load()).unwrap(),
        missing_before
    );
    let missing_reload = open(&path);
    assert_eq!(
        serde_json::to_value(missing_reload.load()).unwrap(),
        missing_before
    );
    println!(
        "SYNC_CHECKPOINT_CASE {}",
        json!({
            "case_id":"sidecar_missing_tail_does_not_install_newer_current_or_checkpoint", "assertions":5,
            "stream_kind":stream_kind, "candidate_position":missing_position,
            "prior_position":prior_position, "durable":missing_result.is_ok(),
            "checkpoint_advanced":missing_reload.load().sync_cursor != before_new_cut.sync_cursor
        })
    );
    let incomplete_cut = reopened.verified_projection_transaction(|store| {
        store.install_verified_sidecar_current(&VerifiedCurrentSnapshot {
            snapshot: snapshot.clone(),
        })?;
        store
            .sidecar_history_at_snapshot(&snapshot)
            .map_err(|error| error.to_string())?;
        Ok(())
    });
    assert!(incomplete_cut.is_err());
    assert_eq!(
        serde_json::to_value(reopened.load()).unwrap(),
        serde_json::to_value(&before_new_cut).unwrap()
    );
    assert_eq!(
        reopened.load_account_checkpoint(&checkpoint_scope).unwrap(),
        Some(old_checkpoint.clone())
    );
    reopened
        .install_verified_sidecar_current(&VerifiedCurrentSnapshot {
            snapshot: snapshot.clone(),
        })
        .unwrap();
    assert!(reopened.verified_sidecar_inputs(sidecar.as_str()).is_err());
    assert!(reopened.has_pending_sidecar_history(sidecar.as_str()));
    assert!(
        reopened
            .install_verified_sidecar_current(&VerifiedCurrentSnapshot {
                snapshot: old.clone(),
            })
            .is_err()
    );
    assert!(reopened.current_mls_group_for_scope(&scope).is_none());
    assert!(reopened.mls_scopes_needing_tail_recovery().is_empty());
    assert!(
        reopened
            .verified_sidecar_for_source(&controller, source_realm.as_str(), &source_strand)
            .is_err()
    );
    let page = tail_page;
    let mut live_follow = open(directory.join("live-follow.json"));
    live_follow.save(before_new_cut.clone());
    let previous_current = live_follow.load().verified_sidecar_current;
    live_follow.ingest_verified_message_history(&page).unwrap();
    assert_eq!(
        live_follow.load().verified_sidecar_current,
        previous_current,
        "history alone must not replace the accepted current original"
    );
    assert_eq!(
        live_follow
            .verified_sidecar_inputs(sidecar.as_str())
            .unwrap()
            .1[sidecar.as_str()],
        native[..3],
        "the old complete cut still exposes only its exact prefix"
    );
    let live_follow = own_live::tests::refresh_fixture_accepted_sidecar_current(
        live_follow,
        &snapshot,
        &controller,
        &native[3].commit,
    )
    .await;
    assert_eq!(
        live_follow
            .verified_sidecar_inputs(sidecar.as_str())
            .unwrap()
            .1[sidecar.as_str()],
        native
    );
    reopened.ingest_verified_message_history(&page).unwrap();
    assert!(!reopened.has_pending_sidecar_history(sidecar.as_str()));
    let mut ahead = open(directory.join("ahead.json"));
    ahead.save(before_new_cut.clone());
    ahead.ingest_verified_message_history(&page).unwrap();
    assert_eq!(
        ahead.verified_sidecar_inputs(sidecar.as_str()).unwrap().1[sidecar.as_str()],
        native[..3]
    );
    let stream_key = serde_json::to_string(&stream).unwrap();
    assert_eq!(ahead.load().verified_sidecar_history[&stream_key].len(), 4);
    let mut failed = open(directory.join("failed-cut.json"));
    failed.save(before_new_cut.clone());
    failed
        .save_account_checkpoint(
            &account_scope(),
            garth::AccountCursorCheckpoint {
                cursor: "ak:cursor:sidecar-retained".into(),
                station_cas: garth::StationCasProjection::default(),
            },
        )
        .unwrap();
    failed.flush().unwrap();
    let failed_before = serde_json::to_value(failed.load()).unwrap();
    let prior_bytes = failed.conformance_account_checkpoint_token().unwrap();
    failed.conformance_fail_account_commit(true).unwrap();
    let mut candidate_validated = false;
    let failed_cut = failed.verified_projection_transaction(|store| {
        store.ingest_verified_message_history(&page)?;
        store
            .sidecar_history_at_snapshot(&snapshot)
            .map_err(|error| error.to_string())?;
        store.install_verified_sidecar_current(&VerifiedCurrentSnapshot {
            snapshot: snapshot.clone(),
        })?;
        store
            .save_account_checkpoint(
                &account_scope(),
                garth::AccountCursorCheckpoint {
                    cursor: "ak:cursor:c2lkZWNhci1wb3NpdGlvbi0x".into(),
                    station_cas: garth::StationCasProjection::default(),
                },
            )
            .map_err(|error| error.to_string())?;
        candidate_validated = true;
        Ok(())
    });
    assert!(failed_cut.is_err());
    assert!(
        candidate_validated,
        "the candidate must reach the real durable write"
    );
    assert_eq!(serde_json::to_value(failed.load()).unwrap(), failed_before);
    failed.conformance_fail_account_commit(false).unwrap();
    assert_eq!(
        failed.conformance_account_checkpoint_token().unwrap(),
        prior_bytes
    );
    let failed_reload = open(directory.join("failed-cut.json"));
    assert_eq!(
        serde_json::to_value(failed_reload.load()).unwrap(),
        failed_before
    );
    assert_eq!(
        failed_reload
            .verified_sidecar_inputs(sidecar.as_str())
            .unwrap()
            .1[sidecar.as_str()],
        native[..3]
    );
    println!(
        "SYNC_CHECKPOINT_CASE {}",
        json!({
            "case_id":"sidecar_projection_transaction_failure_preserves_prior_cut", "assertions":6,
            "stream_kind":stream_kind, "candidate_position":next_position,
            "prior_position":prior_position, "durable":failed_cut.is_ok(),
            "checkpoint_advanced":serde_json::to_value(failed_reload.load()).unwrap()["sync_cursor"] != failed_before["sync_cursor"]
        })
    );
    let mut atomic = open(directory.join("atomic-cut.json"));
    atomic.save(before_new_cut);
    let atomic_before = atomic.load();
    let installed = atomic.verified_projection_transaction(|store| {
        store.ingest_verified_message_history(&page)?;
        store
            .sidecar_history_at_snapshot(&snapshot)
            .map_err(|error| error.to_string())?;
        store.install_verified_sidecar_current(&VerifiedCurrentSnapshot {
            snapshot: snapshot.clone(),
        })?;
        store
            .save_account_checkpoint(
                &account_scope(),
                garth::AccountCursorCheckpoint {
                    cursor: "ak:cursor:c2lkZWNhci1wb3NpdGlvbi0x".into(),
                    station_cas: garth::StationCasProjection::default(),
                },
            )
            .map_err(|error| error.to_string())
    });
    assert!(installed.is_ok());
    let atomic_reload = open(directory.join("atomic-cut.json"));
    // Exercise the exact durable lookup used by the encrypted send gate.
    assert_eq!(
        atomic_reload
            .capture_committed_account_read()
            .unwrap()
            .sidecar_current(sidecar.as_str())
            .await
            .unwrap(),
        snapshot
    );
    assert_eq!(
        serde_json::to_value(atomic_reload.load()).unwrap(),
        serde_json::to_value(atomic.load()).unwrap()
    );
    assert_eq!(
        atomic_reload
            .verified_sidecar_inputs(sidecar.as_str())
            .unwrap()
            .1[sidecar.as_str()],
        native
    );
    assert_eq!(
        atomic_reload.load().sync_cursor.as_deref(),
        Some("ak:cursor:c2lkZWNhci1wb3NpdGlvbi0x")
    );
    println!(
        "SYNC_CHECKPOINT_CASE {}",
        json!({
            "case_id":"sidecar_history_current_projection_same_cut_before_checkpoint", "assertions":4,
            "stream_kind":stream_kind, "candidate_position":next_position,
            "prior_position":prior_position, "durable":installed.is_ok(),
            "checkpoint_advanced":atomic_reload.load().sync_cursor != atomic_before.sync_cursor
        })
    );
    ahead
        .verified_projection_transaction(|store| {
            store
                .sidecar_history_at_snapshot(&snapshot)
                .map_err(|error| error.to_string())?;
            store.install_verified_sidecar_current(&VerifiedCurrentSnapshot {
                snapshot: snapshot.clone(),
            })
        })
        .unwrap();
    assert_eq!(
        ahead.verified_sidecar_inputs(sidecar.as_str()).unwrap().1[sidecar.as_str()],
        native
    );
    ahead.flush().unwrap();
    let complete_reload = open(directory.join("ahead.json"));
    assert_eq!(
        serde_json::to_value(complete_reload.load()).unwrap(),
        serde_json::to_value(ahead.load()).unwrap()
    );
    assert_eq!(
        complete_reload
            .verified_sidecar_inputs(sidecar.as_str())
            .unwrap()
            .1[sidecar.as_str()],
        native
    );
    let complete = ahead.load();
    let mut missing = complete.clone();
    missing
        .verified_sidecar_history
        .get_mut(&stream_key)
        .unwrap()
        .pop();
    ahead.save(missing);
    assert!(ahead.verified_sidecar_inputs(sidecar.as_str()).is_err());
    let mut gap = complete.clone();
    gap.verified_sidecar_history
        .get_mut(&stream_key)
        .unwrap()
        .remove(0);
    ahead.save(gap);
    assert!(ahead.verified_sidecar_inputs(sidecar.as_str()).is_err());
    let mut withheld = complete.clone();
    withheld
        .verified_sidecar_history
        .get_mut(&stream_key)
        .unwrap()[0] = CommittedEventView::Withheld(arkret_sdk::CommittedEventWithheldView {
        commit: native[0].commit.clone(),
        event_disclosure: arkret_sdk::EventDisclosure {
            status: arkret_sdk::EventDisclosureStatus::Withheld,
        },
    });
    ahead.save(withheld);
    assert!(ahead.verified_sidecar_inputs(sidecar.as_str()).is_err());
    let mut wrong_head = snapshot.clone();
    wrong_head
        .visible_stream_heads
        .iter_mut()
        .find(|head| head.stream_ref == stream)
        .unwrap()
        .commit_id = native[0].commit.commit_id.clone();
    ahead.save(complete);
    assert!(ahead.sidecar_history_at_snapshot(&wrong_head).is_err());
    drop(ahead);
    assert_eq!(
        reopened.current_mls_group_for_scope(&scope),
        Some(mls_current)
    );
    assert_eq!(
        reopened.mls_scopes_needing_tail_recovery(),
        vec![scope.clone()]
    );
    assert_eq!(
        reopened
            .verified_sidecar_inputs(sidecar.as_str())
            .unwrap()
            .1[sidecar.as_str()],
        native
    );
    assert!(
        reopened
            .install_verified_sidecar_current(&VerifiedCurrentSnapshot { snapshot: old })
            .is_err()
    );
    reopened.invalidate_sidecar_current(Some(sidecar.as_str()));
    assert!(!reopened.has_pending_sidecar_history(sidecar.as_str()));
    assert!(reopened.verified_sidecar_inputs(sidecar.as_str()).is_err());
    assert!(reopened.mls_scopes_needing_tail_recovery().is_empty());
    drop((
        reopened,
        live_follow,
        failed,
        atomic,
        missing_reload,
        failed_reload,
        atomic_reload,
        complete_reload,
    ));
    // Independent GC can finish its last SQLite transaction after a host drops.
    let cleanup_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match std::fs::remove_dir_all(&directory) {
            Ok(()) => break,
            Err(error)
                if error.raw_os_error() == Some(32)
                    && std::time::Instant::now() < cleanup_deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(error) => panic!("fixture cleanup failed: {error}"),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn five_agent_mode_reads_retry_only_the_failed_target_after_a_snapshot_outage() {
    use arkret_models_collaboration::agent_interaction::AgentInteractionExactCurrentSelector;
    use arkret_sdk::exact_current_state::{
        ExactCurrentStateReadResponseBody, NeverWrittenExactCurrentSelector,
    };

    use crate::test_support::committed_event::FixtureStation;
    use crate::views::chat::agent_modes::read_modes_at_head;

    let reader = crate::test_support::authority("did:web:alice.example");
    let station = FixtureStation::did_web();
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &station,
        collaboration_fixture_realm_id(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        ordinary_bootstrap_entries(&arkret_sdk::ActorId::account(reader.clone())),
        "alice.example",
        DEVICE_ID,
    );
    let realm = &bundle.current_assertion.realm_id;
    let mut snapshot = snapshot_at(
        &bundle,
        &items,
        bundle.current_assertion.signature.created_at,
    );
    station.sign_snapshot(&mut snapshot);
    let head = (
        200,
        crate::test_support::committed_event::snapshot_response(&snapshot),
    );
    let agents: Vec<_> = (0..5)
        .map(|i| crate::test_support::authority(&format!("did:web:agent-{i}.example")))
        .collect();
    let exact = |index: usize| {
        (
            200,
            json!(ExactCurrentStateReadResponseBody::NeverWritten {
                governance_generation: snapshot.governance_generation,
                effective_stream_head: snapshot.visible_stream_heads[0].clone(),
                selector: NeverWrittenExactCurrentSelector::AgentInteraction(
                    AgentInteractionExactCurrentSelector::new(agents[index].clone())
                ),
            }),
        )
    };
    let unavailable = (
        503,
        json!(arkret_sdk::Problem::new(
            "temporarily_unavailable",
            503,
            "test outage"
        )),
    );
    let mut replies = vec![head.clone()];
    for i in 0..4 {
        replies.extend([exact(i), head.clone()]);
    }
    // Fifth exact read fails. The next starting snapshot also fails.
    // Recovery has exactly one exact response left, bound to the fifth Agent.
    replies.extend([
        unavailable.clone(),
        unavailable,
        head.clone(),
        exact(4),
        head,
    ]);
    let (client, server) =
        crate::transport::own_station_results::test_http::client_with_status(&reader, replies);
    let proofs = Default::default();
    let first = read_modes_at_head(&client, realm, &agents, &proofs)
        .await
        .unwrap();
    assert_eq!(first.len(), 4);
    assert!(!first.contains_key(&agents[4]));
    assert!(
        read_modes_at_head(&client, realm, &agents, &proofs)
            .await
            .is_err()
    );
    let recovered = read_modes_at_head(&client, realm, &agents, &proofs)
        .await
        .unwrap();
    assert_eq!(recovered.len(), 5);
    assert!(
        agents
            .iter()
            .all(|agent| recovered.get(agent) == Some(&arkret_sdk::AgentInteractionMode::Private))
    );
    server.join().unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn signed_snapshot_current_staging_is_atomic_and_cut_bound() {
    use crate::test_support::committed_event::FixtureStation;
    let realm_id = collaboration_fixture_realm_id();
    let account = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let creator = arkret_sdk::ActorId::account(account.clone());
    let station = FixtureStation::did_web();
    let (bundle, keys, items) =
        crate::test_support::committed_event::verified_realm_fixture_signed_by(
            &station,
            realm_id.clone(),
            json!({"object": collaboration_genesis(GENESIS_SALT)}),
            ordinary_bootstrap_entries(&creator),
            "alice.example",
            DEVICE_ID,
        );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let request = arkret_sdk::RealmAuthorityBundleRequestBody {
        realm_id: realm_id.clone(),
        nonce: bundle.current_assertion.nonce.clone(),
    };
    let freshness = arkret_identity::RealmAuthorityFreshness::new(
        bundle.current_assertion.signature.created_at + jiff::SignedDuration::from_secs(50),
        request.nonce.clone(),
    );
    let mut snapshot = snapshot_at(
        &bundle,
        &items,
        bundle.current_assertion.signature.created_at,
    );
    station.sign_snapshot(&mut snapshot);
    let mut replica = RealmReplica::new(realm_id.clone());
    replica
        .install_verified_authority(&request, bundle.clone(), &freshness, &keys)
        .unwrap();
    replica
        .install_verified_current_snapshot_heads(&snapshot, &freshness, &keys)
        .unwrap();
    let selector = match &snapshot.current_state_entries[0] {
        arkret_wire::CurrentState::Value { selector, .. } => selector.clone(),
    };
    let mut frame: arkret_sdk::sync::AccountSubscribeFrame = serde_json::from_value(json!({
        "kind":"delta", "cursor":"ak:cursor:YQ",
        "realms_page":{realm_id.as_str():{"current":{
            "realm_id":realm_id, "governance_generation":(snapshot.governance_generation).to_string(),
            "stream_heads":snapshot.visible_stream_heads, "entries":[]
        }}}
    }))
    .unwrap();
    let head = &snapshot.visible_stream_heads[0];
    frame
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(realm_id.as_str())
        .unwrap()
        .streams = Some(vec![
        serde_json::from_value(json!({
            "stream_ref": head.stream_ref,
            "head_commit_id": head.commit_id,
            "next_position": head.stream_position + 1,
            "limited": true,
            "max_window_event_count": 1,
            "complete": true
        }))
        .unwrap(),
    ]);
    let unresolved = VerifiedAccountFrame {
        degraded_streams: BTreeMap::from([(head.stream_ref.clone(), head.clone())]),
        ..Default::default()
    };
    let proofs = BTreeMap::from([(
        realm_id.as_str().to_owned(),
        VerifiedCurrentSnapshot { snapshot },
    )]);
    assert!(
        unresolved
            .product_frame(&frame)
            .realms_page
            .unwrap()
            .entries[realm_id.as_str()]
        .current
        .is_none()
    );
    let proven = VerifiedAccountFrame {
        current_snapshots: BTreeMap::from([(
            realm_id.as_str().to_owned(),
            VerifiedCurrentSnapshot {
                snapshot: proofs[realm_id.as_str()].snapshot().clone(),
            },
        )]),
        ..Default::default()
    };
    assert!(
        proven.product_frame(&frame).realms_page.unwrap().entries[realm_id.as_str()]
            .current
            .is_some()
    );
    let store = crate::state::isolated_store_for_tests("signed-snapshot-atomic-cut");
    let index = crate::state::current_index::CurrentIndex::open(
        &account,
        0,
        store.current_index_location(),
    )
    .await
    .unwrap();
    let stage = index
        .stage_verified_frame_with_snapshots(0, &frame, &BTreeSet::new(), &proofs)
        .await
        .unwrap();
    drop(stage);
    assert_eq!(
        index
            .read_selector(realm_id.as_str(), &selector)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        index.read_complete_cut(realm_id.as_str()).await.unwrap(),
        None
    );
    let mut wrong_cut = frame.clone();
    wrong_cut
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(realm_id.as_str())
        .unwrap()
        .current
        .as_mut()
        .unwrap()
        .stream_heads[0]
        .stream_position += 1;
    assert!(
        index
            .stage_verified_frame_with_snapshots(0, &wrong_cut, &BTreeSet::new(), &proofs,)
            .await
            .is_err()
    );
    assert_eq!(
        index.read_complete_cut(realm_id.as_str()).await.unwrap(),
        None
    );
    let mut lagging = frame.clone();
    let earlier = &items[items.len() - 2].commit;
    let lagging_head = &mut lagging
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(realm_id.as_str())
        .unwrap()
        .current
        .as_mut()
        .unwrap()
        .stream_heads[0];
    lagging_head.stream_position = earlier.stream_position;
    lagging_head.commit_id = earlier.commit_id.clone();
    index
        .stage_verified_frame_with_snapshots(0, &lagging, &BTreeSet::new(), &proofs)
        .await
        .unwrap()
        .finish();
    assert!(
        index
            .read_complete_cut(realm_id.as_str())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        index
            .read_selector(realm_id.as_str(), &selector)
            .await
            .unwrap()
            .is_some()
    );
    let invalidation = serde_json::from_value(json!({
        "kind":"delta", "cursor":"ak:cursor:YQ",
        "realm_invalidations":[{"realm_id":realm_id.as_str(),"revision":1}]
    }))
    .unwrap();
    index
        .stage_verified_frame(1, &invalidation, &BTreeSet::new())
        .await
        .unwrap()
        .finish();
    assert_eq!(
        index.read_complete_cut(realm_id.as_str()).await.unwrap(),
        None
    );
    index
        .stage_verified_frame_with_snapshots(2, &lagging, &BTreeSet::new(), &proofs)
        .await
        .unwrap()
        .finish();
    assert!(
        index
            .read_complete_cut(realm_id.as_str())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        index
            .read_selector_ready(realm_id.as_str(), &selector)
            .await
            .unwrap()
            .is_some()
    );
}

#[test]
fn signed_floor_policy_values_preserve_omissions_and_reject_invalid_current() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    for policy in [
        json!({"disclosure":"disabled"}),
        json!({"disclosure":"required","visibility":"private"}),
    ] {
        let mut entries = ordinary_bootstrap_entries(&creator);
        entries[1].1["settings"]["read_receipt_policy"] = policy.clone();
        let (bundle, _, items) =
            crate::test_support::committed_event::verified_realm_fixture_signed_by(
                &crate::test_support::committed_event::FixtureStation::did_web(),
                realm_id.clone(),
                json!({"object": collaboration_genesis(GENESIS_SALT)}),
                entries,
                "alice.example",
                DEVICE_ID,
            );
        let realm_id = bundle.current_assertion.realm_id.clone();
        let rows = coland_bootstrap_rows(&bundle, &items);
        let head = bundle.current_assertion.realm_stream_head.clone();
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            &head,
            arkret_sdk::HistoryAccess::SinceJoin,
            &rows,
        )
        .unwrap();
        let index = rows
            .iter()
            .position(|row| {
                matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::RealmSettings,
                        ..
                    }
                )
            })
            .unwrap();
        let arkret_wire::CurrentState::Value { value, .. } = &rows[index];
        assert_eq!(value["read_receipt_policy"], policy);
        for invalid in [
            json!({}),
            json!({"disclosure":"sometimes"}),
            json!({"visibility":"anonymous"}),
            json!({"disclosure":"optional","visibility":null}),
            json!({"disclosure":"optional","unknown":true}),
        ] {
            let mut rejected = rows.clone();
            let mut bad = value.clone();
            bad["read_receipt_policy"] = invalid;
            set_row_value(&mut rejected[index], bad);
            assert!(
                validate_signed_floor_rows(
                    &realm_id,
                    &bundle,
                    &head,
                    arkret_sdk::HistoryAccess::SinceJoin,
                    &rejected
                )
                .is_err()
            );
        }
    }
}

#[test]
fn signed_realm_floor_accepts_complete_relation_and_rejects_domain_or_scope_drift() {
    let realm_id = collaboration_fixture_realm_id();
    let creator = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(ACTOR_ID).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let domain = json!({"domain_kind":"tuple","relation_kind":"references",
        "from_ref":realm_id,"to_ref":realm_id});
    let mut entries = ordinary_bootstrap_entries(&creator);
    entries.push((
        "ak.relation.create".to_owned(),
        json!({
            "primary_conflict_domain":domain,"expected_commit_id":null,
            "relation":{"relation_kind":"references","from_ref":realm_id,"to_ref":realm_id}
        }),
    ));
    let (bundle, _, items) = crate::test_support::committed_event::verified_realm_fixture_signed_by(
        &crate::test_support::committed_event::FixtureStation::did_web(),
        realm_id.clone(),
        json!({"object": collaboration_genesis(GENESIS_SALT)}),
        entries,
        "alice.example",
        DEVICE_ID,
    );
    let realm_id = bundle.current_assertion.realm_id.clone();
    let accepted = items.last().unwrap();
    let head = bundle.current_assertion.realm_stream_head.clone();
    let mut rows = coland_bootstrap_rows(&bundle, &items[..items.len() - 1]);
    rows.push(arkret_wire::CurrentState::Value {
        selector: serde_json::from_value(json!({"kind":"relation",
            "primary_conflict_domain":domain}))
        .unwrap(),
        revision: arkret_wire::CurrentRevision {
            commit_id: accepted.commit.commit_id.clone(),
            stream_position: accepted.commit.stream_position,
        },
        value: json!({
            "schema":arkret_wire::SchemaId::RELATION_V1,
            "realm_id":realm_id,
            "relation_kind":"references",
            "from_ref":realm_id,
            "id":arkret_wire::RelationId::from_event_id(&accepted.event.event_id),
            "effective_scope":accepted.event.scope_ref,
            "to_ref":realm_id,
            "state":"active","created_by":creator,
            "created_at":accepted.event.created_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        }),
    });
    let validate = |rows: &[arkret_wire::CurrentState]| {
        validate_signed_floor_rows(
            &realm_id,
            &bundle,
            &head,
            arkret_sdk::HistoryAccess::SinceJoin,
            rows,
        )
    };
    validate(&rows).unwrap();
    let arkret_wire::CurrentState::Value { value, .. } = rows.last().unwrap();
    let valid = value.clone();
    for (field, duplicate) in [
        ("schema", json!(arkret_wire::SchemaId::RELATION_V1)),
        ("realm_id", json!(realm_id)),
        ("relation_kind", json!("references")),
        ("from_ref", json!(realm_id)),
    ] {
        let mut compact = rows.last().unwrap().compact_for_realm(&realm_id).unwrap();
        let arkret_wire::CurrentState::Value { value, .. } = &mut compact;
        value[field] = duplicate;
        assert!(
            compact.materialize_for_realm(&realm_id).is_err(),
            "repeated {field}"
        );
    }
    for invalid in [
        {
            let mut value = valid.clone();
            value["locked"] = json!(true);
            value
        },
        {
            let mut value = valid.clone();
            value["id"] = serde_json::Value::Null;
            value
        },
        {
            let mut value = valid.clone();
            value["state"] = json!("tombstoned");
            value
        },
        {
            let mut value = valid.clone();
            value["effective_scope"] = json!(arkret_wire::ScopeRef::Realm {
                realm_id: arkret_wire::RealmId::from_event_id(&accepted.event.event_id)
            });
            value
        },
    ] {
        let mut rejected = rows.clone();
        set_row_value(rejected.last_mut().unwrap(), invalid);
        assert!(validate(&rejected).is_err());
    }
    let mut rejected = rows.clone();
    let arkret_wire::CurrentState::Value { selector, .. } = rejected.last_mut().unwrap();
    let foreign = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [0x73; 32],
    ));
    *selector = serde_json::from_value(json!({"kind":"relation",
        "primary_conflict_domain":{"domain_kind":"tuple","relation_kind":"references",
            "from_ref":realm_id,"to_ref":foreign}}))
    .unwrap();
    assert!(validate(&rejected).is_err());
}

fn snapshot_at(
    bundle: &arkret_sdk::RealmAuthorityBundle,
    prefix: &[arkret_sdk::CommittedEventFullView],
    created_at: arkret_canonical::Timestamp,
) -> arkret_sdk::RealmStateSnapshot {
    let stream_ref = StreamRef::Realm {
        realm_id: bundle.current_assertion.realm_id.clone(),
    };
    let head = prefix.last().unwrap();
    arkret_sdk::RealmStateSnapshot {
        snapshot_id: arkret_sdk::RealmSnapshotId::from_digest([0; 32]),
        realm_id: bundle.current_assertion.realm_id.clone(),
        governance_generation: 0,
        visible_stream_heads: vec![arkret_wire::CommitStreamHead {
            stream_ref: stream_ref.clone(),
            stream_position: head.commit.stream_position,
            commit_id: head.commit.commit_id.clone(),
        }],
        current_state_entries: coland_bootstrap_rows(bundle, prefix),
        retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
            history_access: arkret_wire::HistoryAccess::SinceJoin,
            stream_floors: vec![arkret_wire::StreamHistoryFloor {
                stream_ref,
                oldest_position: 0,
            }],
        },
        created_at,
        signature: bundle.genesis_commit.signature.clone(),
    }
}

/// A Realm-scoped Strand create of `creator` at the fixture Event time
/// of tail index `index`, carrying the discussion track.
fn strand_create_entry(
    realm_id: &arkret_sdk::RealmId,
    creator: &arkret_sdk::ActorId,
    created_at: arkret_canonical::Timestamp,
) -> (String, serde_json::Value) {
    let mut object = arkret_models_collaboration::objects::strand::Strand::new_create(
        realm_id.clone(),
        "General",
        creator.clone(),
    );
    object.created_at = Some(created_at);
    object.tracks.clear();
    object.tracks.insert(
        "discussion".to_owned(),
        arkret_models_collaboration::objects::profiles::StrandTrack::discussion_primary(),
    );
    ("ak.strand.create".to_owned(), json!({ "object": object }))
}

fn default_strand_entry(
    target: &arkret_sdk::StrandId,
    revision: &arkret_wire::StreamCommitId,
) -> (String, serde_json::Value) {
    let mut settings = crate::test_support::realm_settings();
    settings["default_strand_id"] = json!(target);
    (
        "ak.realm.settings.update".to_owned(),
        json!({"expected_commit_id":revision,"settings":settings}),
    )
}

fn message_create_entry(
    strand_id: &arkret_sdk::StrandId,
    track_name: &str,
) -> (String, serde_json::Value) {
    (
        "ak.message.create".to_owned(),
        json!({
            "strand_id": strand_id,
            "track_name": track_name,
            "content": {"kind": "ak.content.text", "format": "plain", "body": "hello"}
        }),
    )
}

fn direct_message_event() -> ClientEvent {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID.to_owned()).unwrap();
    let mut event = arkret_wire::test_support::raw_event(
        arkret_sdk::EventKind::MessageCreate.as_str(),
        arkret_sdk::ScopeRef::Realm { realm_id },
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        json!({
            "strand_id": STRAND_ID,
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "final"}
        }),
    )
    .unwrap();
    event.producer_proof = Some(arkret_sdk::ProducerEventProof {
        verification_method: arkret_sdk::DidUrl::new(format!("{ACTOR_CONTROLLER}#{DEVICE_ID}"))
            .unwrap(),
        created_at: event.created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(arkret_wire::test_support::structural_only_event_signature(
            &event.event_id.event_digest(),
        )),
    });
    match garth::InboundDecoder::new()
        .try_decode_event(event)
        .unwrap()
    {
        garth::DecodedInbound::Message(message) => ClientEvent::Message(message),
        garth::DecodedInbound::Event(_) => panic!("message.create must decode as a message"),
    }
}

#[test]
fn the_realm_live_suite_comes_from_the_realm_identity_itself() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID.to_owned()).unwrap();
    assert_eq!(
        realm_live_digest_suite(&realm_id),
        arkret_sdk::DigestSuite::Sha256
    );
}

#[test]
fn the_realm_stream_is_always_followed_and_is_never_a_realm_global_cursor() {
    let realm_id = arkret_sdk::RealmId::new(REALM_ID.to_owned()).unwrap();
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let scope = CursorScope::CommitStream {
        service_id: None,
        stream_ref: realm_stream.clone(),
    };
    let other_realm_scope = CursorScope::CommitStream {
        service_id: None,
        stream_ref: StreamRef::Realm {
            realm_id: arkret_sdk::RealmId::new(
                "ak:realm:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD".to_owned(),
            )
            .unwrap(),
        },
    };
    // Two Realms never share a cursor slot, which is what
    // stops a Realm-global position from being representable at all.
    assert_ne!(scope, other_realm_scope);
}

#[test]
fn final_binding_extracts_only_the_exact_accepted_actor_device_proof() {
    let event = direct_message_event();
    let store = crate::state::LocalStateStore::default();
    let (final_event, endpoint) =
        accepted_direct_message_final(&event, arkret_sdk::DigestSuite::Sha256, &store)
            .expect("direct final is bindable");
    assert_eq!(
        final_event
            .actor_id
            .signing_principal_id()
            .unwrap()
            .as_str(),
        ACTOR_ID
    );
    assert_eq!(
        endpoint,
        arkret_sdk::SignalSequenceEndpoint::AccountDevice {
            device_id: arkret_sdk::DeviceId::new(DEVICE_ID).unwrap(),
        }
    );
}

#[test]
fn final_binding_rejects_delegated_sender_identity() {
    let mut delegated = direct_message_event();
    let ClientEvent::Message(message) = &mut delegated else {
        unreachable!();
    };
    message.event.executed_by = Some(arkret_sdk::ActorId::service(
        arkret_sdk::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
    ));
    let store = crate::state::LocalStateStore::default();
    assert!(
        accepted_direct_message_final(&delegated, arkret_sdk::DigestSuite::Sha256, &store,)
            .is_none()
    );
}

#[test]
fn shape_only_scan_events_never_enter_verified_authority_indexes() {
    let realm = arkret_sdk::RealmId::new(REALM_ID).unwrap();
    let committed = crate::test_support::committed_event::verified_realm_item_as(
        realm.clone(),
        arkret_sdk::EventKind::MessageCreate.as_str(),
        json!({
            "strand_id": STRAND_ID,
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "not a poll"}
        }),
        "agent.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    let realm = committed.event.require_realm_id().unwrap().clone();
    let event_id = committed.event.event_id.clone();
    let batch = committed_views_to_client_events(
        &arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        },
        vec![arkret_sdk::CommittedEventView::Full(committed)],
    )
    .unwrap();
    let mut store = crate::state::isolated_store_for_tests("shape-only-agent-commit");
    store.switch_test_account("did:web:reader.example");
    ingest_realm_batch(&mut store, realm.as_str(), &batch);
    assert!(store.verified_message_commit(&event_id).is_none());
    assert!(store.historical_agent_event_candidates().is_empty());
}
