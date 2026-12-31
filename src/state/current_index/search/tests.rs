use serde_json::json;

use super::*;
use crate::test_support::committed_event::{
    FixtureStation, fixture_time, verified_realm_fixture_as,
};

mod realm_fixture {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/search_realm.rs"
    ));
}

async fn stage_realm_fixture(
    index: &CurrentIndex,
    fixture: &realm_fixture::Fixture,
    originals: bool,
    generation: u64,
) -> CurrentStage {
    let frame = serde_json::from_str(&fixture.frame(originals)).unwrap();
    index
        .stage_current_install(
            || Ok(generation),
            Some(&frame),
            None,
            &Default::default(),
            &BTreeMap::from([(
                fixture.snapshot.realm_id.to_string(),
                &realm_fixture::state_projection(&fixture.snapshot),
            )]),
            &|| Ok(()),
            None,
            None,
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn account_scope_removal_requires_fresh_current_without_mixing_list_and_stream_positions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scope-list.sqlite");
    let index = super::super::tests::index(&path, 0).await;
    let fixture = realm_fixture::Fixture::new();
    stage_realm_fixture(&index, &fixture, true, 0)
        .await
        .finish();
    let read = || index.read_search_page(&fixture.actor, None, realm_fixture::at(20));
    assert_eq!(read().await.unwrap().rows, vec![fixture.message.clone()]);
    let frame: AccountSubscribeFrame = serde_json::from_str(
        &realm_fixture::account_scope_removal_frame(&fixture.snapshot.realm_id),
    )
    .unwrap();
    let resets = super::super::super::demand_sync::initial_account_scope_resets(&frame).unwrap();
    for abandon in [true, false] {
        let stage = index
            .stage_current_install(
                || Ok(1),
                Some(&frame),
                None,
                &Default::default(),
                &Default::default(),
                &|| Ok(()),
                None,
                None,
                Some(&|| Ok(resets.clone())),
            )
            .await
            .unwrap();
        if abandon {
            drop(stage);
            assert_eq!(read().await.unwrap().rows.len(), 1);
        } else {
            stage.finish();
        }
    }
    assert!(read().await.unwrap().rows.is_empty());
    assert!(!index.is_poisoned());
    drop(index);
    let reopened = super::super::tests::index(&path, 2).await;
    assert!(
        reopened
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    let rejoin: AccountSubscribeFrame = serde_json::from_str(
        &realm_fixture::account_scope_rejoin_frame(&fixture.snapshot.realm_id),
    )
    .unwrap();
    reopened.stage_frame(2, &rejoin).await.unwrap().finish();
    assert!(
        reopened
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    stage_realm_fixture(&reopened, &fixture, true, 3)
        .await
        .finish();
    assert_eq!(
        reopened
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows,
        vec![fixture.message]
    );
}

#[tokio::test]
async fn search_retention_policy_and_validity_boundaries_use_the_same_durable_cut() {
    for (scenario, fixture, checks) in realm_fixture::policy_cases() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("retention-policy.sqlite");
        let index = super::super::tests::index(&path, 0).await;
        stage_realm_fixture(&index, &fixture, true, 0)
            .await
            .finish();
        drop(index);
        for check in checks {
            let reopened = super::super::tests::index(&path, 1).await;
            let page = reopened
                .read_search_page(&fixture.actor, None, check.now)
                .await
                .unwrap();
            assert_eq!(page.rows, check.expected, "{scenario} {}", check.now);
            assert_eq!(
                page.recheck_at, check.recheck_at,
                "{scenario} {}",
                check.now
            );
            assert_eq!(page.generation, 1);
        }
    }
}

#[tokio::test]
async fn search_event_redaction_never_releases_cached_full_or_creates_a_message_tombstone() {
    for (scenario, steps) in realm_fixture::event_redaction_cases() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("event-redaction.sqlite");
        let fixture = realm_fixture::Fixture::new();
        for (generation, step) in steps.into_iter().enumerate() {
            let index = super::super::tests::index(&path, generation as u64).await;
            let frame = serde_json::from_str(&step.frame).unwrap();
            let snapshot: arkret_sdk::RealmStateSnapshot =
                arkret_wire::stored_snapshot::deserialize(
                    serde_json::from_str::<serde_json::Value>(&step.snapshot).unwrap(),
                )
                .unwrap();
            let mut stage = index
                .stage_current_install(
                    || Ok(generation as u64),
                    Some(&frame),
                    None,
                    &Default::default(),
                    &BTreeMap::from([(snapshot.realm_id.to_string(), &snapshot)]),
                    &|| Ok(()),
                    None,
                    None,
                    None,
                )
                .await
                .unwrap();
            if generation == 1 {
                // Abandoning the crop must leave the durable cut readable.
                drop(stage);
                assert_eq!(
                    index
                        .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                        .await
                        .unwrap()
                        .rows
                        .len(),
                    if scenario == "redaction_first" {
                        0
                    } else if matches!(scenario, "revision" | "revised_create") {
                        2
                    } else {
                        1
                    }
                );
                stage = index
                    .stage_current_install(
                        || Ok(generation as u64),
                        Some(&frame),
                        None,
                        &Default::default(),
                        &BTreeMap::from([(snapshot.realm_id.to_string(), &snapshot)]),
                        &|| Ok(()),
                        None,
                        None,
                        None,
                    )
                    .await
                    .unwrap();
            }
            stage.finish();
            assert_eq!(
                index
                    .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                    .await
                    .unwrap()
                    .rows,
                step.expected,
                "{scenario} {generation}"
            );
            let message = MessageId::from_event_id(&fixture.message.event.event_id);
            let record: Option<SearchRecord> = index
                .latest(
                    &format!("{}search/{message}/", index.prefix),
                    generation as u64 + 1,
                )
                .await
                .unwrap();
            assert!(
                !record.as_ref().is_some_and(|record| record.redacted),
                "Event crop is not Message terminal state"
            );
            if generation > 0
                && scenario != "other_event"
                && let Some(record) = record
            {
                if scenario == "revision" {
                    assert!(
                        record.revision.is_none(),
                        "cropped revision remained in search"
                    );
                } else {
                    assert!(record.create.is_none(), "cropped create remained in search");
                }
            }
            drop(index);
            let reopened = super::super::tests::index(&path, generation as u64 + 1).await;
            assert_eq!(
                reopened
                    .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                    .await
                    .unwrap()
                    .rows,
                step.expected,
                "cold {scenario} {generation}"
            );
        }
    }
}

#[tokio::test]
async fn search_disclosure_backfill_recovers_exact_original_without_reopening_other_gates() {
    for (scenario, steps) in realm_fixture::disclosure_cases() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("disclosure.sqlite");
        let actor = realm_fixture::Fixture::new().actor;
        for (generation, step) in steps.into_iter().enumerate() {
            let index = super::super::tests::index(&path, generation as u64).await;
            let frame = serde_json::from_str(&step.frame).unwrap();
            let snapshot: arkret_sdk::RealmStateSnapshot =
                arkret_wire::stored_snapshot::deserialize(
                    serde_json::from_str::<serde_json::Value>(&step.snapshot).unwrap(),
                )
                .unwrap();
            index
                .stage_current_install(
                    || Ok(generation as u64),
                    Some(&frame),
                    None,
                    &Default::default(),
                    &BTreeMap::from([(snapshot.realm_id.to_string(), &snapshot)]),
                    &|| Ok(()),
                    None,
                    None,
                    None,
                )
                .await
                .unwrap()
                .finish();
            assert_eq!(
                index
                    .read_search_page(&actor, None, realm_fixture::at(20))
                    .await
                    .unwrap()
                    .rows,
                step.expected,
                "{scenario} {generation}"
            );
            drop(index);
            let reopened = super::super::tests::index(&path, generation as u64 + 1).await;
            assert_eq!(
                reopened
                    .read_search_page(&actor, None, realm_fixture::at(20))
                    .await
                    .unwrap()
                    .rows,
                step.expected,
                "cold {scenario} {generation}"
            );
        }
    }
}

#[tokio::test]
async fn search_revision_current_advance_waits_for_exact_original_across_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("revision.sqlite");
    let index = super::super::tests::index(&path, 0).await;
    let mut fixture = realm_fixture::Fixture::new();
    stage_realm_fixture(&index, &fixture, true, 0)
        .await
        .finish();
    let read = || index.read_search_page(&fixture.actor, None, realm_fixture::at(20));
    assert_eq!(read().await.unwrap().rows, vec![fixture.message.clone()]);
    fixture.revise_message();
    let staged = stage_realm_fixture(&index, &fixture, false, 1).await;
    drop(staged);
    assert_eq!(
        index
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows,
        vec![fixture.message.clone()],
        "abandoned current must not affect the published body"
    );
    stage_realm_fixture(&index, &fixture, false, 1)
        .await
        .finish();
    assert!(
        index
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    // Replaying the old create cannot fill a newer revision's missing body.
    let revision = fixture.originals.pop().unwrap();
    stage_realm_fixture(&index, &fixture, true, 2)
        .await
        .finish();
    drop(index);
    let reopened = super::super::tests::index(&path, 3).await;
    assert!(
        reopened
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    fixture.originals.push(revision.clone());
    stage_realm_fixture(&reopened, &fixture, true, 3)
        .await
        .finish();
    let expected = vec![fixture.message.clone(), revision];
    assert_eq!(
        reopened
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows,
        expected
    );
    drop(reopened);
    let recovered = super::super::tests::index(&path, 4).await;
    assert_eq!(
        recovered
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows,
        expected
    );
}

#[tokio::test]
async fn search_revision_current_requires_exact_carrier_evidence() {
    for revised in [false, true] {
        for scenario in [
            "missing",
            "wrong_commit",
            "wrong_position",
            "wrong_payload",
            "wrong_target",
            "older_current",
        ] {
            if !revised && scenario == "older_current" {
                continue;
            }
            let directory = tempfile::tempdir().unwrap();
            let index =
                super::super::tests::index(&directory.path().join("revision.sqlite"), 0).await;
            let mut fixture = realm_fixture::Fixture::new();
            if revised {
                fixture.revise_message();
            }
            fixture.change_revision(scenario);
            let frame = serde_json::from_str(&fixture.frame(true)).unwrap();
            let staged = index
                .stage_current_install(
                    || Ok(0),
                    Some(&frame),
                    None,
                    &Default::default(),
                    &BTreeMap::from([(
                        fixture.snapshot.realm_id.to_string(),
                        &realm_fixture::state_projection(&fixture.snapshot),
                    )]),
                    &|| Ok(()),
                    None,
                    None,
                    None,
                )
                .await;
            if let Ok(staged) = staged {
                staged.finish();
            }
            assert!(
                index
                    .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                    .await
                    .unwrap()
                    .rows
                    .is_empty(),
                "{revised} {scenario}"
            );
        }
    }
}

#[tokio::test]
async fn search_current_message_redaction_is_terminal_without_history_and_scrubs_candidates() {
    for scenario in [
        "redaction_only",
        "redaction_first",
        "other_message",
        "revised",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("current-redaction.sqlite");
        let index = super::super::tests::index(&path, 0).await;
        let mut fixture = realm_fixture::Fixture::new();
        if scenario == "revised" {
            fixture.revise_message();
        }
        let message = MessageId::from_event_id(&fixture.message.event.event_id);
        stage_realm_fixture(&index, &fixture, scenario != "redaction_first", 0)
            .await
            .finish();
        let target = if scenario == "other_message" {
            MessageId::from_event_id(&arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [101; 32],
            ))
        } else {
            message.clone()
        };
        fixture.redact_message_current(target.as_str());
        // An abandoned stage must not redact the still committed cut.
        drop(stage_realm_fixture(&index, &fixture, false, 1).await);
        assert_eq!(
            index
                .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                .await
                .unwrap()
                .rows
                .len(),
            if scenario == "revised" {
                2
            } else {
                usize::from(scenario != "redaction_first")
            }
        );
        stage_realm_fixture(&index, &fixture, false, 1)
            .await
            .finish();
        // A late/replayed original cannot undo a current-only terminal fact.
        stage_realm_fixture(&index, &fixture, true, 2)
            .await
            .finish();
        let expected = if scenario == "other_message" {
            vec![fixture.message.clone()]
        } else {
            vec![]
        };
        assert_eq!(
            index
                .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                .await
                .unwrap()
                .rows,
            expected,
            "{scenario}"
        );
        let record: SearchRecord = index
            .latest(&format!("{}search/{message}/", index.prefix), 3)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.create.is_some() || record.revision.is_some(),
            scenario == "other_message",
            "retained body {scenario}"
        );
        // Changing disclosure must not resurrect a known terminal Message.
        fixture
            .snapshot
            .current_state_entries
            .retain(|row| !matches!(selector_of(row), CurrentSelector::ObjectRedaction { .. }));
        fixture.snapshot.created_at = realm_fixture::at(13);
        realm_fixture::seal(&mut fixture.snapshot);
        stage_realm_fixture(&index, &fixture, true, 3)
            .await
            .finish();
        drop(index);
        let reopened = super::super::tests::index(&path, 4).await;
        assert_eq!(
            reopened
                .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                .await
                .unwrap()
                .rows,
            expected,
            "cold {scenario}"
        );
    }
}

#[tokio::test]
async fn search_current_redaction_masks_unfolded_legacy_candidates() {
    let directory = tempfile::tempdir().unwrap();
    let index =
        super::super::tests::index(&directory.path().join("legacy-redaction.sqlite"), 0).await;
    let mut fixture = realm_fixture::Fixture::new();
    stage_realm_fixture(&index, &fixture, true, 0)
        .await
        .finish();
    let message = MessageId::from_event_id(&fixture.message.event.event_id);
    let prefix = format!("{}search/{message}/", index.prefix);
    let legacy: SearchRecord = index.latest(&prefix, 1).await.unwrap().unwrap();
    fixture.redact_message_current(message.as_str());
    stage_realm_fixture(&index, &fixture, false, 1)
        .await
        .finish();
    // The previous production version installed the current row but left
    // this exact original cached. Reading must reject it without a rewrite.
    index
        .backend
        .apply(
            vec![],
            vec![(
                format!("{prefix}{}", version(2)),
                serde_json::to_vec(&legacy).unwrap(),
            )],
        )
        .await
        .unwrap();
    assert!(
        index
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .unwrap()
            .rows
            .is_empty()
    );
}

#[tokio::test]
async fn search_current_message_redaction_rejects_bad_evidence_without_publication() {
    for scenario in [
        "empty",
        "wrong_subject",
        "wrong_stream",
        "missing_stub",
        "wrong_realm",
        "leaked_content",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let index =
            super::super::tests::index(&directory.path().join("invalid-redaction.sqlite"), 0).await;
        let mut fixture = realm_fixture::Fixture::new();
        stage_realm_fixture(&index, &fixture, true, 0)
            .await
            .finish();
        let target = MessageId::from_event_id(&fixture.message.event.event_id);
        fixture.redact_message_current(target.as_str());
        let CurrentState::Value {
            value, revision, ..
        } = fixture.snapshot.current_state_entries.last_mut().unwrap();
        match scenario {
            "empty" => value["assertions"] = json!([]),
            "missing_stub" => {
                value.as_object_mut().unwrap().remove("redacted_message");
            }
            "wrong_realm" => {
                value["redacted_message"]["effective_scope"]["realm_id"] =
                    json!("ak:realm:ATB8eFsjx2SsBFehta_0LQT_Gm9Fe3YTrFRzNi9_ve_v")
            }
            "leaked_content" => value["redacted_message"]["content"] = json!("private"),
            "wrong_subject" => {
                value["assertions"][0]["value"]["message_id"] = json!(MessageId::from_event_id(
                    &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [102; 32])
                ))
            }
            _ => {
                let head = &fixture.snapshot.visible_stream_heads[0];
                *revision = CurrentRevision {
                    commit_id: head.commit_id.clone(),
                    stream_position: head.stream_position + 1,
                };
            }
        }
        realm_fixture::seal(&mut fixture.snapshot);
        let frame = serde_json::from_str(&fixture.frame(false)).unwrap();
        assert!(
            index
                .stage_current_install(
                    || Ok(1),
                    Some(&frame),
                    None,
                    &Default::default(),
                    &BTreeMap::from([(
                        fixture.snapshot.realm_id.to_string(),
                        &realm_fixture::state_projection(&fixture.snapshot)
                    )]),
                    &|| Ok(()),
                    None,
                    None,
                    None,
                )
                .await
                .is_err(),
            "{scenario}"
        );
        assert_eq!(index.generation.load(Ordering::Acquire), 1);
        assert_eq!(
            index
                .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                .await
                .unwrap()
                .rows,
            vec![fixture.message],
            "old cut {scenario}"
        );
    }
}

#[tokio::test]
async fn search_requires_active_strand_and_current_realm_evidence() {
    for scenario in realm_fixture::SCENARIOS {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("realm-search.sqlite");
        let index = super::super::tests::index(&path, 0).await;
        let mut fixture = realm_fixture::Fixture::new();
        // Source changes on an existing row are rejected at installation.
        // A first cut must also refuse to read a misbound Strand source.
        if scenario == "wrong_source" {
            fixture.change(scenario);
        }
        let frame: arkret_sdk::sync::AccountSubscribeFrame =
            serde_json::from_str(&fixture.frame(true)).unwrap();
        let realm = fixture.snapshot.realm_id.to_string();
        let staged = index
            .stage_current_install(
                || Ok(0),
                Some(&frame),
                None,
                &Default::default(),
                &BTreeMap::from([(
                    realm.clone(),
                    &realm_fixture::state_projection(&fixture.snapshot),
                )]),
                &|| Ok(()),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        staged.finish();
        let initial = index
            .read_search_page(&fixture.actor, None, realm_fixture::at(20))
            .await
            .map(|page| page.rows)
            .map_err(|error| error.to_string());
        if scenario == "wrong_source" {
            let denied =
                Err("Strand current source stream differs from its security scope".to_owned());
            assert_eq!(initial, denied);
            drop(index);
            let reopened = super::super::tests::index(&path, 1).await;
            assert_eq!(
                reopened
                    .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                    .await
                    .map(|page| page.rows)
                    .map_err(|error| error.to_string()),
                denied
            );
            continue;
        }
        assert_eq!(
            initial,
            Ok(vec![fixture.message.clone()]),
            "initial {scenario}"
        );
        fixture.change(scenario);
        if matches!(scenario, "wrong_id" | "wrong_realm" | "wrong_schema") {
            assert!(serde_json::to_value(&fixture.snapshot).is_err());
            continue;
        }
        let frame = serde_json::from_str(&fixture.frame(false)).unwrap();
        index
            .stage_current_install(
                || Ok(1),
                Some(&frame),
                None,
                &Default::default(),
                &BTreeMap::from([(realm, &realm_fixture::state_projection(&fixture.snapshot))]),
                &|| Ok(()),
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .finish();
        let expected = realm_fixture::expected_search_result(
            scenario,
            Vec::<arkret_wire::CommittedEventFullView>::new(),
        );
        assert_eq!(
            index
                .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                .await
                .map(|page| page.rows)
                .map_err(|error| error.to_string()),
            expected,
            "live {scenario}"
        );
        drop(index);
        let reopened = super::super::tests::index(&path, 2).await;
        assert_eq!(
            reopened
                .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                .await
                .map(|page| page.rows)
                .map_err(|error| error.to_string()),
            expected,
            "reopened {scenario}"
        );
    }
}

#[tokio::test]
async fn search_authorization_context_uses_one_complete_cut_on_cold_reopen() {
    for case in realm_fixture::authorization_cases() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("authorization-search.sqlite");
        let index = super::super::tests::index(&path, 0).await;
        let fixture = &case.fixture;
        let message = arkret_sdk::MessageId::from_event_id(&fixture.message.event.event_id);
        let cached = serde_json::from_str(&case.cached_originals_frame()).unwrap();
        index.stage_frame(0, &cached).await.unwrap().finish();
        let record: SearchRecord = index
            .latest(&format!("{}search/{message}/", index.prefix), 1)
            .await
            .unwrap()
            .unwrap();
        assert!(record.create.is_some() || record.revision.is_some());
        assert!(
            index
                .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                .await
                .unwrap()
                .rows
                .is_empty(),
            "missing cut {}",
            case.name
        );

        let frame = serde_json::from_str(&fixture.frame(true)).unwrap();
        index
            .stage_current_install(
                || Ok(1),
                Some(&frame),
                None,
                &Default::default(),
                &BTreeMap::from([(
                    fixture.snapshot.realm_id.to_string(),
                    &realm_fixture::state_projection(&fixture.snapshot),
                )]),
                &|| Ok(()),
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .finish();
        let generation = 2;
        let expected = if case.visible {
            vec![fixture.message.clone()]
        } else {
            vec![]
        };
        case.assert_search_result(
            index
                .read_search_page(&case.requester, None, realm_fixture::at(20))
                .await
                .map(|page| page.rows)
                .map_err(|error| error.to_string()),
            expected.clone(),
            "live",
        );
        if !case.malformed_current {
            assert_eq!(
                index
                    .read_search_page(&fixture.actor, None, realm_fixture::at(20))
                    .await
                    .unwrap()
                    .rows,
                vec![fixture.message.clone()],
                "holder control {}",
                case.name
            );
        }
        drop(index);
        let cold = super::super::tests::index(&path, generation).await;
        let record: SearchRecord = cold
            .latest(&format!("{}search/{message}/", cold.prefix), generation)
            .await
            .unwrap()
            .unwrap();
        assert!(record.create.is_some() || record.revision.is_some());
        case.assert_search_result(
            cold.read_search_page(&case.requester, None, realm_fixture::at(20))
                .await
                .map(|page| page.rows)
                .map_err(|error| error.to_string()),
            expected,
            "cold",
        );
    }
}

pub(crate) async fn authorized_store() -> (
    tempfile::TempDir,
    crate::state::LocalStateStore,
    crate::config::ActiveAccountContext,
    CommittedEventFullView,
) {
    let (directory, _, snapshot, originals, actor) = setup().await;
    let account = crate::test_support::AccountFixture::new("did:web:alice.example")
        .station(actor.as_account_id().unwrap().station_id.as_str())
        .device("ak:device:0196419b-0000-7000-8000-000000000001")
        .build();
    let mut store = crate::state::LocalStateStore::with_path(directory.path().join("holder.json"));
    store.switch_active_account(&account).unwrap();
    store.set_current_reset_required(false);
    let now = arkret_canonical::Timestamp::now();
    store.set_session_grant(Some(crate::state::PersistedSessionGrant {
        session_grant: crate::identity::account_auth::grant_dpop::test_session_grant_secret(
            "fixture-grant",
        ),
        session_private_key_pem: String::new(),
        grant_ref: crate::identity::account_auth::grant_dpop::test_session_grant_ref(
            account.authority.station_id.clone(),
        ),
        audience_id: account.authority.station_id.clone(),
        granted_scope: Vec::new(),
        account_id: account.authority.clone(),
        device_id: account.device_id.clone(),
        station_url: account.server_url.clone(),
        grant_expires_at: Some(now + jiff::SignedDuration::from_hours(1)),
        stored_at: now,
        pending_refresh: None,
    }));
    let attested_at = now - jiff::SignedDuration::from_secs(1);
    store.set_device_authoring_authority(Some(crate::state::PersistedDeviceAuthoringAuthority {
        account_id: account.authority.clone(),
        device_id: account.device_id.clone(),
        device_projection: arkret_models_crypto::VerifiedDeviceProjection {
            device_signing_key_did: arkret_sdk::DidKey::new(
                "did:key:z6MkhHrTbtosB4xyyJM217fS4ry35F7JhZ5oA9uVHErBJDL5",
            )
            .unwrap(),
            hpke_key: arkret_sdk::NonEmptyString::new("fixture-hpke").unwrap(),
            device_authorize_event_id: originals[0].event.event_id.clone(),
            authorized_device_generation: 0,
            authorization_window: arkret_models_crypto::DeviceAuthorizationWindow {
                not_before: now - jiff::SignedDuration::from_hours(1),
                expires_at: None,
            },
            attested_at,
            expires_at: crate::test_support::fixture_expiry(
                attested_at,
                arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation,
            ),
        },
        authoring_generation: crate::identity::authoring_generation::AuthoringGeneration {
            authority_model:
                crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: account.authority.principal_id.clone(),
            generation_ref: "generation-0".into(),
        },
    }));
    let index = CurrentIndex::open(&account.authority, 0, store.current_index_location())
        .await
        .unwrap();
    let staged = stage(
        &index,
        &snapshot,
        originals
            .iter()
            .cloned()
            .map(arkret_sdk::CommittedEventView::Full)
            .collect(),
        0,
    )
    .await;
    store.commit_current_stage_for_test(staged).unwrap();
    (directory, store, account, originals[0].clone())
}

pub(crate) async fn install_account_scope_frame(
    store: &mut crate::state::LocalStateStore,
    frame: &AccountSubscribeFrame,
) {
    let index = CurrentIndex::open(
        &store.active_authority().unwrap(),
        store.current_generation(),
        store.current_index_location(),
    )
    .await
    .unwrap();
    let mut stage = index
        .stage_current_install(
            || Ok(store.current_generation()),
            Some(frame),
            None,
            &Default::default(),
            &Default::default(),
            &|| Ok(()),
            None,
            None,
            Some(&|| store.account_scope_resets(frame)),
        )
        .await
        .unwrap();
    stage.arm_account_commit();
    store
        .verified_projection_transaction(|store| {
            let frame = store
                .prepare_account_demand_frame(frame)
                .map_err(|e| e.to_string())?;
            store
                .finish_account_demand_frame(&frame)
                .map_err(|e| e.to_string())?;
            store.set_current_generation(stage.generation());
            Ok(())
        })
        .unwrap();
    stage.finish();
}

pub(crate) async fn install_search_disclosure(
    store: &mut crate::state::LocalStateStore,
    full: bool,
    abandon: bool,
) {
    let (_directory, _unused, mut snapshot, originals, _actor) = setup().await;
    let index = CurrentIndex::open(
        &store.active_authority().unwrap(),
        store.current_generation(),
        store.current_index_location(),
    )
    .await
    .unwrap();
    for row in &mut snapshot.current_state_entries {
        *row = index
            .ready_selector(
                snapshot.realm_id.as_str(),
                selector_of(row),
                store.current_generation(),
            )
            .await
            .unwrap()
            .unwrap();
    }
    // Replaying a Full changes disclosure, not the already observed head.
    // Keep the latest accepted cut even when exercising an omitted crop.
    snapshot.visible_stream_heads = index
        .progress_at(snapshot.realm_id.as_str(), store.current_generation())
        .await
        .unwrap()
        .signed_snapshot
        .unwrap()
        .stream_heads;
    {
        let mut state = snapshot.clone();
        FixtureStation::did_web().sign_snapshot(&mut state);
        snapshot.snapshot_id = state.snapshot_id;
        snapshot.signature = state.signature;
    }
    let rows = if full {
        vec![arkret_sdk::CommittedEventView::Full(originals[0].clone())]
    } else {
        vec![
            serde_json::from_value(json!({
                "commit":originals[0].commit,"event_disclosure":{"status":"withheld"}
            }))
            .unwrap(),
        ]
    };
    let staged = stage(&index, &snapshot, rows, store.current_generation()).await;
    if abandon {
        drop(staged);
    } else {
        store.commit_current_stage_for_test(staged).unwrap();
    }
}

pub(crate) async fn install_current_only_search_redaction(
    store: &mut crate::state::LocalStateStore,
) {
    install_current_only_redaction(store, false).await;
}

pub(crate) fn search_policy(
    original: &CommittedEventFullView,
    kind: arkret_wire::PolicyKind,
    not_before: Option<arkret_canonical::Timestamp>,
    expires_at: Option<arkret_canonical::Timestamp>,
) -> arkret_models_kernel::governance::operation_wire::Policy {
    let mut policy: arkret_models_kernel::governance::operation_wire::Policy =
        serde_json::from_value(json!({
            "id":"ak:policy:0198ff00-0000-7000-8000-000000000001",
            "schema":"ak.schema.policy.v1", "realm_id":original.event.require_realm_id().unwrap(),
            "policy_kind":kind,"default_effect":"allow",
            "rules":[{"rule_key":"read","kind":"action","effect":"deny","actions":["ak.strand.read"]}],
            "created_by":original.event.actor_id,
            "created_at":arkret_sdk::canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_hours(1)),
        })).unwrap();
    policy.not_before = not_before;
    policy.expires_at = expires_at;
    policy.validate().unwrap();
    policy
}

pub(crate) async fn install_search_field_rule(
    store: &mut crate::state::LocalStateStore,
    handling: &str,
) {
    let (_directory, _unused, mut snapshot, originals, actor) = setup().await;
    let original = &originals[0];
    let arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(root_event) =
        &original.commit.authority_ref
    else {
        panic!("fixture must have a genesis authority")
    };
    let root = json!({"kind":"realm_root","realm_id":snapshot.realm_id,
        "authority_event_id":root_event,"authority_generation":"0"});
    let mut grant = json!({"schema":"ak.schema.capability.v1","realm_id":snapshot.realm_id,
        "issuer_actor_id":actor,"subject":actor,"actions":["ak.object.read_content"],
        "resources":[{"kind":"realm","realm_id":snapshot.realm_id}],
        "constraints":[{"constraint_kind":"field_access","effect":"allow","sensitive_fields":["content.body"],"sensitive_handling":handling}],
        "issuer_authority_refs":[root],"issued_at":arkret_sdk::canonical::format_timestamp_canonical(original.event.created_at)});
    let (_, _, later) = verified_realm_fixture_as(
        "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI"
            .parse()
            .unwrap(),
        vec![
            ("ak.message.create".into(), json!(original.event.payload)),
            ("ak.capability.grant".into(), json!({"grant":grant})),
        ],
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    assert_eq!(&later[0], original);
    let full = &later[1];
    let id = arkret_wire::GrantId::from_event_id(&full.event.event_id);
    grant["id"] = json!(id);
    grant["authority_root_ref"] = root;
    grant["authority_depth"] = json!(1);
    grant["status"] = json!("active");
    let row = |selector, value| CurrentState::Value {
        selector,
        value,
        revision: CurrentRevision {
            commit_id: full.commit.commit_id.clone(),
            stream_position: full.commit.stream_position,
        },
    };
    let index = CurrentIndex::open(
        &store.active_authority().unwrap(),
        store.current_generation(),
        store.current_index_location(),
    )
    .await
    .unwrap();
    for entry in &mut snapshot.current_state_entries {
        *entry = index
            .ready_selector(
                snapshot.realm_id.as_str(),
                selector_of(entry),
                store.current_generation(),
            )
            .await
            .unwrap()
            .unwrap();
    }
    snapshot
        .current_state_entries
        .retain(|r| !matches!(selector_of(r), CurrentSelector::RealmAuthorityRoot));
    snapshot.current_state_entries.extend([
        row(CurrentSelector::RealmAuthorityRoot,json!({"controller_actor_id":actor,"controller_epoch":0,"authority_generation":"0","authority_event_id":root_event})),
        row(CurrentSelector::CapabilityGrant {grant_id:id}, grant)
    ]);
    snapshot.visible_stream_heads[0].stream_position = full.commit.stream_position;
    snapshot.visible_stream_heads[0].commit_id = full.commit.commit_id.clone();
    {
        let mut state = snapshot.clone();
        FixtureStation::did_web().sign_snapshot(&mut state);
        snapshot.snapshot_id = state.snapshot_id;
        snapshot.signature = state.signature;
    }
    let staged = stage(&index, &snapshot, vec![], store.current_generation()).await;
    store.commit_current_stage_for_test(staged).unwrap();
}

pub(crate) async fn install_search_policies(
    store: &mut crate::state::LocalStateStore,
    policies: &[arkret_models_kernel::governance::operation_wire::Policy],
) {
    assert!(!policies.is_empty());
    let (_directory, _unused, mut snapshot, originals, _actor) = setup().await;
    let original = &originals[0];
    let mut entries = vec![("ak.message.create".into(), json!(original.event.payload))];
    entries.extend(policies.iter().map(|policy| {
        policy.validate().unwrap();
        assert_eq!(policy.realm_id.as_ref(), Some(&snapshot.realm_id));
        (
            "ak.policy.set".into(),
            json!({"policy_id":policy.id,"value":policy}),
        )
    }));
    let (_, _, later) = verified_realm_fixture_as(
        "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI"
            .parse()
            .unwrap(),
        entries,
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    assert_eq!(later[0], *original);
    let index = CurrentIndex::open(
        &store.active_authority().unwrap(),
        store.current_generation(),
        store.current_index_location(),
    )
    .await
    .unwrap();
    let previous = &later[later.len() - 2];
    assert_eq!(
        index
            .progress_at(snapshot.realm_id.as_str(), store.current_generation())
            .await
            .unwrap()
            .signed_snapshot
            .unwrap()
            .stream_heads[0]
            .commit_id,
        previous.commit.commit_id
    );
    for row in &mut snapshot.current_state_entries {
        *row = index
            .ready_selector(
                snapshot.realm_id.as_str(),
                selector_of(row),
                store.current_generation(),
            )
            .await
            .unwrap()
            .unwrap();
    }
    let full = later.last().unwrap();
    snapshot.visible_stream_heads[0].stream_position = full.commit.stream_position;
    snapshot.visible_stream_heads[0].commit_id = full.commit.commit_id.clone();
    snapshot.current_state_entries.push(CurrentState::Value {
        selector: CurrentSelector::Policy {
            policy_id: policies.last().unwrap().id.clone(),
        },
        revision: CurrentRevision {
            commit_id: full.commit.commit_id.clone(),
            stream_position: full.commit.stream_position,
        },
        value: json!(policies.last().unwrap()),
    });
    {
        let mut state = snapshot.clone();
        FixtureStation::did_web().sign_snapshot(&mut state);
        snapshot.snapshot_id = state.snapshot_id;
        snapshot.signature = state.signature;
    }
    let staged = stage(&index, &snapshot, vec![], store.current_generation()).await;
    store.commit_current_stage_for_test(staged).unwrap();
}

pub(crate) async fn install_current_only_search_event_redaction(
    store: &mut crate::state::LocalStateStore,
) {
    install_current_only_redaction(store, true).await;
}

async fn install_current_only_redaction(
    store: &mut crate::state::LocalStateStore,
    event_target: bool,
) {
    let (_directory, _unused, mut snapshot, originals, _actor) = setup().await;
    let original = &originals[0];
    let subject = if event_target {
        original.event.event_id.to_string()
    } else {
        MessageId::from_event_id(&original.event.event_id).to_string()
    };
    let (_, _, later) = verified_realm_fixture_as(
        "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI"
            .parse()
            .unwrap(),
        vec![
            (
                "ak.message.create".into(),
                serde_json::to_value(&original.event.payload).unwrap(),
            ),
            (
                if event_target {
                    "ak.redaction"
                } else {
                    "ak.message.redact"
                }
                .into(),
                if event_target {
                    json!({"target_ref":subject,"preserve":["actor_id","created_at"]})
                } else {
                    json!({"message_id":subject})
                },
            ),
        ],
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    assert_eq!(later[0], *original);
    let redaction = &later[1];
    snapshot.visible_stream_heads[0].stream_position = redaction.commit.stream_position;
    snapshot.visible_stream_heads[0].commit_id = redaction.commit.commit_id.clone();
    snapshot.current_state_entries.push(CurrentState::Value {
        selector: CurrentSelector::ObjectRedaction {
            target_ref: subject.clone(),
        },
        revision: CurrentRevision {
            commit_id: redaction.commit.commit_id.clone(),
            stream_position: redaction.commit.stream_position,
        },
        value: realm_fixture::redaction_value(original, redaction, &subject),
    });
    let index = CurrentIndex::open(
        &store.active_authority().unwrap(),
        store.current_generation(),
        store.current_index_location(),
    )
    .await
    .unwrap();
    // Preserve the installed bytes and revision of unchanged currents.
    for row in &mut snapshot.current_state_entries {
        if !matches!(selector_of(row), CurrentSelector::ObjectRedaction { .. }) {
            *row = index
                .ready_selector(
                    snapshot.realm_id.as_str(),
                    selector_of(row),
                    store.current_generation(),
                )
                .await
                .unwrap()
                .unwrap();
        }
    }
    {
        let mut state = snapshot.clone();
        FixtureStation::did_web().sign_snapshot(&mut state);
        snapshot.snapshot_id = state.snapshot_id;
        snapshot.signature = state.signature;
    }
    let staged = stage(&index, &snapshot, vec![], store.current_generation()).await;
    store.commit_current_stage_for_test(staged).unwrap();
}

pub(crate) async fn install_search_revision(
    store: &mut crate::state::LocalStateStore,
    include_original: bool,
) -> CommittedEventFullView {
    let (_directory, _unused, mut snapshot, originals, _actor) = setup().await;
    let original = &originals[0];
    let (_, _, later) = verified_realm_fixture_as(
        "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI"
            .parse()
            .unwrap(),
        vec![
            ("ak.message.create".into(), json!(original.event.payload)),
            (
                "ak.message.revise".into(),
                json!({
                    "message_id": MessageId::from_event_id(&original.event.event_id),
                    "creation_context": {
                        "strand_id": original.event.payload.get("strand_id"),
                        "created_at": original.event.created_at,
                        "created_by": original.event.actor_id
                    },
                    "expected_commit_id": original.commit.commit_id,
                    "content": {"kind": "ak.content.text", "format": "plain", "body": "current replacement needle"}
                }),
            ),
        ],
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    assert_eq!(later[0], *original);
    let revision = later[1].clone();
    snapshot.visible_stream_heads[0].stream_position = revision.commit.stream_position;
    snapshot.visible_stream_heads[0].commit_id = revision.commit.commit_id.clone();
    let index = CurrentIndex::open(
        &store.active_authority().unwrap(),
        store.current_generation(),
        store.current_index_location(),
    )
    .await
    .unwrap();
    for current in &mut snapshot.current_state_entries {
        if matches!(
            selector_of(current),
            CurrentSelector::MessageRevision { .. }
        ) {
            *current = CurrentState::Value {
                selector: selector_of(current).clone(),
                revision: CurrentRevision {
                    commit_id: revision.commit.commit_id.clone(),
                    stream_position: revision.commit.stream_position,
                },
                value: json!(revision.event.payload),
            };
        } else {
            *current = index
                .ready_selector(
                    snapshot.realm_id.as_str(),
                    selector_of(current),
                    store.current_generation(),
                )
                .await
                .unwrap()
                .unwrap();
        }
    }
    {
        let mut state = snapshot.clone();
        FixtureStation::did_web().sign_snapshot(&mut state);
        snapshot.snapshot_id = state.snapshot_id;
        snapshot.signature = state.signature;
    }
    let rows = if include_original {
        vec![arkret_sdk::CommittedEventView::Full(revision.clone())]
    } else {
        vec![]
    };
    let staged = stage(&index, &snapshot, rows, store.current_generation()).await;
    store.commit_current_stage_for_test(staged).unwrap();
    revision
}

pub(crate) async fn setup() -> (
    tempfile::TempDir,
    CurrentIndex,
    arkret_sdk::RealmStateSnapshot,
    Vec<CommittedEventFullView>,
    arkret_sdk::ActorId,
) {
    let directory = tempfile::tempdir().unwrap();
    let index = super::super::tests::index(&directory.path().join("search.sqlite"), 0).await;
    let strand = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [73; 32],
    ));
    let (bundle, _, originals) = verified_realm_fixture_as(
        "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI"
            .parse()
            .unwrap(),
        vec![(
            "ak.message.create".into(),
            json!({"strand_id":strand,"track_name":"discussion", "content":{"kind":"ak.content.text","format":"plain","body":"exact original needle"}}),
        )],
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    let create = &originals[0];
    let actor = create.event.actor_id.clone();
    let revision = CurrentRevision {
        commit_id: create.commit.commit_id.clone(),
        stream_position: create.commit.stream_position,
    };
    let mut snapshot = arkret_sdk::RealmStateSnapshot {
        snapshot_id: arkret_sdk::RealmSnapshotId::from_digest([0; 32]),
        realm_id: bundle.current_assertion.realm_id.clone(),
        governance_generation: 0,
        visible_stream_heads: vec![arkret_sdk::CommitStreamHead {
            stream_ref: create.commit.stream_ref.clone(),
            commit_id: create.commit.commit_id.clone(),
            stream_position: create.commit.stream_position,
        }],
        current_state_entries: vec![
            CurrentState::Value {
                selector: CurrentSelector::MemberState {
                    actor_id: actor.clone(),
                },
                revision: revision.clone(),
                value: json!({"membership":"join"}),
            },
            CurrentState::Value {
                selector: CurrentSelector::Strand {
                    strand_id: strand.clone(),
                },
                revision: revision.clone(),
                value: serde_json::to_value(arkret_sdk::Strand::discussion(
                    strand,
                    bundle.current_assertion.realm_id.clone(),
                    "Search",
                    actor.clone(),
                ))
                .unwrap(),
            },
            CurrentState::Value {
                selector: CurrentSelector::MessageRevision {
                    message_id: MessageId::from_event_id(&create.event.event_id),
                },
                revision,
                value: json!(create.event.payload),
            },
        ],
        retention_and_history_floor: arkret_sdk::RetentionAndHistoryFloor {
            history_access: arkret_sdk::HistoryAccess::SinceJoin,
            stream_floors: vec![arkret_sdk::StreamHistoryFloor {
                stream_ref: create.commit.stream_ref.clone(),
                oldest_position: 0,
            }],
        },
        created_at: fixture_time(10),
        signature: bundle.genesis_commit.signature,
    };
    let genesis: arkret_sdk::RealmCreatePayload =
        serde_json::from_value(json!(bundle.genesis_event.payload)).unwrap();
    snapshot.current_state_entries.push(CurrentState::Value {
        selector: CurrentSelector::RealmGenesis,
        revision: CurrentRevision {
            commit_id: bundle.genesis_commit.commit_id.clone(),
            stream_position: 0,
        },
        value: json!(genesis.object),
    });
    for (selector, value) in [
        (
            CurrentSelector::RealmProfile,
            json!(arkret_sdk::RealmProfile::new("Search").unwrap()),
        ),
        (
            CurrentSelector::RealmSettings,
            crate::test_support::realm_settings(),
        ),
    ] {
        snapshot.current_state_entries.push(CurrentState::Value {
            selector,
            revision: CurrentRevision {
                commit_id: create.commit.commit_id.clone(),
                stream_position: create.commit.stream_position,
            },
            value,
        });
    }
    {
        let mut state = snapshot.clone();
        FixtureStation::did_web().sign_snapshot(&mut state);
        snapshot.snapshot_id = state.snapshot_id;
        snapshot.signature = state.signature;
    }
    (directory, index, snapshot, originals, actor)
}

async fn stage(
    index: &CurrentIndex,
    snapshot: &arkret_sdk::RealmStateSnapshot,
    rows: Vec<arkret_sdk::CommittedEventView>,
    generation: u64,
) -> CurrentStage {
    let realm = snapshot.realm_id.to_string();
    let frame = serde_json::from_value(json!({"kind":"delta", "cursor":"ak:cursor:YQ", "realms_page":{&realm:{"current":{"realm_id":snapshot.realm_id,"governance_generation":"0","stream_heads":snapshot.visible_stream_heads,"entries":snapshot.current_state_entries.iter().map(|entry| entry.compact_for_realm(&snapshot.realm_id).unwrap()).collect::<Vec<_>>()},"committed_events":rows}}})).unwrap();
    index
        .stage_current_install(
            || Ok(generation),
            Some(&frame),
            None,
            &Default::default(),
            &BTreeMap::from([(realm, &realm_fixture::state_projection(snapshot))]),
            &|| Ok(()),
            None,
            None,
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn product_continuity_matches_durable_cut_and_rejects_changed_access() {
    let (_dir, index, snapshot, originals, _) = setup().await;
    let realm = snapshot.realm_id.as_str();
    let rows = originals
        .into_iter()
        .map(arkret_sdk::CommittedEventView::Full)
        .collect();
    let staged = stage(&index, &snapshot, rows, 0).await;
    let preview = staged.product_continuity(realm).await.unwrap();
    assert_eq!(index.generation.load(Ordering::Acquire), 0);
    staged.finish();
    let cut = index.read_realm_cut(realm).await.unwrap();
    assert!(cut.complete);
    assert_eq!(preview.view.entries, cut.entries);
    assert_eq!(
        preview.view.realm_stream_position,
        cut.realm_stream_position
    );
    assert_eq!(preview.view.since_join_floor, cut.since_join_floor);
    let grants = index
        .search_grant_cut(&snapshot.realm_id, cut.generation)
        .await
        .unwrap();
    assert!(preview.grants.same_authority(&grants));
    let mut old = preview.view.clone();
    old.entries
        .retain(|entry| !matches!(selector_of(entry), CurrentSelector::MessageRevision { .. }));
    assert!(old.entries.len() < preview.view.entries.len());
    assert!(preview.preserves_display(&old));
    old.complete_cut = false;
    assert!(!preview.preserves_display(&old));
    old.complete_cut = true;
    old.since_join_floor = Some(u64::MAX);
    assert!(!preview.preserves_display(&old));
    old.since_join_floor = preview.view.since_join_floor;
    old.entries.pop();
    assert!(!preview.preserves_display(&old));
}

#[tokio::test]
async fn search_current_index_requires_publication_and_survives_reopen() {
    let (directory, index, snapshot, originals, actor) = setup().await;
    let rows = originals
        .iter()
        .cloned()
        .map(arkret_sdk::CommittedEventView::Full)
        .collect();
    let staged = stage(&index, &snapshot, rows, 0).await;
    // An abandoned stage must not publish candidates at the old account cut.
    drop(staged);
    assert!(
        index
            .read_search_page(&actor, None, fixture_time(20))
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    stage(
        &index,
        &snapshot,
        originals
            .iter()
            .cloned()
            .map(arkret_sdk::CommittedEventView::Full)
            .collect(),
        0,
    )
    .await
    .finish();
    assert_eq!(
        index
            .read_search_page(&actor, None, fixture_time(20))
            .await
            .unwrap()
            .rows,
        originals
    );
    let reopened = super::super::tests::index(&directory.path().join("search.sqlite"), 1).await;
    assert_eq!(
        reopened
            .read_search_page(&actor, None, fixture_time(20))
            .await
            .unwrap()
            .rows,
        originals
    );
    let holder = super::super::super::LocalStateStore::default();
    let device: arkret_sdk::DeviceId = "ak:device:0196419b-0000-7000-8000-000000000001"
        .parse()
        .unwrap();
    let shown = crate::views::chat::model::chat_messages_from_search_originals(
        &originals,
        &holder,
        actor.as_account_id().unwrap(),
        &device,
    );
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].body, "exact original needle");
    assert_eq!(
        shown[0].crypto_state,
        crate::views::chat::model::MessageCryptoState::Plaintext
    );
    let other = arkret_sdk::ActorId::account(AccountId::new(
        actor.signing_principal_id().unwrap().clone(),
        "ak:did_core:web:other.example".parse().unwrap(),
    ));
    assert!(
        reopened
            .read_search_page(&other, None, fixture_time(20))
            .await
            .unwrap()
            .rows
            .is_empty()
    );
}

#[tokio::test]
async fn search_current_index_revocation_floor_and_withheld_suppress_originals() {
    for scenario in [
        "leave",
        "floor",
        "withheld",
        "wrong_scope",
        "missing_strand",
    ] {
        let (_directory, index, mut snapshot, originals, actor) = setup().await;
        stage(
            &index,
            &snapshot,
            originals
                .iter()
                .cloned()
                .map(arkret_sdk::CommittedEventView::Full)
                .collect(),
            0,
        )
        .await
        .finish();
        match scenario {
            "leave" => {
                let CurrentState::Value { value, .. } = &mut snapshot.current_state_entries[0];
                *value = json!({"membership":"leave"});
            }
            "floor" => {
                snapshot.retention_and_history_floor.stream_floors[0].oldest_position =
                    originals[0].commit.stream_position + 1
            }
            "wrong_scope" => {
                let CurrentState::Value { value, .. } = &mut snapshot.current_state_entries[1];
                value["realm_id"] = json!("ak:realm:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD");
            }
            "missing_strand" => {
                snapshot.current_state_entries.remove(1);
            }
            _ => {}
        }
        // Fresh signed-cut changes must use a newer row coordinate.
        for row in &mut snapshot.current_state_entries {
            if !matches!(
                (scenario, selector_of(row)),
                ("leave", CurrentSelector::MemberState { .. })
                    | ("wrong_scope", CurrentSelector::Strand { .. })
            ) {
                continue;
            }
            let CurrentState::Value { revision, .. } = row;
            revision.stream_position += 1;
            revision.commit_id = arkret_sdk::StreamCommitId::from_digest([83; 32]);
        }
        snapshot.visible_stream_heads[0].stream_position += 1;
        snapshot.visible_stream_heads[0].commit_id =
            arkret_sdk::StreamCommitId::from_digest([83; 32]);
        if scenario == "wrong_scope" {
            assert!(serde_json::to_value(&snapshot).is_err());
            continue;
        }
        {
            let mut state = snapshot.clone();
            FixtureStation::did_web().sign_snapshot(&mut state);
            snapshot.snapshot_id = state.snapshot_id;
            snapshot.signature = state.signature;
        }
        let rows = if scenario == "withheld" {
            vec![
                serde_json::from_value(
                    json!({"commit":originals[0].commit,"event_disclosure":{"status":"withheld"}}),
                )
                .unwrap(),
            ]
        } else {
            vec![]
        };
        stage(&index, &snapshot, rows, 1).await.finish();
        if scenario == "withheld" {
            let message = MessageId::from_event_id(&originals[0].event.event_id);
            let record: SearchRecord = index
                .latest(&format!("{}search/{message}/", index.prefix), 2)
                .await
                .unwrap()
                .unwrap();
            assert!(record.create.is_none() && !record.redacted);
        }
        assert!(
            index
                .read_search_page(&actor, None, fixture_time(20))
                .await
                .map(|p| p.rows.is_empty())
                .unwrap_or(true),
            "{scenario}"
        );
    }
}

#[tokio::test]
async fn search_current_index_uses_latest_committed_revision_and_redaction() {
    let (_directory, index, mut snapshot, originals, actor) = setup().await;
    stage(
        &index,
        &snapshot,
        originals
            .iter()
            .cloned()
            .map(arkret_sdk::CommittedEventView::Full)
            .collect(),
        0,
    )
    .await
    .finish();
    let create = &originals[0];
    let message = MessageId::from_event_id(&create.event.event_id);
    let create_payload = serde_json::to_value(&create.event.payload).unwrap();
    let revise = json!({
        "message_id": message,
        "creation_context": {
            "strand_id": create_payload["strand_id"],
            "created_at": create.event.created_at,
            "created_by": create.event.actor_id
        },
        "expected_commit_id": create.commit.commit_id,
        "content": {"kind": "ak.content.text", "format": "plain", "body": "latest replacement needle"}
    });
    let redact = json!({"message_id":message});
    let (_, _, later) = verified_realm_fixture_as(
        "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI"
            .parse()
            .unwrap(),
        vec![
            ("ak.message.create".into(), create_payload),
            ("ak.message.revise".into(), revise),
            ("ak.message.redact".into(), redact),
        ],
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    assert_eq!(later[0], *create);
    let holder = super::super::super::LocalStateStore::default();
    let device = "ak:device:0196419b-0000-7000-8000-000000000001"
        .parse()
        .unwrap();
    for (generation, row) in later.iter().enumerate().skip(1) {
        snapshot.visible_stream_heads[0].stream_position = row.commit.stream_position;
        snapshot.visible_stream_heads[0].commit_id = row.commit.commit_id.clone();
        if row.event.kind == EventKind::MessageRevise {
            snapshot.current_state_entries[2] = CurrentState::Value {
                selector: CurrentSelector::MessageRevision {
                    message_id: message.clone(),
                },
                revision: CurrentRevision {
                    commit_id: row.commit.commit_id.clone(),
                    stream_position: row.commit.stream_position,
                },
                value: json!(row.event.payload),
            };
        }
        {
            let mut state = snapshot.clone();
            FixtureStation::did_web().sign_snapshot(&mut state);
            snapshot.snapshot_id = state.snapshot_id;
            snapshot.signature = state.signature;
        }
        stage(
            &index,
            &snapshot,
            vec![arkret_sdk::CommittedEventView::Full(row.clone())],
            generation as u64,
        )
        .await
        .finish();
        let page = index
            .read_search_page(&actor, None, fixture_time(20))
            .await
            .unwrap();
        if row.event.kind == EventKind::MessageRevise {
            assert_eq!(page.rows, vec![create.clone(), row.clone()]);
            let shown = crate::views::chat::model::chat_messages_from_search_originals(
                &page.rows,
                &holder,
                actor.as_account_id().unwrap(),
                &device,
            );
            assert_eq!(shown.len(), 1);
            assert_eq!(shown[0].body, "latest replacement needle");
            // A corrupted latest original must not fall back to the old
            // create body merely because that older proof still verifies.
            let key = format!(
                "{}search/{message}/{}",
                index.prefix,
                version(generation as u64 + 1)
            );
            let bytes = index.backend.get(&key).await.unwrap().unwrap();
            let mut corrupt: SearchRecord = serde_json::from_slice(&bytes).unwrap();
            corrupt
                .revision
                .as_mut()
                .unwrap()
                .event
                .payload
                .get_mut("content")
                .unwrap()["body"] = json!("tampered needle");
            index
                .backend
                .apply(
                    vec![],
                    vec![(key.clone(), serde_json::to_vec(&corrupt).unwrap())],
                )
                .await
                .unwrap();
            assert!(
                index
                    .read_search_page(&actor, None, fixture_time(20))
                    .await
                    .unwrap()
                    .rows
                    .is_empty()
            );
            index
                .backend
                .apply(vec![], vec![(key, bytes)])
                .await
                .unwrap();
        } else {
            assert!(page.rows.is_empty());
        }
    }
}

#[tokio::test]
async fn recovered_search_extends_only_over_contiguous_full_pages() {
    use arkret_sdk::CommittedEventView;
    let (_dir, index, _, originals, _) = setup().await;
    let original = &originals[0];
    let first = CommittedEventView::Full(original.clone());
    let station = FixtureStation::did_web();
    let next = |previous: &CommittedEventView| {
        let mut row = original.clone();
        row.commit.previous_commit_ref = Some(previous.commit().commit_id.clone());
        row.commit.stream_position = previous.commit().stream_position + 1;
        row.commit = station.seal_commit(row.commit);
        CommittedEventView::Full(row)
    };
    let second = next(&first);
    let third = next(&second);
    let hidden: CommittedEventView = serde_json::from_value(json!({
        "commit": second.commit(), "event_disclosure": {"status":"withheld"}
    }))
    .unwrap();
    for (tail, continuous) in [
        (vec![second.clone(), third.clone()], true),
        (vec![third.clone()], false),
        (vec![hidden, third.clone()], false),
    ] {
        let mut writes = BTreeMap::new();
        index
            .stage_search_suffix(std::slice::from_ref(&first), 0, "page", &mut writes)
            .await
            .unwrap();
        index
            .stage_search_suffix(&tail, 0, "page", &mut writes)
            .await
            .unwrap();
        // The Account and live paths can both return the same final row.
        index
            .stage_search_suffix(std::slice::from_ref(&third), 0, "page", &mut writes)
            .await
            .unwrap();
        let proof: SearchSuffix = serde_json::from_slice(writes.values().next().unwrap()).unwrap();
        assert_eq!(proof.head.commit_id, third.commit().commit_id);
        assert_eq!(proof.start == first.commit().commit_id, continuous);
    }
}
