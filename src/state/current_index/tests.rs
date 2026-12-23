mod read_receipts;

use serde_json::json;

use super::*;

#[tokio::test]
async fn signal_strand_reader_requires_complete_cut_and_exact_typed_subject() {
    let storage_path = path();
    let store = index(&storage_path, 0).await;
    let realm: arkret_sdk::RealmId = REALM.parse().unwrap();
    let event = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [31; 32]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&event);
    let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let strand =
        arkret_sdk::Strand::discussion(strand_id.clone(), realm.clone(), "Current target", actor);
    let make_row = |revision| {
        serde_json::from_value(json!({
            "selector": {"kind":"strand", "strand_id": strand_id},
            "revision": {"commit_id": commit_at(revision), "stream_position": revision},
            "value": strand
        }))
        .unwrap()
    };
    store
        .stage_frame(0, &frame(vec![make_row(1)], None))
        .await
        .unwrap()
        .finish();
    // A row alone is never scope authority.
    assert!(store.read_strand_ready(&realm, &strand_id).await.is_err());
    store
        .stage_frame(
            1,
            &frame(vec![make_row(2)], Some(baseline(CURSORS[0], 2, true))),
        )
        .await
        .unwrap()
        .finish();
    let accepted = store
        .read_strand_ready(&realm, &strand_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.id.as_ref(), Some(&strand_id));
    assert_eq!(accepted.realm_id, realm);
    let mut untitled = make_row(3);
    let CurrentState::Value { value, .. } = &mut untitled;
    value.as_object_mut().unwrap().remove("metadata");
    store
        .stage_frame(
            2,
            &frame(vec![untitled], Some(baseline(CURSORS[1], 3, true))),
        )
        .await
        .unwrap()
        .finish();
    let accepted_untitled = store
        .read_strand_ready(&realm, &strand_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted_untitled.id.as_ref(), Some(&strand_id));
    assert!(accepted_untitled.metadata.is_none());
    let unknown = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [32; 32],
    ));
    assert!(
        store
            .read_strand_ready(&realm, &unknown)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .read_strand_ready(&OTHER_REALM.parse().unwrap(), &strand_id)
            .await
            .is_err()
    );
    let forged_path = path();
    let forged_store = index(&forged_path, 0).await;
    let mut forged_row = make_row(1);
    let CurrentState::Value { value, .. } = &mut forged_row;
    value["realm_id"] = json!(arkret_sdk::RealmId::from_event_id(&event));
    // A Realm source cannot assert a Strand in a different Realm, even at a
    // complete cut. This trusted-storage fixture claims no native signature.
    assert!(forged_row.compact_for_realm(&realm).is_err());
    let mut forged = frame(vec![make_row(1)], Some(baseline(CURSORS[0], 1, true)));
    forged
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .current
        .as_mut()
        .unwrap()
        .entries = vec![forged_row];
    assert!(forged_store.stage_frame(0, &forged).await.is_err());
    assert!(
        forged_store
            .read_strand_ready(&realm, &strand_id)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn signal_product_material_is_cleared_when_installed_governance_advances() {
    let storage_path = path();
    let store = index(&storage_path, 0).await;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        commit_id: COMMIT.parse().unwrap(),
        stream_position: 1,
    };
    let material = arkret_models_collaboration::RealmSignalProductAuthority {
        current_matches_historical: None,

        current_realm_head: head.clone(),
        grants: vec![],
        current_grants: Some(vec![]),
        historical_product_policies: vec![],
        current_product_policies: Some(vec![]),
        owner_actions: vec![],
        profile_actions: vec![],
        agent: None,
    };
    assert!(!store.signal_product_cut_current(&material).await.unwrap());
    store
        .stage_frame(0, &frame(vec![], Some(baseline("ak:cursor:Yg", 1, true))))
        .await
        .unwrap()
        .finish();
    assert!(store.signal_product_cut_current(&material).await.unwrap());
    store
        .stage_frame(1, &frame(vec![], Some(baseline("ak:cursor:Yw", 2, true))))
        .await
        .unwrap()
        .finish();
    assert!(!store.signal_product_cut_current(&material).await.unwrap());
}

#[tokio::test]
async fn typing_target_requires_both_exact_members_and_active_discussion_at_one_cut() {
    let realm: arkret_sdk::RealmId = REALM.parse().unwrap();
    let strand_id = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [31; 32],
    ));
    let actor = |principal: &str, station: &str| {
        arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            principal.parse().unwrap(),
            station.parse().unwrap(),
        ))
    };
    let sender = actor(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:station.example",
    );
    let recipient = actor(
        "ak:did_core:web:bob.example",
        "ak:did_core:web:station.example",
    );
    for scenario in [
        "valid",
        "missing",
        "sender_leave",
        "recipient_leave",
        "other_station",
        "missing_track",
        "disabled_track",
    ] {
        let storage_path = path();
        let store = index(&storage_path, 0).await;
        let parent = |actor: &arkret_sdk::ActorId, membership: &str| CurrentState::Value {
            selector: CurrentSelector::MemberState {
                actor_id: actor.clone(),
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: COMMIT.parse().unwrap(),
                stream_position: 1,
            },
            value: json!({"membership":membership}),
        };
        let mut rows = vec![parent(
            &recipient,
            if scenario == "recipient_leave" {
                "leave"
            } else {
                "join"
            },
        )];
        if scenario != "missing" {
            let joined_actor = if scenario == "other_station" {
                actor(
                    "ak:did_core:web:alice.example",
                    "ak:did_core:web:other.example",
                )
            } else {
                sender.clone()
            };
            rows.push(parent(
                &joined_actor,
                if scenario == "sender_leave" {
                    "leave"
                } else {
                    "join"
                },
            ));
        }
        let mut strand = arkret_sdk::Strand::discussion(
            strand_id.clone(),
            realm.clone(),
            "Target",
            sender.clone(),
        );
        if scenario == "missing_track" {
            strand.tracks.remove("discussion");
        }
        if scenario == "disabled_track" {
            strand.tracks.get_mut("discussion").unwrap().enabled = Some(false);
            strand.tracks.get_mut("discussion").unwrap().is_primary = None;
        }
        let coverage = baseline(CURSORS[0], 1, true);
        let scope = {
            rows.push(CurrentState::Value {
                selector: CurrentSelector::Strand {
                    strand_id: strand_id.clone(),
                },
                revision: arkret_wire::CurrentRevision {
                    commit_id: COMMIT.parse().unwrap(),
                    stream_position: 1,
                },
                value: serde_json::to_value(strand).unwrap(),
            });
            arkret_sdk::ScopeRef::Realm {
                realm_id: realm.clone(),
            }
        };
        store
            .stage_frame(0, &frame(rows, Some(coverage)))
            .await
            .unwrap()
            .finish();
        let visible = store
            .read_typing_strand_ready(&scope, &strand_id, &sender, &recipient)
            .await
            .unwrap()
            .is_some();
        assert_eq!(visible, matches!(scenario, "valid"), "{scenario}");
    }
}

#[tokio::test]
async fn concurrent_current_publication_retries_without_installing_stale_rows() {
    let path = path();
    let store = index(&path, 0).await;
    store
        .stage_frame(0, &frame(vec![row(2, false)], None))
        .await
        .unwrap()
        .finish();
    let error = match store
        .stage_frame(0, &frame(vec![row(1, false)], None))
        .await
    {
        Ok(_) => panic!("stale publisher must not acquire a stage"),
        Err(error) => error,
    };
    assert!(matches!(
        current_stage_error(error),
        garth::Error::AuthorityCutBehind
    ));
    assert_eq!(
        store
            .read_selector(REALM, &selector_of(&row(2, false)))
            .await
            .unwrap(),
        Some(row(2, false))
    );
    assert!(matches!(
        current_stage_error(anyhow::anyhow!(
            "current head regresses or forks observed stream"
        )),
        garth::Error::Protocol(_)
    ));
}
static NEXT_TEST_PATH: AtomicU64 = AtomicU64::new(0);
const REALM: &str = "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI";
const COMMIT: &str = "ak:stream_commit:AT33EWBTXdTx5CjY-ogbIIF2T4vh-v7jCMCQ80Fss2Rq";
#[test]
fn exact_current_generation_accepts_signed_snapshot_and_preserves_invalidation_guards() {
    let realm: arkret_sdk::RealmId = REALM.parse().unwrap();
    let progress = CurrentRealmProgress {
        governance_generation: Some(1),
        signed_snapshot: Some(SignedSnapshotCoverage {
            original_digest: None,
            search_floor: None,
            search_policies: None,
            search_grants: None,
            snapshot_id: arkret_wire::RealmSnapshotId::from_digest([7; 32]),
            stream_heads: vec![arkret_wire::CommitStreamHead {
                stream_ref: arkret_wire::StreamRef::Realm {
                    realm_id: realm.clone(),
                },
                stream_position: 8,
                commit_id: COMMIT.parse().unwrap(),
            }],
        }),
        ..Default::default()
    };
    assert!(progress_is_complete_cut(&progress, &realm));
    assert_eq!(
        progress
            .exact_current_governance_generation(&realm)
            .unwrap(),
        1
    );
    let mut incomplete = progress.clone();
    incomplete
        .signed_snapshot
        .as_mut()
        .unwrap()
        .stream_heads
        .clear();
    assert!(
        incomplete
            .exact_current_governance_generation(&realm)
            .is_err()
    );
    let mut unknown_authority = progress.clone();
    unknown_authority.governance_generation = None;
    assert!(
        unknown_authority
            .exact_current_governance_generation(&realm)
            .is_err()
    );
    let foreign: arkret_sdk::RealmId = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
        .parse()
        .unwrap();
    assert!(!progress_is_complete_cut(&progress, &foreign));
    assert!(
        progress
            .exact_current_governance_generation(&foreign)
            .is_err()
    );
    let mut invalidated = progress.clone();
    invalidated.invalidate(9);
    assert!(!progress_is_complete_cut(&invalidated, &realm));
    assert!(
        invalidated
            .exact_current_governance_generation(&realm)
            .is_err()
    );
    let mut reset = progress.clone();
    reset.reset();
    assert!(!progress_is_complete_cut(&reset, &realm));
    assert!(reset.exact_current_governance_generation(&realm).is_err());
    let mut changed = progress;
    changed.begin_governance_generation(2);
    assert!(!progress_is_complete_cut(&changed, &realm));
    assert!(changed.exact_current_governance_generation(&realm).is_err());
}
#[test]
fn device_current_families_share_device_page_without_merging_selectors() {
    let device_id =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
    let authorization = CurrentSelector::DeviceAuthorization {
        device_id: device_id.clone(),
    };
    let proposals = CurrentSelector::DeviceRevocationProposals {
        device_id: device_id.clone(),
    };
    assert_eq!(target_of(&authorization), target_of(&proposals));
    assert_ne!(
        selector_key(&authorization).unwrap(),
        selector_key(&proposals).unwrap()
    );
    assert_eq!(
        target_of(&CurrentSelector::DeviceGeneration),
        CurrentTarget::Realm
    );
}
fn commit_at(position: u64) -> arkret_sdk::StreamCommitId {
    if position == 1 {
        COMMIT.parse().unwrap()
    } else {
        arkret_sdk::StreamCommitId::from_digest(arkret_sdk::canonical::sha256_bytes(
            position.to_be_bytes(),
        ))
    }
}

fn row(revision: u64, removed: bool) -> CurrentState {
    serde_json::from_value(json!({
        "selector":{"kind":"realm_profile"},
        "revision":{"commit_id":commit_at(revision),"stream_position":revision},
        "value":{"schema":"ak.schema.realm_profile.v1","title":if removed {"Changed"} else {"Initial"}}
    })).unwrap()
}
fn mls_group_row(realm: &str, revision: u64) -> CurrentState {
    serde_json::from_value(json!({
        "selector":{"kind":"mls_group","scope_ref":{"kind":"realm","realm_id":realm}},
        "revision":{"commit_id":commit_at(revision),"stream_position":revision},
        "value":{
            "effective_scope":{"kind":"realm","realm_id":realm},
            "genesis_event_id":arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [1; 32]),
            "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "current_mls_commit_event_id":arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [2; 32]),
            "epoch":"1",
            "current_key_access_revision":"1",
            "covered_key_access_revision":"1",
            "public_tree_ref":format!("ak:blob:sha256:{}", "3".repeat(64))
        }
    }))
    .unwrap()
}
fn frame(entries: Vec<CurrentState>, baseline: Option<serde_json::Value>) -> AccountSubscribeFrame {
    realm_frame(REALM, entries, baseline)
}
fn page(mut frame: AccountSubscribeFrame, cursor: &str) -> AccountSubscribeFrame {
    frame.cursor = Some(cursor.to_owned());
    frame
}
fn at_generation(mut frame: AccountSubscribeFrame, generation: u64) -> AccountSubscribeFrame {
    frame
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .current
        .as_mut()
        .unwrap()
        .governance_generation = generation;
    frame
}
fn baseline(snapshot: &str, cut: u64, complete: bool) -> serde_json::Value {
    json!({
        "snapshot_cursor":snapshot,
        "cut_revision":cut,
        "coverage":{
            "realm_id":REALM,
            "stream_heads":[{
                "stream_ref":{"kind":"realm","realm_id":REALM},
                "stream_position":cut,
                "commit_id":commit_at(cut)
            }],
            "complete_for_authorized_streams":true
        },
        "complete":complete
    })
}
pub(super) async fn index(path: &std::path::Path, generation: u64) -> CurrentIndex {
    let shared = Arc::new(SharedGeneration {
        generation: Arc::new(AtomicU64::new(generation)),
        lease: Arc::new(Mutex::new(())),
        poisoned: AtomicBool::new(false),
        pending: AtomicU64::new(0),
        publication: Default::default(),
    });
    CurrentIndex {
        backend: platform::Backend::open_test(path.to_owned()).await.unwrap(),
        location: CurrentIndexLocation {
            path: path.to_owned(),
        },
        account_scope: None,
        prefix: "inkson.current.v1/test/".into(),
        generation: shared.generation.clone(),
        lease: shared.lease.clone(),
        _shared: shared,
    }
}
const OTHER_REALM: &str = "ak:realm:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD";
const CURSORS: [&str; 12] = [
    "ak:cursor:YQ",
    "ak:cursor:Yg",
    "ak:cursor:Yw",
    "ak:cursor:ZA",
    "ak:cursor:ZQ",
    "ak:cursor:Zg",
    "ak:cursor:Zw",
    "ak:cursor:aA",
    "ak:cursor:aQ",
    "ak:cursor:ag",
    "ak:cursor:aw",
    "ak:cursor:bA",
];
fn realm_row(_realm: &str, revision: u64) -> CurrentState {
    row(revision, false)
}
fn member_row(_realm: &str, actor: &str, revision: u64) -> CurrentState {
    serde_json::from_value(json!({
        "selector":{"kind":"member_state","actor_id":{"kind":"service","service_id":actor}},
        "revision":{"commit_id":commit_at(revision),"stream_position":revision},
        "value":{"membership":"join"}
    }))
    .unwrap()
}
fn realm_frame(
    realm: &str,
    entries: Vec<CurrentState>,
    baseline: Option<serde_json::Value>,
) -> AccountSubscribeFrame {
    let mut baseline = baseline;
    if let Some(value) = baseline.as_mut() {
        value["coverage"]["realm_id"] = json!(realm);
        value["coverage"]["stream_heads"][0]["stream_ref"]["realm_id"] = json!(realm);
    }
    let stream_heads = baseline
        .as_ref()
        .map(|value| value["coverage"]["stream_heads"].clone())
        .unwrap_or_else(|| json!([]));
    let mut entry = realm_delta_entry(realm, entries, stream_heads);
    if let Some(baseline) = baseline {
        entry["baseline"] = baseline;
    }
    serde_json::from_value(
        json!({"kind":"delta","cursor":"ak:cursor:YQ","realms_page":{realm:entry}}),
    )
    .unwrap()
}
fn realm_delta_entry(
    realm: &str,
    entries: Vec<CurrentState>,
    stream_heads: serde_json::Value,
) -> serde_json::Value {
    let current = arkret_models_collaboration::sync_frames::current_states::AccountStateView {
        realm_id: realm.parse().unwrap(),
        governance_generation: 1,
        stream_heads: serde_json::from_value(stream_heads).unwrap(),
        entries,
    };
    json!({"current": current})
}
fn members_baseline(snapshot: &str, cut: u64, complete: bool) -> serde_json::Value {
    baseline(snapshot, cut, complete)
}
async fn seen_versions_in_realm(
    index: &CurrentIndex,
    snapshot: &str,
    realm: &str,
    selector: &CurrentSelector,
) -> usize {
    let prefix = index.seen_prefix(snapshot, realm, selector).unwrap();
    index
        .backend
        .keys(&prefix, None, None, PAGE_LIMIT)
        .await
        .unwrap()
        .len()
}
async fn seen_versions(index: &CurrentIndex, snapshot: &str, selector: &CurrentSelector) -> usize {
    seen_versions_in_realm(index, snapshot, REALM, selector).await
}
async fn seen_generation(index: &CurrentIndex, snapshot: &str, selector: &CurrentSelector) -> u64 {
    let prefix = index.seen_prefix(snapshot, REALM, selector).unwrap();
    index.latest_generation(&prefix, u64::MAX).await.unwrap()
}
async fn current_keys(index: &CurrentIndex, prefix: &str) -> Vec<String> {
    let mut after: Option<String> = None;
    let mut all = Vec::new();
    loop {
        let keys = index
            .backend
            .keys(prefix, None, after.as_deref(), PAGE_LIMIT)
            .await
            .unwrap();
        let Some(last) = keys.last().cloned() else {
            return all;
        };
        all.extend(keys);
        after = Some(last);
    }
}
async fn count_keys(index: &CurrentIndex, prefix: &str) -> usize {
    current_keys(index, prefix).await.len()
}
async fn gc(index: &CurrentIndex) -> GcState {
    index.load_state(&index.gc_state_key()).await.unwrap()
}
async fn drive(index: &CurrentIndex, passes: usize) {
    for _ in 0..passes {
        index.maintain().await.unwrap();
    }
}
fn path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "inkson-current-{}-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEST_PATH.fetch_add(1, Ordering::Relaxed)
    ))
}
#[tokio::test]
async fn closed_selector_without_product_region_has_exact_durable_target() {
    let path = path();
    let index = index(&path, 0).await;
    let entry = CurrentState::Value {
        selector: CurrentSelector::MimiRoomBinding {
            mimi_room_uri: arkret_wire::MimiRoomUri::new("mimi://mimi.example.com/rooms/01JSMIMI")
                .unwrap(),
        },
        revision: CurrentRevision {
            commit_id: COMMIT.parse().unwrap(),
            stream_position: 1,
        },
        value: json!({
            "profile":"ak.profile.mimi_interop.v1",
            "mimi_room_uri":"mimi://mimi.example.com/rooms/01JSMIMI",
            "binding_scope":{"realm_id":REALM,"strand_id":arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256,[77;32]))},
            "hub_provider_id":"ak:did_core:web:mimi.example.com",
            "local_provider_role":"hub","status":"accepted"
        }),
    };
    let selector = selector_of(&entry).clone();
    let target = target_of(&selector);
    assert!(matches!(&target, CurrentTarget::Selector { .. }));
    index
        .stage_frame(0, &frame(vec![entry.clone(), row(1, false)], None))
        .await
        .unwrap()
        .finish();
    assert_eq!(
        index.read_selector(REALM, &selector).await.unwrap(),
        Some(entry.clone())
    );
    assert_eq!(
        index
            .read_target_page(REALM, &target, None, PAGE_LIMIT)
            .await
            .unwrap()
            .entries,
        vec![entry]
    );
    assert_eq!(
        index
            .read_target_page(REALM, &CurrentTarget::Realm, None, PAGE_LIMIT)
            .await
            .unwrap()
            .entries,
        vec![row(1, false)]
    );
}

#[tokio::test]
async fn preview_only_stream_window_never_installs_its_current_or_coverage() {
    let path = path();
    let index = index(&path, 0).await;
    let preview_window = json!({
        "stream_ref":{"kind":"realm","realm_id":REALM},
        "head_commit_id":COMMIT,
        "next_position":2,
        "limited":true,
        "max_window_event_count":1,
        "complete":true,
        "preview_only":true
    });
    let mut preview = frame(vec![row(1, false)], Some(baseline(CURSORS[0], 1, true)));
    preview
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .streams = Some(vec![
        serde_json::from_value(preview_window.clone()).unwrap(),
    ]);
    let stage = index.stage_frame(0, &preview).await.unwrap();
    let filtered = stage
        .filtered_frame()
        .unwrap()
        .realms_page
        .as_ref()
        .unwrap()
        .entries[REALM]
        .clone();
    assert!(filtered.current.is_none() && filtered.baseline.is_none());
    stage.finish();
    let selector = selector_of(&row(1, false)).clone();
    assert_eq!(index.read_selector(REALM, &selector).await.unwrap(), None);

    // The same current over a verified (non-preview) window installs.
    let mut verified = frame(vec![row(1, false)], Some(baseline(CURSORS[1], 1, true)));
    let mut window = preview_window;
    window.as_object_mut().unwrap().remove("preview_only");
    window["limited"] = json!(false);
    verified
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .streams = Some(vec![serde_json::from_value(window).unwrap()]);
    index.stage_frame(1, &verified).await.unwrap().finish();
    assert_eq!(
        index.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
}

#[tokio::test]
async fn unresolved_preview_realm_never_blocks_a_verified_sibling_realm() {
    let path = path();
    let index = index(&path, 0).await;
    let window = |realm: &str, preview: bool| {
        let mut window = json!({
            "stream_ref":{"kind":"realm","realm_id":realm},
            "head_commit_id":COMMIT,
            "next_position":2,
            "limited":preview,
            "max_window_event_count":1,
            "complete":true
        });
        if preview {
            window["preview_only"] = json!(true);
        }
        window
    };
    let member = member_row(OTHER_REALM, "ak:did_core:web:bob.example", 1);
    let batch = |profile: u64, other: u64| -> AccountSubscribeFrame {
        let mut preview = serde_json::to_value(
            &realm_frame(REALM, vec![row(profile, false)], None)
                .realms_page
                .unwrap()
                .entries[REALM],
        )
        .unwrap();
        preview["streams"] = json!([window(REALM, true)]);
        let mut sibling = serde_json::to_value(
            &realm_frame(
                OTHER_REALM,
                vec![member_row(
                    OTHER_REALM,
                    "ak:did_core:web:bob.example",
                    other,
                )],
                None,
            )
            .realms_page
            .unwrap()
            .entries[OTHER_REALM],
        )
        .unwrap();
        sibling["streams"] = json!([window(OTHER_REALM, false)]);
        serde_json::from_value(json!({
            "kind":"delta",
            "cursor":"ak:cursor:YQ",
            "realms_page":{REALM: preview, OTHER_REALM: sibling}
        }))
        .unwrap()
    };
    let preview_stream = arkret_sdk::StreamRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };

    // Unresolved: the sibling installs, the preview Realm's current and
    // coverage stay out of the index.
    let unresolved = std::collections::BTreeSet::new();
    let stage = index
        .stage_verified_frame(0, &batch(1, 1), &unresolved)
        .await
        .unwrap();
    let filtered = stage.filtered_frame().unwrap().realms_page.clone().unwrap();
    assert!(filtered.entries[REALM].current.is_none());
    assert!(filtered.entries[OTHER_REALM].current.is_some());
    stage.finish();
    let profile = selector_of(&row(1, false)).clone();
    assert_eq!(index.read_selector(REALM, &profile).await.unwrap(), None);
    assert_eq!(
        index
            .read_selector(OTHER_REALM, &selector_of(&member))
            .await
            .unwrap(),
        Some(member.clone())
    );
    assert!(
        index
            .progress_at(REALM, 1)
            .await
            .unwrap()
            .governance_generation
            .is_none()
    );

    // Once a verified replay from genesis settles the same preview
    // window, its Realm current installs as exact.
    let resolved = std::collections::BTreeSet::from([preview_stream]);
    index
        .stage_verified_frame(1, &batch(1, 1), &resolved)
        .await
        .unwrap()
        .finish();
    assert_eq!(
        index.read_selector(REALM, &profile).await.unwrap(),
        Some(row(1, false))
    );
}

#[tokio::test]
async fn membership_revision_requires_complete_durable_cut_and_current_join() {
    let path = path();
    let index = index(&path, 0).await;
    let realm = arkret_sdk::RealmId::new(REALM).unwrap();
    let row = member_row(REALM, "ak:did_core:web:parent-member.example", 1);
    let CurrentState::Value {
        selector: CurrentSelector::MemberState { actor_id: member },
        revision,
        ..
    } = &row
    else {
        panic!("member fixture has another family")
    };
    let member = member.clone();
    let expected = revision.clone();
    assert!(
        index
            .read_parent_membership_revision_ready(&realm, &member)
            .await
            .is_err()
    );
    index
        .stage_frame(0, &frame(vec![row], Some(baseline(CURSORS[0], 1, false))))
        .await
        .unwrap()
        .finish();
    assert!(
        index
            .read_parent_membership_revision_ready(&realm, &member)
            .await
            .is_err()
    );
    index
        .stage_frame(
            1,
            &page(
                frame(vec![], Some(baseline(CURSORS[0], 1, true))),
                CURSORS[1],
            ),
        )
        .await
        .unwrap()
        .finish();
    assert_eq!(
        index
            .read_parent_membership_revision_ready(&realm, &member)
            .await
            .unwrap(),
        expected
    );
    assert!(
        index
            .read_parent_membership_revision_ready(
                &arkret_sdk::RealmId::new(OTHER_REALM).unwrap(),
                &member
            )
            .await
            .is_err()
    );
    let mut left = member_row(REALM, "ak:did_core:web:parent-member.example", 2);
    let CurrentState::Value { value, .. } = &mut left;
    *value = json!({"membership":"leave"});
    index
        .stage_frame(2, &frame(vec![left], None))
        .await
        .unwrap()
        .finish();
    assert!(
        index
            .read_parent_membership_revision_ready(&realm, &member)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn mls_group_reader_requires_complete_coverage_and_exact_scope() {
    let path = path();
    let index = index(&path, 0).await;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    assert!(index.read_mls_group_ready(&scope).await.is_err());
    index
        .stage_frame(
            0,
            &frame(
                vec![mls_group_row(REALM, 1)],
                Some(baseline(CURSORS[0], 1, true)),
            ),
        )
        .await
        .unwrap()
        .finish();
    let current = index.read_mls_group_ready(&scope).await.unwrap().unwrap();
    assert_eq!(current.effective_scope, scope);
    assert_eq!(current.epoch, 1);
    let other_realm_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [9; 32],
        )),
    };
    assert!(
        index
            .read_mls_group_ready(&other_realm_scope)
            .await
            .is_err(),
        "a group from one Realm cannot authorize a different Realm"
    );

    let other_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(OTHER_REALM).unwrap(),
    };
    assert!(index.read_mls_group_ready(&other_scope).await.is_err());
    index
        .stage_frame(
            1,
            &realm_frame(OTHER_REALM, vec![], Some(baseline(CURSORS[1], 1, true))),
        )
        .await
        .unwrap()
        .finish();
    assert!(
        index
            .read_mls_group_ready(&other_scope)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn realm_security_presentation_reads_multiple_durable_cuts_and_rejects_namespace_aba() {
    let mut store = crate::state::LocalStateStore::with_path(path());
    assert!(store.switch_test_account("did:web:alice.example"));
    let alice = store.active_authority().unwrap();
    let location = store.current_index_location();
    let index = CurrentIndex::open(&alice, 0, location.clone())
        .await
        .unwrap();
    let unknown = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned();
    let realms = vec![REALM.to_owned(), OTHER_REALM.to_owned(), unknown.clone()];
    let stage = index
        .stage_frame(
            0,
            &frame(
                vec![mls_group_row(REALM, 1)],
                Some(baseline(CURSORS[0], 1, true)),
            ),
        )
        .await
        .unwrap();
    store.commit_current_stage_for_test(stage).unwrap();
    store.set_current_generation(1);
    let (generation, first) = index
        .read_realm_mls_activations(&alice, &realms)
        .await
        .unwrap();
    assert_eq!(first[REALM], Some(true));
    assert_eq!(
        first[OTHER_REALM], None,
        "missing coverage is not plaintext"
    );
    store
        .install_realm_security_view(&alice, generation, first)
        .unwrap();
    assert_eq!(store.realm_security_states()[REALM], Some(true));

    let stage = index
        .stage_frame(
            1,
            &realm_frame(OTHER_REALM, vec![], Some(baseline(CURSORS[1], 1, true))),
        )
        .await
        .unwrap();
    store.commit_current_stage_for_test(stage).unwrap();
    store.set_current_generation(2);
    assert_eq!(
        store.realm_security_states()[REALM],
        Some(true),
        "verified irreversible activation survives an unrelated committed cut"
    );
    let missing = realms.iter().map(|realm| (realm.clone(), None)).collect();
    store
        .install_realm_security_view(&alice, 2, missing)
        .unwrap();
    assert_eq!(
        store.realm_security_states()[REALM],
        Some(true),
        "incomplete replacement coverage cannot undo a verified activation"
    );
    assert!(
        store
            .install_realm_security_view(
                &alice,
                1,
                BTreeMap::from([(REALM.to_owned(), Some(false))])
            )
            .is_err()
    );
    let (generation, states) = index
        .read_realm_mls_activations(&alice, &realms)
        .await
        .unwrap();
    assert_eq!(
        states[REALM],
        Some(true),
        "another Realm's empty cut cannot overwrite activation"
    );
    assert_eq!(states[OTHER_REALM], Some(false));
    assert_eq!(states[&unknown], None);
    store
        .install_realm_security_view(&alice, generation, states.clone())
        .unwrap();
    assert_eq!(store.realm_security_states(), states);
    store.set_current_generation(3);
    assert_eq!(store.realm_security_states()[REALM], Some(true));
    assert_eq!(
        store.realm_security_states()[OTHER_REALM],
        None,
        "absence of activation requires the exact current generation"
    );
    store.set_current_generation(1);
    assert!(
        store.realm_security_states().is_empty(),
        "a rolled-back cut cannot use future evidence"
    );
    store.set_current_generation(2);
    store.set_current_reset_required(true);
    assert!(
        store.realm_security_states().is_empty(),
        "reset retires activation evidence"
    );
    store.set_current_reset_required(false);
    assert!(
        store.realm_security_states().is_empty(),
        "reset evidence cannot reappear"
    );
    store
        .install_realm_security_view(&alice, generation, states.clone())
        .unwrap();
    store.flush().unwrap();

    let other_station = AccountId::new(
        alice.principal_id.clone(),
        "ak:did_core:web:other-station.example".parse().unwrap(),
    );
    let context = crate::state::tests::test_account_context_for_authority(
        &"did:web:alice.example".parse().unwrap(),
        other_station.clone(),
    );
    store.switch_active_account(&context).unwrap();
    assert!(store.realm_security_states().is_empty());
    assert!(
        store
            .install_realm_security_view(&alice, generation, states.clone())
            .is_err(),
        "late old-account completion is rejected"
    );
    assert!(
        index
            .read_realm_mls_activations(&other_station, &realms)
            .await
            .is_err(),
        "reader must name its exact index namespace"
    );
    let other_index = CurrentIndex::open(&other_station, 0, location)
        .await
        .unwrap();
    assert!(
        other_index
            .read_realm_mls_activations(&other_station, &realms)
            .await
            .unwrap()
            .1
            .values()
            .all(Option::is_none)
    );
    store.switch_test_account("did:web:alice.example");
    assert_eq!(store.active_authority().as_ref(), Some(&alice));
    assert!(
        store.realm_security_states().is_empty(),
        "A-B-A cannot revive an old presentation cache"
    );
    let reset = serde_json::from_value(json!({"kind":"resync_required"})).unwrap();
    let stage = index.stage_frame(2, &reset).await.unwrap();
    store.commit_current_stage_for_test(stage).unwrap();
    store.set_current_generation(3);
    let (generation, reset_states) = index
        .read_realm_mls_activations(&alice, &realms)
        .await
        .unwrap();
    assert!(
        reset_states.values().all(Option::is_none),
        "retained rows and empty cuts are unknown after reset"
    );
    store
        .install_realm_security_view(&alice, generation, reset_states)
        .unwrap();
    assert!(store.realm_security_states().values().all(Option::is_none));
}

#[tokio::test]
async fn durable_cut_evidence_reads_the_installed_current_heads_without_mutation() {
    let path = path();
    let index = index(&path, 0).await;
    let realm = REALM.parse().unwrap();
    assert_eq!(index.read_complete_cut_heads(&realm).await.unwrap(), None);
    index
        .stage_frame(0, &frame(vec![], Some(baseline(CURSORS[0], 1, false))))
        .await
        .unwrap()
        .finish();
    assert_eq!(index.read_complete_cut_heads(&realm).await.unwrap(), None);
    index
        .stage_frame(
            1,
            &page(
                frame(vec![], Some(baseline(CURSORS[0], 1, true))),
                CURSORS[1],
            ),
        )
        .await
        .unwrap()
        .finish();
    let before = index.read_progress(REALM).await.unwrap();
    let generation = index.generation.load(Ordering::Acquire);
    for _ in 0..3 {
        let heads = index
            .read_complete_cut_heads(&realm)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].stream_position, 1);
        assert_eq!(heads[0].commit_id.as_str(), COMMIT);
        assert_eq!(heads[0].stream_ref.require_realm_id().unwrap(), &realm);
    }
    assert_eq!(index.read_progress(REALM).await.unwrap(), before);
    assert_eq!(index.generation.load(Ordering::Acquire), generation);
    assert_eq!(
        index
            .read_complete_cut_heads(&OTHER_REALM.parse().unwrap())
            .await
            .unwrap(),
        None
    );
    let checkpoint = index
        .read_complete_cut_heads(&realm)
        .await
        .unwrap()
        .unwrap()
        .remove(0);
    assert!(
        index
            .realm_history_matches_cut(&realm, Some(&checkpoint))
            .await
            .unwrap()
    );
    assert!(!index.realm_history_matches_cut(&realm, None).await.unwrap());
    let mut fork = checkpoint.clone();
    fork.commit_id = arkret_sdk::StreamCommitId::from_digest([91; 32]);
    assert!(
        !index
            .realm_history_matches_cut(&realm, Some(&fork))
            .await
            .unwrap()
    );
    index
        .stage_frame(2, &frame(vec![], Some(baseline(CURSORS[1], 2, true))))
        .await
        .unwrap()
        .finish();
    assert_eq!(
        index
            .read_complete_cut_heads(&realm)
            .await
            .unwrap()
            .unwrap()[0]
            .stream_position,
        2
    );
    // An Account checkpoint can advance current without history once
    // since_join makes the Account window preview-only.
    assert!(
        !index
            .realm_history_matches_cut(&realm, Some(&checkpoint))
            .await
            .unwrap()
    );
    index.poison();
    assert!(index.read_complete_cut_heads(&realm).await.is_err());
}

#[tokio::test]
async fn mls_group_reader_rejects_incomplete_and_invalidated_baselines() {
    let path = path();
    let index = index(&path, 0).await;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    index
        .stage_frame(
            0,
            &frame(
                vec![mls_group_row(REALM, 1)],
                Some(baseline(CURSORS[0], 1, false)),
            ),
        )
        .await
        .unwrap()
        .finish();
    assert!(index.read_mls_group_ready(&scope).await.is_err());
    assert_eq!(index.read_complete_cut(REALM).await.unwrap(), None);
    assert_eq!(
        index
            .read_complete_cut_heads(&REALM.parse().unwrap())
            .await
            .unwrap(),
        None
    );
    assert!(
        index
            .read_progress(REALM)
            .await
            .unwrap()
            .exact_current_governance_generation(&REALM.parse().unwrap())
            .is_err()
    );
    index
        .stage_frame(
            1,
            &page(
                frame(vec![], Some(baseline(CURSORS[0], 1, true))),
                CURSORS[1],
            ),
        )
        .await
        .unwrap()
        .finish();
    assert!(index.read_mls_group_ready(&scope).await.unwrap().is_some());
    assert!(index.read_complete_cut(REALM).await.unwrap().is_some());
    assert_eq!(
        index
            .read_progress(REALM)
            .await
            .unwrap()
            .exact_current_governance_generation(&REALM.parse().unwrap())
            .unwrap(),
        1
    );
    assert_eq!(index.read_complete_cut(OTHER_REALM).await.unwrap(), None);
    assert!(
        index
            .read_progress(REALM)
            .await
            .unwrap()
            .exact_current_governance_generation(&OTHER_REALM.parse().unwrap())
            .is_err()
    );
    let reset = serde_json::from_value(json!({"kind":"resync_required"})).unwrap();
    index.stage_frame(2, &reset).await.unwrap().finish();
    assert!(index.read_mls_group_ready(&scope).await.is_err());
    assert_eq!(index.read_complete_cut(REALM).await.unwrap(), None);
    assert!(
        index
            .read_progress(REALM)
            .await
            .unwrap()
            .exact_current_governance_generation(&REALM.parse().unwrap())
            .is_err()
    );
}

#[tokio::test]
async fn mls_group_reader_rejects_a_value_for_another_scope() {
    let path = path();
    let index = index(&path, 0).await;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
    };
    let mut wrong = serde_json::to_value(mls_group_row(REALM, 1)).unwrap();
    wrong["value"]["effective_scope"]["realm_id"] = json!(OTHER_REALM);
    let wrong: CurrentState = serde_json::from_value(wrong).unwrap();
    assert!(
        wrong
            .compact_for_realm(&scope.require_realm_id().unwrap())
            .is_err()
    );
    // Independently exercise the local durable-index boundary. The invalid
    // value cannot be emitted by the compact wire serializer.
    let mut candidate = frame(
        vec![mls_group_row(REALM, 1)],
        Some(baseline(CURSORS[0], 1, true)),
    );
    candidate
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .current
        .as_mut()
        .unwrap()
        .entries = vec![wrong];
    assert!(index.stage_frame(0, &candidate).await.is_err());
    assert!(index.read_mls_group_ready(&scope).await.is_err());
}
#[tokio::test]
async fn cancelled_caller_cannot_release_an_inflight_transaction_lease() {
    let lease = Arc::new(Mutex::new(()));
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let finished = Arc::new(tokio::sync::Notify::new());
    let guard = lease.clone().lock_owned().await;
    let job_entered = entered.clone();
    let job_resume = resume.clone();
    let job_finished = finished.clone();
    let caller = tokio::spawn(async move {
        complete_independently(async move {
            job_entered.notify_one();
            job_resume.notified().await;
            drop(guard);
            job_finished.notify_one();
            Ok(())
        })
        .await
    });
    entered.notified().await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert!(lease.try_lock().is_err());
    resume.notify_one();
    finished.notified().await;
    assert!(lease.try_lock().is_ok());
}

#[tokio::test]
async fn live_updates_reclaim_old_versions_without_a_new_baseline() {
    let path = path();
    let index = index(&path, 0).await;
    for revision in 1..=110 {
        index
            .stage_frame(revision - 1, &frame(vec![row(revision, false)], None))
            .await
            .unwrap()
            .finish();
    }
    let selector = selector_of(&row(110, false));
    let row_prefix = index.row_prefix(REALM, &selector).unwrap();
    assert_eq!(
        index
            .backend
            .keys(&row_prefix, None, None, 100)
            .await
            .unwrap()
            .len(),
        100
    );
    // A failed later stage must not cause maintenance to promote its row.
    drop(
        index
            .stage_frame(110, &frame(vec![row(999, true)], None))
            .await
            .unwrap(),
    );
    for _ in 0..4 {
        index.maintain().await.unwrap();
    }
    assert_eq!(
        index.read_selector(REALM, &selector).await.unwrap(),
        Some(row(110, false))
    );
    assert_eq!(
        index
            .backend
            .keys(
                &row_prefix,
                Some(&format!("{row_prefix}{}", version(110))),
                None,
                100,
            )
            .await
            .unwrap()
            .len(),
        1
    );
    index
        .stage_frame(110, &frame(vec![row(111, false)], None))
        .await
        .unwrap()
        .finish();
    // Frequent new manifests cannot starve reclamation of live row versions.
    for revision in 112..=120 {
        index
            .stage_frame(revision - 1, &frame(vec![row(revision, false)], None))
            .await
            .unwrap()
            .finish();
        index.maintain().await.unwrap();
    }
    assert_eq!(
        index
            .backend
            .keys(&row_prefix, None, None, 100)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        index.read_selector(REALM, &selector).await.unwrap(),
        Some(row(120, false))
    );
}

#[tokio::test]
async fn failed_stage_is_invisible_after_restart_and_exact_generation_retry() {
    let path = path();
    let first = index(&path, 0).await;
    drop(
        first
            .stage_frame(0, &frame(vec![row(1, false)], None))
            .await
            .unwrap(),
    );
    assert!(
        first
            .read_selector(REALM, &selector_of(&row(1, false)))
            .await
            .unwrap()
            .is_none()
    );
    drop(first);
    let restored = index(&path, 0).await;
    restored
        .stage_frame(0, &frame(vec![row(2, true)], None))
        .await
        .unwrap()
        .finish();
    assert_eq!(
        restored
            .read_selector(REALM, &selector_of(&row(2, true)))
            .await
            .unwrap(),
        Some(row(2, true))
    );
    drop(restored);
    let committed = index(&path, 1).await;
    assert_eq!(
        committed
            .read_selector(REALM, &selector_of(&row(2, true)))
            .await
            .unwrap(),
        Some(row(2, true))
    );
    assert!(
        committed
            .stage_frame(1, &frame(vec![row(2, false)], None))
            .await
            .is_err()
    );
}

#[test]
fn invalid_cached_mls_requires_verified_snapshot_and_preserves_fork_checks() {
    let fresh = mls_group_row(REALM, 7);
    let mut invalid = fresh.clone();
    let CurrentState::Value { value, .. } = &mut invalid;
    value.as_object_mut().unwrap().remove("cipher_suite");
    let progress = CurrentRealmProgress::default();
    assert!(plan_current_entry(&progress, None, &fresh, Some(&invalid), false).is_err());
    assert_eq!(
        plan_current_entry(&progress, None, &fresh, Some(&invalid), true).unwrap(),
        (true, false)
    );
    assert!(plan_current_entry(&progress, None, &invalid, Some(&fresh), true).is_err());
    let mut conflict = fresh.clone();
    let CurrentState::Value { value, .. } = &mut conflict;
    value["epoch"] = json!(2);
    assert!(plan_current_entry(&progress, None, &conflict, Some(&fresh), true).is_err());
    let CurrentState::Value { revision, .. } = &mut conflict;
    revision.commit_id = "ak:stream_commit:Aaurq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur"
        .parse()
        .unwrap();
    assert!(plan_current_entry(&progress, None, &conflict, Some(&invalid), true).is_err());
    assert_eq!(
        plan_current_entry(
            &progress,
            None,
            &mls_group_row(REALM, 6),
            Some(&invalid),
            true
        )
        .unwrap(),
        (false, false)
    );
}

#[test]
fn current_row_coordinates_are_immutable_but_old_baseline_pages_remain_ignorable() {
    let old = row(7, false);
    let progress = CurrentRealmProgress::default();
    assert_eq!(
        plan_current_entry(&progress, None, &old, Some(&old), false).unwrap(),
        (false, false)
    );
    let mut moved = old.clone();
    let CurrentState::Value { revision, .. } = &mut moved;
    revision.stream_position += 1;
    assert!(plan_current_entry(&progress, None, &moved, Some(&old), false).is_err());
    let CurrentState::Value { revision, .. } = &mut moved;
    revision.stream_position -= 2;
    assert!(plan_current_entry(&progress, None, &moved, Some(&old), true).is_err());
    assert_eq!(
        plan_current_entry(&progress, None, &row(6, false), Some(&old), false).unwrap(),
        (false, false)
    );
    assert_eq!(
        plan_current_entry(&progress, None, &row(8, false), Some(&old), false).unwrap(),
        (true, false)
    );
}

#[tokio::test]
async fn conflicting_current_coordinates_leave_the_actual_index_and_watermarks_unchanged() {
    let index = index(&path(), 0).await;
    let original = frame(vec![row(1, false)], Some(baseline(CURSORS[0], 1, true)));
    index.stage_frame(0, &original).await.unwrap().finish();
    let original_progress = index.read_progress(REALM).await.unwrap();
    let mut introduced = member_row(REALM, "ak:did_core:web:new-member.example", 2);
    let CurrentState::Value { revision, .. } = &mut introduced;
    revision.commit_id = commit_at(1);
    assert!(
        index
            .stage_frame(
                1,
                &frame(vec![introduced], Some(baseline(CURSORS[1], 3, true)))
            )
            .await
            .is_err()
    );
    assert_eq!(index.generation.load(Ordering::Acquire), 1);
    assert_eq!(index.read_progress(REALM).await.unwrap(), original_progress);
    let original_keys = current_keys(&index, &index.prefix).await;
    for (position, commit) in [(2, commit_at(1)), (1, commit_at(2)), (0, commit_at(0))] {
        let mut bad_row = row(position, false);
        let CurrentState::Value { revision, .. } = &mut bad_row;
        revision.commit_id = commit.clone();
        let mut coverage = baseline(CURSORS[1], position, true);
        coverage["coverage"]["stream_heads"][0]["commit_id"] = json!(commit);
        let mut conflict = frame(vec![bad_row], Some(coverage));
        if position == 0 {
            // A live current rollback is rejected; an older frozen page
            // with a different CID may legitimately arrive after a delta.
            conflict
                .realms_page
                .as_mut()
                .unwrap()
                .entries
                .get_mut(REALM)
                .unwrap()
                .baseline = None;
        }
        assert!(index.stage_frame(1, &conflict).await.is_err());
        assert_eq!(index.generation.load(Ordering::Acquire), 1);
        assert_eq!(index.read_progress(REALM).await.unwrap(), original_progress);
        assert_eq!(
            index
                .read_selector(REALM, &selector_of(&row(1, false)))
                .await
                .unwrap(),
            Some(row(1, false))
        );
        assert_eq!(current_keys(&index, &index.prefix).await, original_keys);
    }
    // Repeated immutable pages may advance local delivery bookkeeping,
    // while leaving the whole current row and its coverage unchanged.
    index.stage_frame(1, &original).await.unwrap().finish();
    assert_eq!(index.read_progress(REALM).await.unwrap(), original_progress);
    index
        .stage_frame(
            2,
            &frame(vec![row(2, false)], Some(baseline(CURSORS[1], 2, true))),
        )
        .await
        .unwrap()
        .finish();
    assert_eq!(
        index
            .read_selector(REALM, &selector_of(&row(2, false)))
            .await
            .unwrap(),
        Some(row(2, false))
    );

    let mut progress = original_progress;
    progress.baseline.as_mut().unwrap().coverage.stream_heads[0].stream_position = 2;
    let before = progress.clone();
    assert!(progress.remember_current_watermarks().is_err());
    assert_eq!(progress, before);
}

#[test]
fn same_position_with_another_commit_is_a_fork() {
    let old = row(7, false);
    let mut value = serde_json::to_value(row(7, false)).unwrap();
    value["revision"]["commit_id"] =
        json!("ak:stream_commit:Aaurq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur");
    let fork: CurrentState = serde_json::from_value(value).unwrap();
    assert!(
        plan_current_entry(
            &CurrentRealmProgress::default(),
            None,
            &fork,
            Some(&old),
            false
        )
        .unwrap_err()
        .to_string()
        .contains("forked at the same stream position")
    );
}

#[tokio::test]
async fn governance_generation_requires_a_fresh_baseline_and_never_rolls_back() {
    let path = path();
    let index = index(&path, 0).await;
    index
        .stage_frame(
            0,
            &at_generation(
                frame(vec![row(1, false)], Some(baseline(CURSORS[0], 1, true))),
                2,
            ),
        )
        .await
        .unwrap()
        .finish();
    assert!(
        index
            .stage_frame(1, &at_generation(frame(vec![row(2, false)], None), 1))
            .await
            .is_err()
    );
    assert!(
        index
            .stage_frame(1, &at_generation(frame(vec![row(2, false)], None), 3))
            .await
            .is_err()
    );
    index
        .stage_frame(
            1,
            &at_generation(
                frame(vec![row(2, false)], Some(baseline(CURSORS[1], 2, true))),
                3,
            ),
        )
        .await
        .unwrap()
        .finish();
    assert_eq!(
        index
            .read_progress(REALM)
            .await
            .unwrap()
            .governance_generation,
        Some(3)
    );
}
#[tokio::test]
async fn a_resent_snapshot_with_another_cut_or_head_is_rejected_whole() {
    let path = path();
    let store = index(&path, 0).await;
    let selector = selector_of(&row(1, false));
    store
        .stage_frame(
            0,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[0], 5, false))),
        )
        .await
        .unwrap()
        .finish();
    // One frozen snapshot answers each stream once. A later segment of it
    // that names another head, or another cut, is not the same baseline.
    let mut moved_head = baseline(CURSORS[0], 5, true);
    moved_head["coverage"]["stream_heads"][0]["stream_position"] = json!(6);
    assert!(
        store
            .stage_frame(1, &frame(vec![row(2, false)], Some(moved_head)))
            .await
            .is_err()
    );
    assert!(
        store
            .stage_frame(
                1,
                &frame(vec![row(2, false)], Some(baseline(CURSORS[0], 6, true)))
            )
            .await
            .is_err()
    );
    // Neither rejected frame left a row, a seen marker or a progress change.
    assert_eq!(
        store.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
    assert!(store.read_progress(REALM).await.unwrap().needs_refresh);
    store
        .stage_frame(
            1,
            &page(
                frame(vec![], Some(baseline(CURSORS[0], 5, true))),
                CURSORS[1],
            ),
        )
        .await
        .unwrap()
        .finish();
    assert_eq!(
        store.read_selector_ready(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
}

#[tokio::test]
async fn missing_baseline_start_rejects_completion_until_a_fresh_instance_rebuilds_it() {
    let store = index(&path(), 0).await;
    let original = row(1, false);
    let selector = selector_of(&original);
    store
        .stage_frame(
            0,
            &frame(vec![original.clone()], Some(baseline(CURSORS[0], 1, false))),
        )
        .await
        .unwrap()
        .finish();
    assert_eq!(
        store
            .read_progress(REALM)
            .await
            .unwrap()
            .baseline_started_generation,
        Some(1)
    );
    let progress_prefix = store.progress_prefix(REALM).unwrap();
    let key = format!("{progress_prefix}{}", version(1));
    let bytes = store.backend.get(&key).await.unwrap().unwrap();
    let mut stored: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    stored
        .as_object_mut()
        .unwrap()
        .remove("baseline_started_generation");
    store
        .backend
        .apply(vec![], vec![(key, serde_json::to_vec(&stored).unwrap())])
        .await
        .unwrap();
    let progress = store.read_progress(REALM).await.unwrap();
    let keys = current_keys(&store, &store.prefix).await;
    let error = store
        .stage_frame(
            1,
            &page(
                frame(vec![], Some(baseline(CURSORS[0], 1, true))),
                CURSORS[1],
            ),
        )
        .await
        .err()
        .expect("a completed baseline must not invent its starting generation");
    assert!(
        error
            .to_string()
            .contains("baseline has no starting generation")
    );
    assert_eq!(store.generation.load(Ordering::Acquire), 1);
    assert_eq!(store.read_progress(REALM).await.unwrap(), progress);
    assert_eq!(current_keys(&store, &store.prefix).await, keys);
    assert_eq!(
        store.read_selector(REALM, &selector).await.unwrap(),
        Some(original.clone())
    );

    // A fresh authority instance establishes its own boundary instead of
    // treating the damaged instance as if it had started at completion.
    store
        .stage_frame(
            1,
            &page(
                frame(vec![original.clone()], Some(baseline(CURSORS[1], 1, true))),
                CURSORS[2],
            ),
        )
        .await
        .unwrap()
        .finish();
    assert_eq!(
        store
            .read_progress(REALM)
            .await
            .unwrap()
            .baseline_started_generation,
        Some(2)
    );
    let mark = store
        .latest::<CoverageMark>(&store.mark_prefix(REALM).unwrap(), 2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mark.started_generation, 2);
    assert_eq!(
        store.read_selector_ready(REALM, &selector).await.unwrap(),
        Some(original)
    );
}

#[tokio::test]
async fn invalid_frozen_row_markers_fail_closed_until_a_fresh_instance_rebuilds_them() {
    for invalid in [json!(true), json!({"digest":"unknown"}), json!("unknown")] {
        let store = index(&path(), 0).await;
        let original = row(1, false);
        let selector = selector_of(&original);
        store
            .stage_frame(
                0,
                &frame(vec![original.clone()], Some(baseline(CURSORS[0], 1, false))),
            )
            .await
            .unwrap()
            .finish();
        let prefix = store.seen_prefix(CURSORS[0], REALM, &selector).unwrap();
        let key = store
            .backend
            .keys(&prefix, None, None, 1)
            .await
            .unwrap()
            .pop()
            .unwrap();
        store
            .backend
            .apply(vec![], vec![(key, serde_json::to_vec(&invalid).unwrap())])
            .await
            .unwrap();
        assert!(
            store
                .seen_digest(CURSORS[0], REALM, &selector, 1)
                .await
                .is_err()
        );
        let progress = store.read_progress(REALM).await.unwrap();
        let keys = current_keys(&store, &store.prefix).await;
        assert!(
            store
                .stage_frame(
                    1,
                    &page(
                        frame(vec![original.clone()], Some(baseline(CURSORS[0], 1, true))),
                        CURSORS[1]
                    )
                )
                .await
                .is_err()
        );
        assert_eq!(store.generation.load(Ordering::Acquire), 1);
        assert_eq!(store.read_progress(REALM).await.unwrap(), progress);
        assert_eq!(current_keys(&store, &store.prefix).await, keys);
        // A newly acquired complete instance is an independent authority
        // source, never a permissive interpretation of the damaged marker.
        store
            .stage_frame(
                1,
                &page(
                    frame(vec![original.clone()], Some(baseline(CURSORS[1], 1, true))),
                    CURSORS[2],
                ),
            )
            .await
            .unwrap()
            .finish();
        assert_eq!(
            store
                .seen_digest(CURSORS[1], REALM, &selector, 2)
                .await
                .unwrap(),
            Some(
                arkret_wire::Hash::new(arkret_sdk::canonical::canonical_sha256(&original).unwrap())
                    .unwrap()
            )
        );
        assert_eq!(
            store.read_selector_ready(REALM, &selector).await.unwrap(),
            Some(original.clone())
        );
    }
}

#[tokio::test]
async fn frozen_pages_finish_after_live_heads_advance_without_erasing_newer_rows() {
    let path = path();
    let store = index(&path, 0).await;
    let c = CURSORS[0];
    let head = |position: u64| arkret_sdk::CommitStreamHead {
        stream_ref: arkret_sdk::StreamRef::Realm {
            realm_id: REALM.parse().unwrap(),
        },
        stream_position: position,
        commit_id: arkret_sdk::StreamCommitId::from_digest([position as u8; 32]),
    };
    let at = |mut row: CurrentState, position: u64| {
        let CurrentState::Value { revision, .. } = &mut row;
        *revision = arkret_wire::CurrentRevision {
            commit_id: head(position).commit_id,
            stream_position: position,
        };
        row
    };
    let page = |rows: Vec<CurrentState>, position: u64, complete: Option<bool>, cursor: &str| {
        let mut coverage = complete.map(|complete| baseline(c, 5, complete));
        if let Some(coverage) = coverage.as_mut() {
            coverage["coverage"]["stream_heads"] = json!([head(5)]);
        }
        let mut frame = frame(rows, coverage);
        frame.cursor = Some(cursor.to_owned());
        frame
            .realms_page
            .as_mut()
            .unwrap()
            .entries
            .get_mut(REALM)
            .unwrap()
            .current
            .as_mut()
            .unwrap()
            .stream_heads = vec![head(position)];
        frame
    };
    let old = at(member_row(REALM, "ak:did_core:web:removed.example", 1), 1);
    store
        .stage_frame(0, &page(vec![old.clone()], 1, None, CURSORS[3]))
        .await
        .unwrap()
        .finish();
    let first = page(vec![at(row(2, false), 2)], 5, Some(false), CURSORS[1]);
    store.stage_frame(1, &first).await.unwrap().finish();
    let frozen = at(row(2, false), 2);
    let frozen_digest =
        arkret_wire::Hash::new(arkret_sdk::canonical::canonical_sha256(&frozen).unwrap()).unwrap();
    let changed_original = page(vec![at(row(4, false), 4)], 5, Some(true), CURSORS[5]);
    let before = store.read_progress(REALM).await.unwrap();
    let before_keys = current_keys(&store, &store.prefix).await;
    assert!(store.stage_frame(2, &changed_original).await.is_err());
    assert_eq!(store.read_progress(REALM).await.unwrap(), before);
    assert_eq!(current_keys(&store, &store.prefix).await, before_keys);
    let newer = at(row(7, true), 7);
    let introduced = at(member_row(REALM, "ak:did_core:web:new.example", 7), 7);
    store
        .stage_frame(
            2,
            &page(vec![newer.clone(), introduced.clone()], 7, None, CURSORS[4]),
        )
        .await
        .unwrap()
        .finish();
    // The live row is not the frozen row. Replaying the exact frozen
    // original remains valid; changing it on another page does not.
    assert_eq!(
        store
            .seen_digest(c, REALM, &selector_of(&frozen), 3)
            .await
            .unwrap(),
        Some(frozen_digest.clone())
    );
    let before = store.read_progress(REALM).await.unwrap();
    let before_keys = current_keys(&store, &store.prefix).await;
    assert!(store.stage_frame(3, &changed_original).await.is_err());
    assert_eq!(store.read_progress(REALM).await.unwrap(), before);
    assert_eq!(current_keys(&store, &store.prefix).await, before_keys);
    let last = page(vec![frozen.clone()], 5, Some(true), CURSORS[2]);
    store.stage_frame(3, &last).await.unwrap().finish();
    assert_eq!(
        store
            .seen_digest(c, REALM, &selector_of(&frozen), 4)
            .await
            .unwrap(),
        Some(frozen_digest)
    );
    let surplus = page(vec![introduced.clone()], 5, Some(true), CURSORS[6]);
    assert!(store.stage_frame(4, &surplus).await.is_err());
    assert_eq!(
        store
            .read_selector(REALM, &selector_of(&newer))
            .await
            .unwrap(),
        Some(newer.clone())
    );
    assert_eq!(
        store
            .read_selector(REALM, &selector_of(&introduced))
            .await
            .unwrap(),
        Some(introduced.clone())
    );
    assert!(
        store
            .read_selector(REALM, &selector_of(&old))
            .await
            .unwrap()
            .is_none()
    );
    let progress = store.read_progress(REALM).await.unwrap();
    assert!(progress.baseline.as_ref().unwrap().complete);
    assert_eq!(progress.observed_heads, vec![head(7)]);
    store.stage_frame(4, &last).await.unwrap().finish();
    assert_eq!(store.read_progress(REALM).await.unwrap(), progress);
    let mut changed_page = last.clone();
    changed_page
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .current
        .as_mut()
        .unwrap()
        .entries
        .clear();
    assert!(store.stage_frame(5, &changed_page).await.is_err());
    drop(store);
    let reopened = index(&path, 5).await;
    assert_eq!(
        reopened
            .read_selector(REALM, &selector_of(&newer))
            .await
            .unwrap(),
        Some(newer)
    );
    assert_eq!(
        reopened
            .read_selector(REALM, &selector_of(&introduced))
            .await
            .unwrap(),
        Some(introduced)
    );
}

#[tokio::test]
async fn product_cut_read_holds_one_generation_across_all_local_pages() {
    let path = path();
    let store = index(&path, 0).await;
    store
        .stage_frame(
            0,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[0], 1, true))),
        )
        .await
        .unwrap()
        .finish();
    let read = store.read_realm_cut(REALM).await.unwrap();
    assert_eq!(read.generation, 1);
    assert!(read.complete);
    assert_eq!(read.entries, vec![row(1, false)]);
    tokio::task::LocalSet::new()
        .run_until(async {
            let writer = store.clone();
            let (started, entered) = tokio::sync::oneshot::channel();
            let pending = tokio::task::spawn_local(async move {
                started.send(()).unwrap();
                writer
                    .stage_frame(
                        1,
                        &frame(vec![row(2, true)], Some(baseline(CURSORS[1], 2, true))),
                    )
                    .await
                    .unwrap()
                    .finish();
            });
            tokio::time::timeout(std::time::Duration::from_secs(5), entered)
                .await
                .expect("the local writer must start while the read is held")
                .unwrap();
            tokio::task::yield_now().await;
            assert!(
                !pending.is_finished(),
                "the active reader's publication lease must block the concurrent writer"
            );
            drop(read);
            tokio::time::timeout(std::time::Duration::from_secs(5), pending)
                .await
                .expect("releasing the read must unblock the local writer")
                .unwrap();
        })
        .await;
    assert_eq!(
        store
            .read_selector(REALM, &selector_of(&row(2, true)))
            .await
            .unwrap(),
        Some(row(2, true))
    );
}
#[tokio::test]
async fn reset_and_invalidation_require_fresh_seen_without_waiting_for_completion() {
    let path = path();
    let index = index(&path, 0).await;
    let selector = selector_of(&row(1, false));
    index
        .stage_frame(
            0,
            &frame(vec![row(1, false)], Some(baseline("ak:cursor:YQ", 1, true))),
        )
        .await
        .unwrap()
        .finish();
    let reset = serde_json::from_value(json!({"kind":"resync_required"})).unwrap();
    index.stage_frame(1, &reset).await.unwrap().finish();
    assert!(
        index
            .read_selector(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        index
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_none()
    );
    let stale = index
        .stage_frame(
            2,
            &frame(vec![row(1, false)], Some(baseline("ak:cursor:YQ", 1, true))),
        )
        .await
        .unwrap();
    let discarded = &stale
        .filtered_frame()
        .unwrap()
        .realms_page
        .as_ref()
        .unwrap()
        .entries[REALM];
    assert!(discarded.current.is_none());
    assert!(discarded.baseline.is_none());
    stale.finish();
    index
        .stage_frame(
            3,
            &frame(
                vec![row(1, false)],
                Some(baseline("ak:cursor:Yg", 1, false)),
            ),
        )
        .await
        .unwrap()
        .finish();
    assert!(
        index
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
    let invalidation=serde_json::from_value(json!({"kind":"delta","cursor":"ak:cursor:YQ","realm_invalidations":[{"realm_id":REALM,"revision":0}]})).unwrap();
    index.stage_frame(4, &invalidation).await.unwrap().finish();
    assert!(
        index
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_none()
    );
    index
        .stage_frame(
            5,
            &frame(
                vec![row(1, false)],
                Some(baseline("ak:cursor:Yw", 1, false)),
            ),
        )
        .await
        .unwrap()
        .finish();
    index.stage_frame(6, &invalidation).await.unwrap().finish();
    assert!(
        index
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
}
fn membership_row(_realm: &str, actor: &str, revision: u64, membership: &str) -> CurrentState {
    serde_json::from_value(json!({
        "selector":{"kind":"member_state","actor_id":{"kind":"service","service_id":actor}},
        "revision":{"commit_id":commit_at(revision),"stream_position":revision},
        "value":{"membership":membership}
    }))
    .unwrap()
}
fn actor(n: usize) -> String {
    format!("ak:did_core:webvh:z6mkactor{n:04}")
}
/// Deliver `rows` as one frozen baseline in frames of at most 100 rows,
/// complete on the last frame. Returns the next generation.
async fn stage_baseline(
    index: &CurrentIndex,
    mut generation: u64,
    realm: &str,
    rows: Vec<CurrentState>,
    snapshot: &str,
    cut: u64,
) -> u64 {
    let chunks = rows.chunks(100).collect::<Vec<_>>();
    for (n, chunk) in chunks.iter().enumerate() {
        let complete = n + 1 == chunks.len();
        let delivery_cursor = format!(
            "ak:cursor:{}",
            arkret_sdk::base64url_encode(generation.to_be_bytes())
        );
        index
            .stage_frame(
                generation,
                &page(
                    realm_frame(
                        realm,
                        chunk.to_vec(),
                        Some(baseline(snapshot, cut, complete)),
                    ),
                    &delivery_cursor,
                ),
            )
            .await
            .unwrap()
            .finish();
        generation += 1;
    }
    generation
}
async fn realm_rows(index: &CurrentIndex, realm: &str, limit: usize) -> Vec<CurrentState> {
    let mut rows = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = index
            .read_realm_page(realm, after.as_deref(), limit)
            .await
            .unwrap();
        assert!(page.entries.len() <= limit);
        rows.extend(page.entries);
        match page.next_cursor {
            Some(next) => after = Some(next),
            None => return rows,
        }
    }
}

#[tokio::test]
async fn a_realm_page_reads_every_ready_row_once_in_bounded_pages() {
    let path = path();
    let store = index(&path, 0).await;
    let mut rows = (0..150)
        .map(|n| membership_row(REALM, &actor(n), 1, "join"))
        .collect::<Vec<_>>();
    rows.push(row(1, false));
    let generation = stage_baseline(&store, 0, REALM, rows, CURSORS[0], 5).await;
    stage_baseline(
        &store,
        generation,
        OTHER_REALM,
        vec![membership_row(OTHER_REALM, &actor(0), 1, "join")],
        CURSORS[1],
        5,
    )
    .await;
    let read = realm_rows(&store, REALM, 40).await;
    let selectors = read
        .iter()
        .map(|entry| selector_key(&selector_of(entry)).unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(read.len(), 151);
    assert_eq!(selectors.len(), 151, "a row was read twice");
    assert_eq!(realm_rows(&store, OTHER_REALM, 40).await.len(), 1);
}

#[tokio::test]
async fn revocation_rows_invalidate_and_clean_up_per_realm_without_blocking_siblings() {
    let path = path();
    let store = index(&path, 0).await;
    let revoked = |n: usize| n < 60;
    let generation = stage_baseline(
        &store,
        0,
        REALM,
        (0..120)
            .map(|n| membership_row(REALM, &actor(n), 1, "join"))
            .collect(),
        CURSORS[0],
        5,
    )
    .await;
    let sibling = membership_row(OTHER_REALM, &actor(0), 1, "join");
    let mut generation = stage_baseline(
        &store,
        generation,
        OTHER_REALM,
        vec![sibling.clone()],
        CURSORS[1],
        5,
    )
    .await;
    let sibling_ready = |store: &CurrentIndex| {
        let store = store.clone();
        let sibling = sibling.clone();
        async move {
            store
                .read_selector_ready(OTHER_REALM, &selector_of(&sibling))
                .await
                .unwrap()
                == Some(sibling)
        }
    };

    // A revocation arrives as one live row of its own selector, past the
    // installed cut, and replaces that selector alone.
    let banned = membership_row(REALM, &actor(0), 6, "ban");
    store
        .stage_frame(generation, &frame(vec![banned.clone()], None))
        .await
        .unwrap()
        .finish();
    generation += 1;
    assert_eq!(
        store
            .read_selector_ready(REALM, &selector_of(&banned))
            .await
            .unwrap(),
        Some(banned.clone())
    );

    // The Station invalidates the Realm. Its rows go pending together; the
    // sibling Realm's first screen is not held back by it.
    let invalidation = serde_json::from_value(json!({
        "kind":"delta","cursor":"ak:cursor:YQ",
        "realm_invalidations":[{"realm_id":REALM,"revision":6}]
    }))
    .unwrap();
    store
        .stage_frame(generation, &invalidation)
        .await
        .unwrap()
        .finish();
    generation += 1;
    assert!(realm_rows(&store, REALM, 100).await.is_empty());
    assert!(
        store
            .read_selector_ready(REALM, &selector_of(&banned))
            .await
            .unwrap()
            .is_none()
    );
    assert!(sibling_ready(&store).await);
    assert_eq!(
        realm_rows(&store, OTHER_REALM, 100).await,
        vec![sibling.clone()]
    );

    // The fresh complete baseline no longer covers the revoked members.
    let kept = (0..120)
        .filter(|n| !revoked(*n))
        .map(|n| membership_row(REALM, &actor(n), 7, "join"))
        .collect::<Vec<_>>();
    stage_baseline(&store, generation, REALM, kept.clone(), CURSORS[2], 8).await;
    let visible = realm_rows(&store, REALM, 100).await;
    assert_eq!(visible.len(), kept.len());
    for n in (0..120).filter(|n| revoked(*n)) {
        let selector = selector_of(&membership_row(REALM, &actor(n), 1, "join"));
        assert!(
            store
                .read_selector_ready(REALM, &selector)
                .await
                .unwrap()
                .is_none(),
            "revoked member {n} is still readable"
        );
    }

    // Cleanup runs in bounded passes over this Realm's own index only. The
    // sibling Realm stays readable at every pass, and the revoked rows are
    // eventually deleted rather than merely hidden.
    let rows = format!("{}row/{}/", store.prefix, hash(&REALM).unwrap());
    let mut passes = 0;
    while count_keys(&store, &rows).await > kept.len() {
        store.maintain().await.unwrap();
        assert!(sibling_ready(&store).await);
        passes += 1;
        assert!(passes < 400, "revoked rows were never reclaimed");
    }
    assert!(passes > 1, "cleanup must not reclaim the Realm in one pass");
    assert_eq!(realm_rows(&store, REALM, 100).await.len(), kept.len());
    assert_eq!(realm_rows(&store, OTHER_REALM, 100).await, vec![sibling]);
}

#[tokio::test]
async fn coverage_cleanup_keeps_post_cut_live_and_rejects_retired_conflicts() {
    let path = path();
    let index = index(&path, 0).await;
    let selector = selector_of(&row(1, false));
    index
        .stage_frame(0, &frame(vec![], Some(baseline("ak:cursor:YQ", 5, true))))
        .await
        .unwrap()
        .finish();
    index
        .stage_frame(1, &frame(vec![row(7, false)], None))
        .await
        .unwrap()
        .finish();
    for _ in 0..4 {
        index.maintain().await.unwrap();
    }
    assert_eq!(
        index.read_selector(REALM, &selector).await.unwrap(),
        Some(row(7, false))
    );
    index
        .stage_frame(2, &frame(vec![], Some(baseline("ak:cursor:Yg", 8, true))))
        .await
        .unwrap()
        .finish();
    for _ in 0..4 {
        index.maintain().await.unwrap();
    }
    assert!(
        index
            .read_selector(REALM, &selector)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        index
            .read_target_page(REALM, &CurrentTarget::Realm, None, 100)
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(
        index
            .stage_frame(
                3,
                &frame(vec![row(7, true)], Some(baseline("ak:cursor:Yw", 8, false)))
            )
            .await
            .is_err()
    );
    assert!(
        index
            .stage_frame(3, &frame(vec![row(7, true)], None))
            .await
            .is_err()
    );
}
#[tokio::test]
async fn consent_present_and_empty_cannot_become_never_written_after_gc_and_cold_open() {
    for permissions in [json!([]), json!([{"consent_scope":"invite"}])] {
        let path = path();
        let store = index(&path, 0).await;
        let mut entry: CurrentState = serde_json::from_value(json!({
            "selector":{"kind":"consent","peer_actor_id":{
                "kind":"account","account_id":{
                    "principal_id":"ak:did_core:web:peer.example",
                    "station_id":"ak:did_core:web:peer-station.example"
                }
            }},
                "revision":{"commit_id":commit_at(7),"stream_position":7},
            "value":{"permissions":permissions}
        }))
        .unwrap();
        let selector = selector_of(&entry).clone();
        store
            .require_consent_never_written(REALM, &selector, 0)
            .await
            .unwrap();
        store
            .stage_frame(0, &frame(vec![entry.clone()], None))
            .await
            .unwrap()
            .finish();
        assert!(
            store
                .require_consent_never_written(REALM, &selector, 1)
                .await
                .is_err()
        );
        store
            .stage_frame(1, &frame(vec![], Some(baseline("ak:cursor:Yg", 8, true))))
            .await
            .unwrap()
            .finish();
        drive(&store, 80).await;
        assert!(
            store
                .raw_selector(REALM, &selector, 2)
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.retired(REALM, &selector, 2).await.unwrap().is_some());
        drop(store);
        let reopened = index(&path, 2).await;
        assert!(
            reopened
                .require_consent_never_written(REALM, &selector, 2)
                .await
                .is_err()
        );
        let before_progress = reopened.read_progress(REALM).await.unwrap();
        let before_keys = current_keys(&reopened, &reopened.prefix).await;
        let before_retired =
            serde_json::to_value(reopened.retired(REALM, &selector, 2).await.unwrap()).unwrap();
        let mut moved = entry.clone();
        let CurrentState::Value { revision, .. } = &mut moved;
        revision.stream_position += 2;
        // A new covering head has a different CID: only the retained
        // retired row can expose this forged movement of its old Commit.
        assert!(
            reopened
                .stage_frame(2, &frame(vec![moved], Some(baseline(CURSORS[2], 10, true))))
                .await
                .is_err()
        );
        let mut forked = entry.clone();
        let CurrentState::Value { revision, .. } = &mut forked;
        revision.commit_id = commit_at(11);
        assert!(
            reopened
                .stage_frame(
                    2,
                    &frame(vec![forked], Some(baseline(CURSORS[2], 10, true)))
                )
                .await
                .is_err()
        );
        assert_eq!(reopened.generation.load(Ordering::Acquire), 2);
        assert_eq!(
            reopened.read_progress(REALM).await.unwrap(),
            before_progress
        );
        assert_eq!(current_keys(&reopened, &reopened.prefix).await, before_keys);
        assert_eq!(
            serde_json::to_value(reopened.retired(REALM, &selector, 2).await.unwrap()).unwrap(),
            before_retired
        );
        assert!(
            reopened
                .raw_selector(REALM, &selector, 2)
                .await
                .unwrap()
                .is_none()
        );
        reopened
            .stage_frame(
                2,
                &frame(vec![entry.clone()], Some(baseline(CURSORS[2], 9, true))),
            )
            .await
            .unwrap()
            .finish();
        assert_eq!(
            reopened.read_selector(REALM, &selector).await.unwrap(),
            Some(entry.clone())
        );
        let CurrentState::Value { revision, .. } = &mut entry;
        *revision = CurrentRevision {
            commit_id: commit_at(10),
            stream_position: 10,
        };
        reopened
            .stage_frame(
                3,
                &frame(vec![entry.clone()], Some(baseline(CURSORS[3], 10, true))),
            )
            .await
            .unwrap()
            .finish();
        assert_eq!(
            reopened.read_selector(REALM, &selector).await.unwrap(),
            Some(entry)
        );
    }
}
#[tokio::test]
async fn unresolved_pointer_poison_prevents_failed_generation_reuse() {
    let path = path();
    let index = index(&path, 0).await;
    drop(
        index
            .stage_frame(0, &frame(vec![row(1, false)], None))
            .await
            .unwrap(),
    );
    let other = index.clone();
    index.poison();
    assert!(
        other
            .stage_frame(0, &frame(vec![row(2, false)], None))
            .await
            .is_err()
    );
    assert!(other.confirm_durable_pointer(1).is_err());
    assert!(other.is_poisoned());
    other.confirm_durable_pointer(0).unwrap();
    other
        .stage_frame(0, &frame(vec![row(2, false)], None))
        .await
        .unwrap()
        .finish();
}

#[tokio::test]
async fn cancelled_account_commit_recovers_only_the_confirmed_pointer() {
    let path = path();
    let index = index(&path, 0).await;
    let mut stage = index
        .stage_frame(0, &frame(vec![row(1, false)], None))
        .await
        .unwrap();
    stage.arm_account_commit();
    stage.persist_for_harness().await.unwrap();
    drop(stage);
    assert!(index.is_poisoned());
    assert!(
        index
            .stage_frame(0, &frame(vec![row(2, false)], None))
            .await
            .is_err()
    );
    index.confirm_durable_pointer(1).unwrap();
    assert_eq!(
        index
            .read_selector(REALM, &selector_of(&row(1, false)))
            .await
            .unwrap(),
        Some(row(1, false))
    );
    let mut stage = index
        .stage_frame(1, &frame(vec![row(2, false)], None))
        .await
        .unwrap();
    stage.arm_account_commit();
    index.poison();
    index.confirm_durable_pointer(1).unwrap();
    drop(stage);
    assert!(!index.is_poisoned());
    assert_eq!(
        index
            .read_selector(REALM, &selector_of(&row(1, false)))
            .await
            .unwrap(),
        Some(row(1, false))
    );
}

#[tokio::test]
async fn superseded_current_cut_is_retryable_without_overwriting_or_accepting_a_fork() {
    let index = index(&path(), 0).await;
    index
        .stage_frame(
            0,
            &frame(vec![row(2, false)], Some(baseline(CURSORS[0], 2, true))),
        )
        .await
        .unwrap()
        .finish();
    let mut older = frame(vec![row(1, false)], Some(baseline(CURSORS[1], 1, true)));
    older
        .realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .baseline = None;
    let error = index.stage_frame(1, &older).await.err().unwrap();
    assert!(error.is::<CurrentCutSuperseded>());
    assert_eq!(index.generation.load(Ordering::Acquire), 1);
    assert_eq!(
        index
            .read_selector(REALM, &selector_of(&row(2, false)))
            .await
            .unwrap(),
        Some(row(2, false))
    );
    let mut fork = frame(vec![row(2, false)], Some(baseline(CURSORS[1], 2, true)));
    fork.realms_page
        .as_mut()
        .unwrap()
        .entries
        .get_mut(REALM)
        .unwrap()
        .current
        .as_mut()
        .unwrap()
        .stream_heads[0]
        .commit_id = arkret_sdk::StreamCommitId::from_digest([9; 32]);
    let error = index.stage_frame(1, &fork).await.err().unwrap();
    assert!(!error.is::<CurrentCutSuperseded>());
    assert_eq!(index.generation.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn queued_current_writers_read_the_pointer_after_the_previous_commit() {
    for reset in [false, true] {
        let index = index(&path(), 0).await;
        let pointer = Arc::new(AtomicU64::new(0));
        let reads = Arc::new(AtomicU64::new(0));
        let mut first = index
            .stage_frame(0, &frame(vec![row(1, false)], None))
            .await
            .unwrap();
        first.arm_account_commit();
        let waiting = {
            let (index, pointer, reads) = (index.clone(), pointer.clone(), reads.clone());
            async move {
                let next_frame = if reset {
                    serde_json::from_value(serde_json::json!({"kind":"resync_required"})).unwrap()
                } else {
                    frame(vec![row(2, false)], None)
                };
                let stage = index
                    .stage_committed_frame_with_snapshots(
                        || {
                            reads.fetch_add(1, Ordering::AcqRel);
                            Ok(pointer.load(Ordering::Acquire))
                        },
                        &next_frame,
                        &Default::default(),
                        &Default::default(),
                        None,
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(stage.previous_generation(), 1);
                assert_eq!(stage.generation(), 2);
                stage.finish();
            }
        };
        tokio::pin!(waiting);
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        assert_eq!(reads.load(Ordering::Acquire), 0);
        pointer.store(1, Ordering::Release);
        first.finish();
        waiting.await;
        assert_eq!(reads.load(Ordering::Acquire), 1);
        assert_eq!(index.generation.load(Ordering::Acquire), 2);
        assert_eq!(
            index
                .read_selector(REALM, &selector_of(&row(1, false)))
                .await
                .unwrap(),
            Some(row(if reset { 1 } else { 2 }, false))
        );
        if reset {
            assert!(index.progress_at(REALM, 2).await.unwrap().needs_refresh);
            assert!(
                index
                    .read_selector_ready(REALM, &selector_of(&row(1, false)))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        // A genuinely stale durable pointer must still fail closed.
        assert!(index.stage_frame(1, &frame(vec![], None)).await.is_err());
    }
}

#[tokio::test]
async fn an_opener_queued_behind_a_commit_reads_the_pointer_that_commit_leaves() {
    let location = CurrentIndexLocation { path: path() };
    let authority = AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let pointer = Arc::new(AtomicU64::new(0));
    let writer = CurrentIndex::open(&authority, 0, location.clone())
        .await
        .unwrap();
    let mut stage = writer
        .stage_frame(0, &frame(vec![row(1, false)], None))
        .await
        .unwrap();
    stage.arm_account_commit();
    let captured_before_commit = pointer.load(Ordering::Acquire);
    let reader = tokio::spawn({
        let (authority, location, pointer) = (authority.clone(), location.clone(), pointer.clone());
        async move {
            CurrentIndex::open_committed(&authority, location, || {
                Ok(pointer.load(Ordering::Acquire))
            })
            .await
            .map(|_| ())
        }
    });
    tokio::task::yield_now().await;
    pointer.store(1, Ordering::Release);
    stage.finish();
    reader.await.unwrap().unwrap();
    assert!(
        CurrentIndex::open(&authority, captured_before_commit, location)
            .await
            .is_err(),
        "a pointer read before the lease was held names the superseded generation"
    );
}

#[tokio::test]
async fn repeated_baselines_reclaim_zero_reference_snapshot_seen() {
    let path = path();
    let store = index(&path, 0).await;
    let selector = selector_of(&row(1, false));
    for (generation, snapshot) in CURSORS[..3].iter().enumerate() {
        store
            .stage_frame(
                generation as u64,
                &frame(vec![row(1, false)], Some(baseline(snapshot, 5, true))),
            )
            .await
            .unwrap()
            .finish();
    }
    for snapshot in &CURSORS[..3] {
        assert_eq!(seen_versions(&store, snapshot, &selector).await, 1);
    }
    assert_eq!(
        store.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
    drive(&store, 80).await;
    assert_eq!(seen_versions(&store, CURSORS[0], &selector).await, 0);
    assert_eq!(seen_versions(&store, CURSORS[1], &selector).await, 0);
    assert_eq!(seen_versions(&store, CURSORS[2], &selector).await, 1);
    assert_eq!(
        store.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn another_realm_reference_keeps_a_shared_snapshot_alive() {
    let path = path();
    let store = index(&path, 0).await;
    let first = member_row(REALM, "ak:did_core:webvh:z6mkfirst", 1);
    let second = member_row(OTHER_REALM, "ak:did_core:webvh:z6mksecond", 1);
    let first_selector = selector_of(&first);
    let second_selector = selector_of(&second);
    store
        .stage_frame(
            0,
            &frame(
                vec![first.clone()],
                Some(members_baseline(CURSORS[0], 5, true)),
            ),
        )
        .await
        .unwrap()
        .finish();
    // The same opaque snapshot may be referenced by another Realm. A
    // complete baseline replaces one Realm's covered selector set only.
    store
        .stage_frame(
            1,
            &realm_frame(
                OTHER_REALM,
                vec![second.clone()],
                Some(members_baseline(CURSORS[0], 5, true)),
            ),
        )
        .await
        .unwrap()
        .finish();
    store
        .stage_frame(2, &frame(vec![], Some(baseline(CURSORS[1], 5, true))))
        .await
        .unwrap()
        .finish();
    drive(&store, 80).await;
    // GC marks the shared snapshot as a unit while the other Realm still
    // references it; the old first-Realm evidence is no longer readable.
    assert_eq!(seen_versions(&store, CURSORS[0], &first_selector).await, 1);
    assert_eq!(
        seen_versions_in_realm(&store, CURSORS[0], OTHER_REALM, &second_selector).await,
        1
    );
    assert_eq!(
        store.read_selector(REALM, &first_selector).await.unwrap(),
        None
    );
    assert_eq!(
        store
            .read_selector(OTHER_REALM, &second_selector)
            .await
            .unwrap(),
        Some(second.clone())
    );
    // Once the other Realm moves off the shared snapshot, its last seen
    // evidence is unreachable and may be reclaimed.
    store
        .stage_frame(
            3,
            &realm_frame(
                OTHER_REALM,
                vec![second.clone()],
                Some(members_baseline(CURSORS[2], 5, true)),
            ),
        )
        .await
        .unwrap()
        .finish();
    drive(&store, 120).await;
    assert_eq!(seen_versions(&store, CURSORS[0], &first_selector).await, 0);
    assert_eq!(
        seen_versions_in_realm(&store, CURSORS[0], OTHER_REALM, &second_selector).await,
        0
    );
    assert_eq!(
        seen_versions_in_realm(&store, CURSORS[2], OTHER_REALM, &second_selector).await,
        1
    );
    assert_eq!(
        store
            .read_selector(OTHER_REALM, &second_selector)
            .await
            .unwrap(),
        Some(second)
    );
}

#[tokio::test]
async fn an_unfinished_baseline_keeps_its_seen_at_the_original_generation() {
    let path = path();
    let store = index(&path, 0).await;
    let selector = selector_of(&row(1, false));
    store
        .stage_frame(
            0,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[0], 1, false))),
        )
        .await
        .unwrap()
        .finish();
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
    let reset = serde_json::from_value(json!({"kind":"resync_required"})).unwrap();
    store.stage_frame(1, &reset).await.unwrap().finish();
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_none()
    );
    drive(&store, 80).await;
    // The pending baseline still references this evidence, and maintenance
    // must not rewrite it into its own generation to look fresh.
    assert_eq!(seen_versions(&store, CURSORS[0], &selector).await, 1);
    assert_eq!(seen_generation(&store, CURSORS[0], &selector).await, 1);
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .read_selector(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
    store
        .stage_frame(
            2,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[1], 1, false))),
        )
        .await
        .unwrap()
        .finish();
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
    drive(&store, 80).await;
    assert_eq!(seen_generation(&store, CURSORS[1], &selector).await, 3);
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_root_published_after_the_mark_cursor_survives_the_same_sweep() {
    let path = path();
    let store = index(&path, 0).await;
    let selector = selector_of(&row(1, false));
    store
        .stage_frame(
            0,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[0], 5, true))),
        )
        .await
        .unwrap()
        .finish();
    let mut generation = 1;
    let mut passes = 0;
    while gc(&store).await.phase != GcPhase::Sweep {
        store.maintain().await.unwrap();
        passes += 1;
        assert!(passes < 40, "the mark phase did not terminate");
    }
    // The mark scan is already past this Realm; only the publish write
    // barrier can protect the snapshot this frame roots.
    store
        .stage_frame(
            generation,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[1], 5, false))),
        )
        .await
        .unwrap()
        .finish();
    generation += 1;
    let epoch = gc(&store).await.epoch;
    passes = 0;
    while gc(&store).await.epoch == epoch {
        store.maintain().await.unwrap();
        passes += 1;
        assert!(passes < 40, "the sweep did not terminate");
    }
    assert_eq!(seen_versions(&store, CURSORS[1], &selector).await, 1);
    assert_eq!(
        store.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
    assert!(
        store
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
    // Publishing on every pass still lets whole cycles finish.
    let epoch = gc(&store).await.epoch;
    passes = 0;
    while gc(&store).await.epoch < epoch + 2 {
        store
            .stage_frame(generation, &frame(vec![row(generation + 10, false)], None))
            .await
            .unwrap()
            .finish();
        generation += 1;
        store.maintain().await.unwrap();
        passes += 1;
        assert!(passes < 120, "continuous writes restarted the cycle");
    }
}

#[tokio::test]
async fn maintenance_never_deletes_future_data_or_skips_an_unfinished_batch() {
    let path = path();
    let store = index(&path, 0).await;
    let selector = selector_of(&row(1, false));
    for (generation, snapshot) in CURSORS[..2].iter().enumerate() {
        store
            .stage_frame(
                generation as u64,
                &frame(vec![row(1, false)], Some(baseline(snapshot, 5, true))),
            )
            .await
            .unwrap()
            .finish();
    }
    let prepared = store
        .stage_frame(
            2,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[2], 5, true))),
        )
        .await
        .unwrap();
    // Fixture host injects a durable future cut whose pointer was not confirmed.
    prepared.persist_for_harness().await.unwrap();
    drop(prepared);
    let future = store.seen_prefix(CURSORS[2], REALM, &selector).unwrap();
    let staged = store
        .backend
        .keys(&future, None, None, PAGE_LIMIT)
        .await
        .unwrap();
    assert_eq!(staged.len(), 1);
    for _ in 0..40 {
        let job = tokio::spawn({
            let store = store.clone();
            async move { store.maintain().await }
        });
        job.abort();
        let _ = job.await;
        store.maintain().await.unwrap();
    }
    assert_eq!(
        store
            .backend
            .keys(&future, None, None, PAGE_LIMIT)
            .await
            .unwrap(),
        staged
    );
    assert_eq!(seen_versions(&store, CURSORS[0], &selector).await, 0);
    assert_eq!(seen_versions(&store, CURSORS[1], &selector).await, 1);
    assert_eq!(
        store.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
    store.poison();
    assert!(store.maintain().await.is_err());
    store.confirm_durable_pointer(2).unwrap();
    drop(store);
    let restored = index(&path, 2).await;
    assert_eq!(
        restored.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
    assert_eq!(
        restored
            .backend
            .keys(&future, None, None, PAGE_LIMIT)
            .await
            .unwrap(),
        staged
    );
    // The exact-generation retry replaces the abandoned stage byte for byte.
    restored
        .stage_frame(
            2,
            &frame(vec![row(1, false)], Some(baseline(CURSORS[3], 5, true))),
        )
        .await
        .unwrap()
        .finish();
    assert!(
        restored
            .backend
            .keys(&future, None, None, PAGE_LIMIT)
            .await
            .unwrap()
            .is_empty()
    );
    drive(&restored, 80).await;
    assert_eq!(seen_versions(&restored, CURSORS[3], &selector).await, 1);
    assert_eq!(
        restored.read_selector(REALM, &selector).await.unwrap(),
        Some(row(1, false))
    );
    assert!(
        restored
            .read_selector_ready(REALM, &selector)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn continuous_writes_reclaim_both_realms_without_starving_either() {
    let path = path();
    let store = index(&path, 0).await;
    let mut generation = 0;
    for round in 0..6usize {
        for (offset, realm) in [REALM, OTHER_REALM].into_iter().enumerate() {
            let snapshot = CURSORS[round * 2 + offset];
            store
                .stage_frame(
                    generation,
                    &realm_frame(
                        realm,
                        vec![realm_row(realm, 1)],
                        Some(baseline(snapshot, 5, true)),
                    ),
                )
                .await
                .unwrap()
                .finish();
            generation += 1;
            store
                .stage_frame(
                    generation,
                    &realm_frame(realm, vec![realm_row(realm, round as u64 + 10)], None),
                )
                .await
                .unwrap()
                .finish();
            generation += 1;
            store.maintain().await.unwrap();
        }
    }
    drive(&store, 240).await;
    for (offset, realm) in [REALM, OTHER_REALM].into_iter().enumerate() {
        let selector = selector_of(&realm_row(realm, 1));
        for round in 0..5usize {
            assert_eq!(
                seen_versions_in_realm(&store, CURSORS[round * 2 + offset], realm, &selector,)
                    .await,
                0,
                "stale snapshot survived for realm {realm}"
            );
        }
        assert_eq!(
            seen_versions_in_realm(&store, CURSORS[10 + offset], realm, &selector).await,
            1
        );
        let row_prefix = store.row_prefix(realm, &selector).unwrap();
        assert_eq!(count_keys(&store, &row_prefix).await, 1);
        assert_eq!(
            store.read_selector(realm, &selector).await.unwrap(),
            Some(realm_row(realm, 15))
        );
    }
}

#[tokio::test]
async fn one_maintenance_pass_reclaims_at_most_one_bounded_page() {
    let path = path();
    let store = index(&path, 0).await;
    let members: Vec<CurrentState> = (0..120)
        .map(|index| {
            member_row(
                REALM,
                &format!("ak:did_core:webvh:z6mkfixture{index:03}"),
                1,
            )
        })
        .collect();
    store
        .stage_frame(
            0,
            &frame(
                members[..100].to_vec(),
                Some(members_baseline(CURSORS[0], 5, false)),
            ),
        )
        .await
        .unwrap()
        .finish();
    store
        .stage_frame(
            1,
            &page(
                frame(
                    members[100..].to_vec(),
                    Some(members_baseline(CURSORS[0], 5, true)),
                ),
                CURSORS[1],
            ),
        )
        .await
        .unwrap()
        .finish();
    let seen = format!("{}seen/", store.prefix);
    let total = count_keys(&store, &seen).await;
    assert_eq!(total, 122, "120 row markers and two immutable page digests");
    // A later complete baseline delivers none of them, so every one of
    // those snapshot references becomes unreachable at once.
    store
        .stage_frame(
            2,
            &page(
                frame(
                    vec![row(1, false)],
                    Some(members_baseline(CURSORS[1], 5, true)),
                ),
                CURSORS[2],
            ),
        )
        .await
        .unwrap()
        .finish();
    let total = count_keys(&store, &seen).await;
    assert_eq!(
        total, 124,
        "121 row markers and three immutable page digests"
    );
    let mut intermediate = None;
    for _ in 0..200 {
        store.maintain().await.unwrap();
        let remaining = count_keys(&store, &seen).await;
        if remaining < total {
            intermediate = Some(remaining);
            break;
        }
    }
    let intermediate = intermediate.expect("no unreachable evidence was reclaimed");
    assert!(intermediate > 0, "one pass cleared the whole account");
    assert!(total - intermediate <= PAGE_LIMIT);
    drive(&store, 200).await;
    assert_eq!(
        count_keys(&store, &seen).await,
        2,
        "one live row and its page digest"
    );
    assert_eq!(
        store
            .read_selector(REALM, &selector_of(&members[0]))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .read_selector(REALM, &selector_of(&row(1, false)))
            .await
            .unwrap(),
        Some(row(1, false))
    );
}

/// Run explicitly with `cargo test --lib current_index_capacity -- --ignored --nocapture`.
/// This profiles the real SQLite WAL + AEAD backend, not a browser first paint.
#[tokio::test]
#[ignore = "capacity profile: 1/100/1000 Realm durable writes and bounded maintenance"]
async fn current_index_capacity_for_one_hundred_and_thousand_realms() {
    use std::time::Instant;

    for realm_count in [1usize, 100, 1000] {
        let path = path();
        let store = index(&path, 0).await;
        let realms: Vec<String> = (0..realm_count)
            .map(|number| {
                let mut digest = [0u8; 32];
                digest[..8].copy_from_slice(&(number as u64).to_be_bytes());
                arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    digest,
                ))
                .to_string()
            })
            .collect();
        let entries: BTreeMap<_, _> = realms
            .iter()
            .map(|realm| {
                (
                    realm.clone(),
                    realm_delta_entry(realm, vec![row(1, false)], json!([])),
                )
            })
            .collect();
        let first: AccountSubscribeFrame = serde_json::from_value(json!({
            "kind": "delta", "cursor": "ak:cursor:YQ", "realms_page": entries
        }))
        .unwrap();
        let start = Instant::now();
        store.stage_frame(0, &first).await.unwrap().finish();
        let initial_write = start.elapsed();

        let focus = &realms[realm_count / 2];
        let start = Instant::now();
        assert_eq!(
            store
                .read_selector(focus, &selector_of(&row(1, false)))
                .await
                .unwrap(),
            Some(row(1, false))
        );
        let point_read = start.elapsed();

        let start = Instant::now();
        store
            .stage_frame(1, &realm_frame(focus, vec![row(2, false)], None))
            .await
            .unwrap()
            .finish();
        let one_realm_update = start.elapsed();
        let start = Instant::now();
        for _ in 0..10 {
            store.maintain().await.unwrap();
        }
        let ten_maintenance_passes = start.elapsed();
        assert_eq!(
            store
                .read_selector(focus, &selector_of(&row(2, false)))
                .await
                .unwrap(),
            Some(row(2, false))
        );
        let bytes = [&path, &path.with_extension("sqlite-wal")]
            .into_iter()
            .filter_map(|path| std::fs::metadata(path).ok().map(|metadata| metadata.len()))
            .sum::<u64>();
        eprintln!(
            "current_index_capacity realms={realm_count} initial_write_ms={} point_read_us={} one_realm_update_ms={} ten_maintenance_ms={} sqlite_bytes={bytes}",
            initial_write.as_millis(),
            point_read.as_micros(),
            one_realm_update.as_millis(),
            ten_maintenance_passes.as_millis()
        );
    }
}

fn selector_of(entry: &CurrentState) -> CurrentSelector {
    super::selector_of(entry).clone()
}
