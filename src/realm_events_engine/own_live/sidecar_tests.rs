//! Real bound HTTP recovery, native signatures and the durable private cut.

use std::sync::{Arc, Mutex};

use super::tests::{
    content_burst_fixture, frozen, http_for_account_observed, seal_current_snapshot, test_projector,
};
use super::*;
use crate::secure_key_store::DeviceSeedScopeTestGuard;
use crate::test_support::committed_event::{
    FixtureStation, fixture_time, verified_realm_fixture_as,
};

struct PrivateFixture {
    project: arkret_sdk::RealmId,
    sidecar: arkret_sdk::RealmId,
    rows: Vec<arkret_sdk::CommittedEventFullView>,
    key: serde_json::Value,
}

impl PrivateFixture {
    fn snapshot(&self, end: usize) -> arkret_sdk::RealmStateSnapshot {
        let row = &self.rows[end];
        let mut snapshot = frozen(&[CommittedEventView::Full(row.clone())]);
        let create = &self.rows[0];
        let account = create.event.actor_id.as_account_id().unwrap().clone();
        snapshot.realm_id = self.sidecar.clone();
        let sidecar_id = &self.sidecar;
        snapshot
            .current_state_entries
            .push(arkret_sdk::CurrentState::Value {
                selector: arkret_sdk::CurrentSelector::Sidecar {
                    realm_id: sidecar_id.clone(),
                },
                revision: arkret_sdk::CurrentRevision {
                    stream_position: 0,
                    commit_id: create.commit.commit_id.clone(),
                },
                value: serde_json::json!(arkret_sdk::Sidecar {
                    id: sidecar_id.clone(),
                    schema: arkret_sdk::SchemaId::SIDECAR_V1.to_owned(),
                    source_realm_id: self.project.clone(),
                    controller_account_id: account,
                    state: arkret_sdk::SidecarState::Active,
                    state_changed_at: None,
                    created_at: create.event.created_at,
                    updated_at: None,
                }),
            });
        if let Some(row) = self.rows[..=end]
            .iter()
            .rev()
            .find(|r| r.event.kind == arkret_sdk::EventKind::SidecarContextAttach)
        {
            let payload: arkret_sdk::SidecarContextAttachPayload =
                serde_json::from_value(serde_json::to_value(&row.event.payload).unwrap()).unwrap();
            snapshot
                .current_state_entries
                .push(arkret_sdk::CurrentState::Value {
                    selector: arkret_sdk::CurrentSelector::SidecarContext {
                        realm_id: sidecar_id.clone(),
                        source_context_ref: payload.source_context_ref,
                    },
                    revision: arkret_sdk::CurrentRevision {
                        commit_id: row.commit.commit_id.clone(),
                        stream_position: row.commit.stream_position,
                    },
                    value: serde_json::to_value(&row.event.payload).unwrap(),
                });
        }
        snapshot.created_at = fixture_time(100 + end as i64);
        seal_current_snapshot(&mut snapshot);
        snapshot
    }

    fn scan(&self, after: Option<u64>, end: usize, withheld: bool) -> serde_json::Value {
        let start = after.map_or(0, |position| position as usize + 1);
        let rows = self.rows[start..=end].iter().map(|row| {
            if withheld {
                serde_json::json!({"commit":row.commit,"event_disclosure":{"status":"withheld"}})
            } else { serde_json::to_value(row).unwrap() }
        }).collect::<Vec<_>>();
        serde_json::json!({"__scan_request": StreamScanRequestBody {
            stream_ref: self.rows[0].commit.stream_ref.clone(),
            direction: arkret_sdk::StreamScanDirection::After(after), limit: (end - start + 1) as u16,
        }, "response":{"committed_events": rows, "readable_floor": {
            "oldest_position":0,"floor_commit_id":self.rows[0].commit.commit_id,"floor_reason_code":"stream_start"
        }, "truncated":false}})
    }

    fn reads(&self, after: Option<u64>, end: usize, withheld: bool) -> Vec<serde_json::Value> {
        let mut bodies = vec![
            crate::test_support::committed_event::snapshot_response(&self.snapshot(end)),
            self.scan(after, end, withheld),
        ];
        if !withheld {
            bodies.push(serde_json::json!({"__signer_key":self.key}));
        }
        if after.is_some() {
            bodies.push(serde_json::json!({"__event_get":self.rows[0]}));
            bodies.push(serde_json::json!({"__signer_key":self.key}));
        }
        bodies
    }

    async fn read(
        &self,
        client: &OwnStationStateClient,
        store: &Arc<Mutex<crate::state::LocalStateStore>>,
    ) -> garth::Result<bool> {
        let projector = test_projector(store.clone(), &self.project);
        read_sidecar(client, &self.sidecar, &projector.state_store, &|| true).await
    }

    fn replica(&self, store: &Arc<Mutex<crate::state::LocalStateStore>>) -> OwnStationReplica {
        store
            .lock()
            .unwrap()
            .retained_sidecar_replica(self.sidecar.as_str())
            .unwrap()
    }
}

fn fixture(seed: u8, key: &serde_json::Value) -> PrivateFixture {
    fixture_at_host(seed, seed ^ 0x55, key)
}

fn fixture_at_host(host_seed: u8, source_seed: u8, key: &serde_json::Value) -> PrivateFixture {
    use arkret_test_kit::signed_event::SignedEventFixtureBuilder;
    let station = FixtureStation::did_web();
    let device = crate::test_support::committed_event::endpoint_anchor()
        .device_id
        .as_str();
    let source_realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [source_seed; 32],
    ));
    let seed = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [host_seed; 32],
    ));
    let (bundle, ..) = verified_realm_fixture_as(
        seed,
        vec![],
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .as_str(),
        device,
    );
    let signer = arkret_test_kit::keys::seeded_signer(
        crate::test_support::committed_event::endpoint_anchor()
            .resolution
            .did
            .clone(),
        crate::test_support::committed_event::endpoint_anchor()
            .device_verification_method
            .clone(),
    );
    let actor = bundle.genesis_event.actor_id.clone();
    let owner_station = actor.as_account_id().unwrap().station_id.clone();
    let create = SignedEventFixtureBuilder::new(
        "ak.realm.create",
        arkret_sdk::ScopeRef::RealmGenesis,
        actor.clone(),
        serde_json::json!({
            "object": {
                "schema": "ak.schema.realm_genesis.v1",
                "purpose": "sidecar",
                "source_realm_id": source_realm,
                "genesis_salt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "trust_domain": "ak:trust_domain:station.example",
                "security_class": "standard",
                "governance_station_id": owner_station,
                "initial_join_rule": "closed",
                "initial_history_access": "since_join",
                "initial_discoverability": "invite_only",
                "initial_encryption_backup_policy": "ak.encryption_backup.epoch_content_roots.v1",
            }
        }),
    )
    .with_created_at(fixture_time(2))
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    let sidecar_id = arkret_sdk::RealmId::from_event_id(&create.event_id);
    let mut strand = arkret_models_collaboration::objects::strand::Strand::new_create(
        source_realm.clone(),
        "Private source",
        actor.clone(),
    );
    strand.created_at = Some(fixture_time(3));
    strand.tracks.clear();
    strand.tracks.insert(
        "discussion".into(),
        arkret_models_collaboration::objects::profiles::StrandTrack::discussion_primary(),
    );
    let source = SignedEventFixtureBuilder::new(
        "ak.strand.create",
        arkret_sdk::ScopeRef::Realm {
            realm_id: source_realm.clone(),
        },
        actor.clone(),
        serde_json::json!({"object":strand}),
    )
    .with_created_at(fixture_time(3))
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    let strand_id = arkret_sdk::StrandId::from_event_id(&source.event_id);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: sidecar_id.clone(),
    };
    let stream = StreamRef::from_scope(&scope, None).unwrap();
    let mut rows = Vec::<arkret_sdk::CommittedEventFullView>::new();
    // The private founding unit occupies positions 0 and 1. The first
    // source-context attachment starts its own revision chain at position 2.
    for position in 0..5 {
        let event = if position == 0 {
            create.clone()
        } else if position == 1 {
            let created_at = fixture_time(4);
            let main = arkret_models_collaboration::sidecar_operations::main_strand(
                sidecar_id.clone(),
                actor.clone(),
                created_at,
            );
            SignedEventFixtureBuilder::new(
                "ak.strand.create",
                scope.clone(),
                actor.clone(),
                serde_json::json!({"object":main}),
            )
            .with_created_at(created_at)
            .sign_verifiable(&signer)
            .unwrap()
            .expect_verifiable()
        } else {
            let mut payload = serde_json::json!({
            "source_context_ref":{"kind":"strand","strand_id":strand_id},"revision":position - 1});
            if position > 2 {
                payload["predecessor_event_id"] =
                    serde_json::json!(rows.last().unwrap().event.event_id);
            }
            SignedEventFixtureBuilder::new(
                "ak.sidecar.context.attach",
                scope.clone(),
                actor.clone(),
                payload,
            )
            .with_created_at(fixture_time(4 + position))
            .sign_verifiable(&signer)
            .unwrap()
            .expect_verifiable()
        };
        let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
            endpoint_bundle_ref: crate::test_support::committed_event::endpoint_anchor()
                .endpoint_auth_bundle
                .endpoint_bundle_ref
                .clone(),
            event_id: event.event_id.clone(),
            actor: event.actual_signer().clone(),
            device_id: event.account_device_producer().unwrap().unwrap().device_id,
            verification_method: event
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
                .clone(),
            key: serde_json::from_value(key.clone()).unwrap(),
            accepted_at: fixture_time(1),
        };
        let mut commit = bundle.genesis_commit.clone();
        commit.stream_ref = stream.clone();
        commit.stream_position = position as u64;
        commit.previous_commit_ref = rows.last().map(|row| row.commit.commit_id.clone());
        commit.event_ref = event.event_id.clone();
        commit.committed_at = fixture_time(54 + position);
        commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
        rows.push(arkret_sdk::CommittedEventFullView {
            commit: station.seal_commit(commit),
            event,
        });
    }
    PrivateFixture {
        project: source_realm,
        sidecar: sidecar_id,
        rows,
        key: key.clone(),
    }
}

#[test]
fn sidecar_creation_pins_its_own_backup_strategy() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    {
        let fixture = fixture_at_host(30, 42, &key);
        let creation = &fixture.rows[0].event;
        let (strategy, reference) =
            crate::mls::content_roots::sidecar_creation_strategy(&fixture.sidecar, creation)
                .unwrap();
        assert_eq!(
            strategy,
            arkret_sdk::EncryptionBackupStrategy::EpochContentRoots
        );
        assert_eq!(reference, fixture.sidecar.event_id());
        assert!(
            crate::mls::content_roots::sidecar_creation_strategy(&fixture.project, creation)
                .is_err()
        );
    }
}

fn local_store(path: &std::path::Path) -> Arc<Mutex<crate::state::LocalStateStore>> {
    let anchor = crate::test_support::committed_event::endpoint_anchor();
    let account = crate::test_support::AccountFixture::new(anchor.resolution.did.as_str())
        .station(anchor.account.station_id.as_str())
        .device(anchor.device_id.as_str())
        .build();
    let mut store = crate::state::LocalStateStore::with_path(path);
    store.switch_active_account(&account).unwrap();
    Arc::new(Mutex::new(store))
}

#[tokio::test]
async fn private_fold_requires_the_founding_discussion() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    {
        let fixture = fixture_at_host(44, 45, &key);
        let controller = fixture.rows[0].event.actor_id.as_account_id().unwrap();
        let (client, _, server) = http_for_account_observed(
            fixture.reads(None, 2, false),
            controller.clone(),
            None,
            None,
        );
        let directory = tempfile::tempdir().unwrap();
        let store = local_store(&directory.path().join("private-founding.json"));
        fixture.read(&client, &store).await.unwrap();
        server.join().unwrap();
        let mut store = store.lock().unwrap();
        let rebuild = |store: &crate::state::LocalStateStore| {
            crate::sidecar_fold::rebuild(store, controller, fixture.project.as_str())
        };
        assert!(rebuild(&store).unwrap().is_empty());

        // Keep all three accepted rows. The signed cut at zero cannot borrow
        // the discussion from the retained suffix to complete the founding unit.
        let mut state = store.load();
        state
            .verified_sidecar_current
            .insert(fixture.sidecar.to_string(), fixture.snapshot(0).into());
        store.save(state);
        let (_, histories) = store
            .verified_sidecar_inputs(fixture.sidecar.as_str())
            .unwrap();
        assert_eq!(histories[fixture.sidecar.as_str()].len(), 1);
        let error = rebuild(&store).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("missing its founding discussion"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn complete_local_private_cut_discovers_tail_without_project_or_account_frames() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    let f = fixture(30, &key);
    let mut bodies = f.reads(None, 2, false);
    // The first autonomous read sees no change. Only the timer can drive
    // another read after that, since the local cut is already complete.
    bodies.push(crate::test_support::committed_event::snapshot_response(
        &f.snapshot(2),
    ));
    bodies.extend(f.reads(Some(2), 3, false));
    let owner = f.rows[0].event.actor_id.as_account_id().unwrap().clone();
    let (client, _, server) = http_for_account_observed(bodies, owner, None, None);
    let directory = tempfile::tempdir().unwrap();
    let store = local_store(&directory.path().join("private-no-hints.json"));
    f.read(&client, &store).await.unwrap();
    assert!(
        !store
            .lock()
            .unwrap()
            .has_pending_sidecar_history(f.sidecar.as_str())
    );

    // The server accepts only the bound private head and its exact tail reads.
    let projector = test_projector(store.clone(), &f.project);
    let active = || projector.realm_live_epoch.get() == 0;
    tokio::time::timeout(
        Duration::from_secs(10),
        follow_private(
            &f.project,
            &projector,
            &active,
            Duration::from_millis(5),
            |_| std::future::ready(Ok(client.http_client().unwrap())),
        ),
    )
    .await
    .unwrap();
    server.join().unwrap();
    assert_eq!(projector.realm_live_epoch.get(), 1);
    let expected = &f.rows[3].commit;
    assert_eq!(
        f.replica(&store)
            .head(&expected.stream_ref)
            .unwrap()
            .commit_id,
        expected.commit_id
    );
}

#[tokio::test]
async fn unchanged_private_poll_repairs_only_a_live_prefix_at_the_durable_head() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    let f = fixture(30, &key);
    let owner = f.rows[0].event.actor_id.as_account_id().unwrap().clone();
    let mut bodies = f.reads(None, 3, false);
    // All subsequent requests must be bound head reads, never tail scans.
    let snapshot = f.snapshot(3);
    bodies
        .extend((0..5).map(|_| crate::test_support::committed_event::snapshot_response(&snapshot)));
    let mut truncated = snapshot;
    truncated.retention_and_history_floor.stream_floors[0].oldest_position = 1;
    seal_current_snapshot(&mut truncated);
    bodies.push(crate::test_support::committed_event::snapshot_response(
        &truncated,
    ));
    let (client, _, server) = http_for_account_observed(bodies, owner.clone(), None, None);
    let directory = tempfile::tempdir().unwrap();
    let store = local_store(&directory.path().join("private-late-subscription.json"));
    f.read(&client, &store).await.unwrap();
    let durable = || {
        store
            .lock()
            .unwrap()
            .conformance_account_checkpoint_token()
            .unwrap()
    };
    let checkpoint = durable();
    let id = f.sidecar.as_str();
    let position = || store.lock().unwrap().live_sidecar_position(id);
    let prefix = &f.rows[2].commit;
    let publish = |commit, subscription: &Arc<()>| {
        store.lock().unwrap().publish_private_stream(
            id,
            commit,
            prefix.stream_position + 1,
            &owner,
            subscription,
        );
    };

    assert!(!f.read(&client, &store).await.unwrap());
    assert_eq!(position(), None);
    publish(prefix.commit_id.clone(), &Arc::new(()));
    assert!(!f.read(&client, &store).await.unwrap());
    assert_eq!(position(), None);
    let subscription = Arc::new(());
    publish(
        arkret_sdk::StreamCommitId::from_digest([99; 32]),
        &subscription,
    );
    assert!(!f.read(&client, &store).await.unwrap());
    assert_eq!(position(), None);

    // A delayed Account publication follows the independent private read.
    publish(prefix.commit_id.clone(), &subscription);
    assert_eq!(position(), None);
    assert!(f.read(&client, &store).await.unwrap());
    assert_eq!(position(), Some(f.rows[3].commit.stream_position + 1));
    assert!(!f.read(&client, &store).await.unwrap());
    assert_eq!(durable(), checkpoint);

    publish(prefix.commit_id.clone(), &subscription);
    assert!(f.read(&client, &store).await.is_err());
    assert_eq!(position(), None);
    server.join().unwrap();
}

#[tokio::test]
async fn ten_legal_sidecars_only_the_changed_stream_reads_one_tail_row() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    // One Sidecar per controller/Realm, retaining independent Realm cuts.
    let fixtures = (30..40).map(|seed| fixture(seed, &key)).collect::<Vec<_>>();
    let mut bodies = fixtures
        .iter()
        .flat_map(|fixture| fixture.reads(None, 2, false))
        .collect::<Vec<_>>();
    bodies.extend(fixtures[0].reads(Some(2), 3, false));
    bodies.extend(fixtures[1..].iter().map(|fixture| {
        crate::test_support::committed_event::snapshot_response(&fixture.snapshot(2))
    }));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let account = fixtures[0].rows[0]
        .event
        .actor_id
        .as_account_id()
        .unwrap()
        .clone();
    let (client, _, server) =
        http_for_account_observed(bodies, account, None, Some(observed.clone()));
    let directory = tempfile::tempdir().unwrap();
    let store = local_store(&directory.path().join("ten-private.json"));
    for fixture in &fixtures {
        fixture.read(&client, &store).await.unwrap();
    }
    let before = observed.lock().unwrap().len();
    for (index, fixture) in fixtures.iter().enumerate() {
        fixture.read(&client, &store).await.unwrap();
        let expected = &fixture.rows[if index == 0 { 3 } else { 2 }].commit;
        assert_eq!(
            fixture
                .replica(&store)
                .head(&expected.stream_ref)
                .unwrap()
                .commit_id,
            expected.commit_id
        );
        assert_eq!(
            store
                .lock()
                .unwrap()
                .verified_commit_stream_cursor(&expected.stream_ref)
                .unwrap()
                .unwrap()
                .commit_id,
            expected.commit_id
        );
    }
    server.join().unwrap();
    let requests = observed.lock().unwrap();
    let followup = &requests[before..];
    assert_eq!(
        followup
            .iter()
            .filter(|request| request
                .starts_with("post /_arkret/self/realm-state-snapshots/head/resolve "))
            .count(),
        10
    );
    assert_eq!(
        followup
            .iter()
            .filter(|request| request.contains("/streams/scan"))
            .count(),
        1
    );
    assert_eq!(
        followup
            .iter()
            .filter(|request| request.contains("/signer-keys/resolve"))
            .count(),
        2
    );
}

// One controller may attach one private Sidecar to each distinct source Realm
// through independently signed Sidecar streams.
#[tokio::test]
async fn one_account_refreshes_busy_sixty_fifth_and_new_private_streams() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    let fixtures: Vec<_> = (0..65)
        .map(|source| fixture_at_host(61, source, &key))
        .collect();
    let account = fixtures[0].rows[0]
        .event
        .actor_id
        .as_account_id()
        .unwrap()
        .clone();
    let mut bodies: Vec<_> = fixtures[..64]
        .iter()
        .flat_map(|f| f.reads(None, 2, false))
        .collect();
    for (i, f) in fixtures.iter().enumerate() {
        match i {
            0 | 63 => bodies.extend(f.reads(Some(2), 3, false)),
            64 => bodies.extend(f.reads(None, 2, false)),
            _ => bodies.push(crate::test_support::committed_event::snapshot_response(
                &f.snapshot(2),
            )),
        }
    }
    let observed = Arc::new(Mutex::new(Vec::new()));
    let (client, _, server) =
        http_for_account_observed(bodies, account, None, Some(observed.clone()));
    let directory = tempfile::tempdir().unwrap();
    let store = local_store(&directory.path().join("private-streams.json"));
    for f in &fixtures[..64] {
        f.read(&client, &store).await.unwrap();
    }
    let before = observed.lock().unwrap().len();
    for (index, f) in fixtures.iter().enumerate() {
        f.read(&client, &store).await.unwrap();
        let expected = &f.rows[if matches!(index, 0 | 63) { 3 } else { 2 }].commit;
        let replica = f.replica(&store);
        let head = replica.head(&expected.stream_ref).unwrap();
        assert_eq!(head.commit_id, expected.commit_id);
        assert_eq!(
            store
                .lock()
                .unwrap()
                .verified_commit_stream_cursor(&head.stream_ref)
                .unwrap()
                .as_ref(),
            Some(head)
        );
    }
    server.join().unwrap();
    let requests = observed.lock().unwrap();
    let followup = &requests[before..];
    assert_eq!(
        followup
            .iter()
            .filter(|r| r.starts_with("post /_arkret/self/realm-state-snapshots/head/resolve "))
            .count(),
        65
    );
    assert_eq!(
        followup
            .iter()
            .filter(|r| r.contains("/streams/scan"))
            .count(),
        3
    );
}

#[tokio::test]
async fn cold_private_recovery_reaccepts_originals_instead_of_reusing_persistent_coordinates() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    let fixture = fixture(41, &key);
    let mut bodies = fixture.reads(None, 2, false);
    bodies.extend(fixture.reads(None, 2, false));
    let account = fixture.rows[0]
        .event
        .actor_id
        .as_account_id()
        .unwrap()
        .clone();
    let (client, source, server) = http_for_account_observed(bodies, account, None, None);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cold-private.json");
    let store = local_store(&path);
    fixture.read(&client, &store).await.unwrap();
    let old = fixture.replica(&store);
    let prior = source.0.lock().unwrap().clone();
    *source.0.lock().unwrap() =
        arkret_sdk::http_client::own_station_results::OwnStationSessionSnapshot::new(
            prior.binding().clone(),
            prior.account_id().clone(),
            prior.binding().service_id.clone(),
            prior.grant_ref().clone(),
            prior.epoch() + 1,
            "test-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
    let raw = arkret_sdk::http_client::ClientBuilder::new(
        url::Url::parse(&prior.binding().base_url).unwrap(),
    )
    .allow_insecure_localhost()
    .auth(arkret_sdk::http_client::Auth::Bearer("test-grant".into()))
    .build()
    .unwrap();
    let client = OwnStationStateClient::new(raw, prior.binding().clone(), source).unwrap();
    assert!(
        old.complete_sidecar_head(&client, &fixture.rows[0].commit.stream_ref)
            .is_err()
    );
    *store.lock().unwrap() = Arc::try_unwrap(local_store(&path))
        .ok()
        .unwrap()
        .into_inner()
        .unwrap();
    fixture.read(&client, &store).await.unwrap();
    let cold = fixture.replica(&store);
    server.join().unwrap();
    assert!(
        cold.complete_sidecar_head(&client, &fixture.rows[0].commit.stream_ref)
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn private_tail_failure_never_advances_the_durable_cut_and_retries_independently() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    for refusal in [
        "withheld",
        "flush",
        "floor",
        "floor_flush",
        "fork",
        "superseded",
    ] {
        let fixture = fixture(42, &key);
        let mut bodies = fixture.reads(None, 2, false);
        let mut rejected = fixture.snapshot(3);
        if refusal.starts_with("floor") {
            rejected.retention_and_history_floor.stream_floors[0].oldest_position = 1;
        }
        if refusal == "fork" {
            rejected = fixture.snapshot(2);
            let wrong = arkret_sdk::StreamCommitId::from_digest([99; 32]);
            rejected.visible_stream_heads[0].commit_id = wrong.clone();
            let arkret_sdk::CurrentState::Value { revision, .. } =
                rejected.current_state_entries.last_mut().unwrap();
            revision.commit_id = wrong;
        }
        seal_current_snapshot(&mut rejected);
        if refusal == "superseded" {
            bodies.push(crate::test_support::committed_event::snapshot_response(
                &fixture.snapshot(4),
            ));
        }
        bodies.push(crate::test_support::committed_event::snapshot_response(
            &rejected,
        ));
        if !matches!(refusal, "floor" | "floor_flush" | "fork") {
            bodies.push(fixture.scan(Some(2), 3, refusal == "withheld"));
            if refusal != "withheld" {
                bodies.push(serde_json::json!({"__signer_key":key}));
            }
            bodies.push(serde_json::json!({"__event_get":fixture.rows[0]}));
            bodies.push(serde_json::json!({"__signer_key":key}));
        }
        if !matches!(refusal, "superseded" | "floor" | "floor_flush") {
            bodies.extend(fixture.reads(Some(2), 3, false));
        }
        let account = fixture.rows[0]
            .event
            .actor_id
            .as_account_id()
            .unwrap()
            .clone();
        let (client, _, server) = http_for_account_observed(bodies, account, None, None);
        let directory = tempfile::tempdir().unwrap();
        let store = local_store(&directory.path().join("failed-private.json"));
        fixture.read(&client, &store).await.unwrap();
        let replica = fixture.replica(&store);
        let generation = store.lock().unwrap().current_generation();
        let durable = store
            .lock()
            .unwrap()
            .conformance_account_checkpoint_token()
            .unwrap();
        if matches!(refusal, "flush" | "floor_flush") {
            store
                .lock()
                .unwrap()
                .conformance_fail_account_commit(true)
                .unwrap();
        }
        if refusal == "superseded" {
            let newer = client
                .snapshot_head(&fixture.rows[0].commit.stream_ref)
                .await
                .unwrap();
            store
                .lock()
                .unwrap()
                .install_own_station_sidecar_current(&newer)
                .unwrap();
        }
        assert!(fixture.read(&client, &store).await.is_err(), "{refusal}");
        let head = &fixture.rows[2].commit;
        assert_eq!(
            replica.head(&head.stream_ref).unwrap().commit_id,
            head.commit_id,
            "{refusal}"
        );
        assert_eq!(
            store
                .lock()
                .unwrap()
                .verified_commit_stream_cursor(&head.stream_ref)
                .unwrap()
                .unwrap()
                .commit_id,
            head.commit_id,
            "{refusal}"
        );
        assert_eq!(
            store.lock().unwrap().current_generation(),
            generation,
            "{refusal}"
        );
        if refusal.starts_with("floor") {
            assert!(
                store
                    .lock()
                    .unwrap()
                    .verified_sidecar_inputs(fixture.sidecar.as_str())
                    .is_err(),
                "a newly unreadable floor must withdraw the old private view: {refusal}"
            );
        } else {
            assert_eq!(
                store
                    .lock()
                    .unwrap()
                    .conformance_account_checkpoint_token()
                    .unwrap(),
                durable,
                "{refusal}"
            );
        }
        if matches!(refusal, "flush" | "floor_flush") {
            store
                .lock()
                .unwrap()
                .conformance_fail_account_commit(false)
                .unwrap();
        }
        if !matches!(refusal, "superseded" | "floor" | "floor_flush") {
            fixture.read(&client, &store).await.unwrap();
            assert_eq!(
                fixture
                    .replica(&store)
                    .head(&head.stream_ref)
                    .unwrap()
                    .stream_position,
                3
            );
        }
        server.join().unwrap();
    }
}

pub(in crate::realm_events_engine) async fn verified_prefix() -> (
    Vec<arkret_sdk::CommittedEventFullView>,
    arkret_sdk::RealmStateSnapshot,
    arkret_sdk::RealmStateSnapshot,
    arkret_sdk::RealmStateSnapshot,
    OwnStationScanPage,
    OwnStationScanPage,
    arkret_wire::MlsGroupValue,
    OwnStationStateClient,
) {
    let (_, _, key) = content_burst_fixture();
    let f = fixture(70, &key);
    let native = &f.rows[..4];
    let scope = native[1].event.scope_ref.clone();
    let stream = native[0].commit.stream_ref.clone();
    let mls_current = arkret_wire::MlsGroupValue {
        effective_scope: scope.clone(),
        genesis_event_ref: native[0].event.event_id.clone(),
        cipher_suite: arkret_sdk::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_mls_commit_event_ref: native[0].event.event_id.clone(),
        epoch: 1,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: arkret_sdk::BlobRef::from_sha256([0x33; 32]),
    };

    let make_cut = |index| {
        let mut cut = f.snapshot(index);
        cut.current_state_entries
            .push(arkret_sdk::CurrentState::Value {
                selector: arkret_sdk::CurrentSelector::MlsGroup {
                    scope_ref: scope.clone(),
                },
                revision: arkret_sdk::CurrentRevision {
                    commit_id: native[0].commit.commit_id.clone(),
                    stream_position: 0,
                },
                value: serde_json::to_value(&mls_current).unwrap(),
            });
        seal_current_snapshot(&mut cut);
        cut
    };
    let (first, next, missing) = (make_cut(2), make_cut(3), make_cut(4));
    let mut bodies = f.reads(None, 2, false);
    bodies[0] = crate::test_support::committed_event::snapshot_response(&first);
    let mut after = f.reads(Some(2), 3, false);
    after[0] = crate::test_support::committed_event::snapshot_response(&next);
    bodies.extend(after);
    let (client, _, server) = http_for_account_observed(
        bodies,
        native[0].event.actor_id.as_account_id().unwrap().clone(),
        None,
        None,
    );
    let snapshot = client.snapshot_head(&stream).await.unwrap();
    let StreamRef::Realm {
        realm_id: sidecar_id,
    } = &stream
    else {
        unreachable!()
    };
    let (replica, mut pages) = OwnStationReplica::for_sidecar(sidecar_id.clone())
        .replay_sidecar_history(&client, &snapshot, &stream, false)
        .await
        .unwrap();
    let snapshot = client.snapshot_head(&stream).await.unwrap();
    let (_, mut tail) = replica
        .replay_sidecar_history(&client, &snapshot, &stream, true)
        .await
        .unwrap();
    server.join().unwrap();
    (
        native.to_vec(),
        first,
        next,
        missing,
        pages.pop().unwrap(),
        tail.pop().unwrap(),
        mls_current,
        client,
    )
}

pub(crate) fn private_cut(
    end: usize,
) -> (
    arkret_sdk::RealmStateSnapshot,
    Vec<arkret_sdk::CommittedEventView>,
) {
    let (_, _, key) = content_burst_fixture();
    let f = fixture(42, &key);
    (
        f.snapshot(end),
        f.rows
            .into_iter()
            .take(end + 1)
            .map(arkret_sdk::CommittedEventView::Full)
            .collect(),
    )
}

#[test]
fn private_view_requires_mls_context() {
    let _scope = DeviceSeedScopeTestGuard::replace(None);
    let (_, _, key) = content_burst_fixture();
    let f = fixture_at_host(44, 45, &key);
    let snapshot = f.snapshot(2);
    let (_, value) = snapshot.sidecar_history_definition().unwrap();
    let missing = serde_json::json!({"sidecar":value,"access_readiness":"ready","effective_endpoints":[],"main_strand_id":arkret_sdk::StrandId::from_event_id(&f.rows[1].event.event_id)});
    assert!(serde_json::from_value::<arkret_sdk::SidecarView>(missing).is_err());
}
