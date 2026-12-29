use super::*;

const REALM: &str = "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6";
const BOARD: &str = "ak:space:AS3C70xWY61C92FHN-fwh70BB5DHc-kVXN2_nFVHXamA";
const LIST_A: &str = "ak:space:AXDc1EwPcJZuThaCiR4FHq4V7rQ4I9QBR1YmEVB4xroH";
const LIST_B: &str = "ak:space:AVcONsY9NXkyxnm3-GILG2GEKqeoyPiGmxPiVikKKl1t";
const STRAND: &str = "ak:strand:AhEY3TQwXzS3vBpmyeK7Ki84MdgP5oV7KbS2ZGWOzK6y";

/// `ak.space.create` is `id_source: event_derived`: the payload carries no
/// `object.id`, and the Space is `retype(event_id)`. The fixture therefore
/// names the Space by retyping `id` into the envelope's `event_id`, exactly
/// as an authored create does.
fn space_create_event(
    id: &str,
    kind: &str,
    title: &str,
    parent: Option<&str>,
) -> arkret_sdk::Event {
    let mut object = arkret_sdk::Space::create_object(
        sdk_realm_id(),
        kind,
        title,
        arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            sdk_actor_id(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )),
    );
    if let Some(parent) = parent {
        object.parent_space_id = Some(arkret_sdk::SpaceId::new(parent).unwrap());
    }
    sdk_event(
        &event_id_naming(id, "ak:space:"),
        arkret_sdk::EventKind::SpaceCreate.as_str(),
        1,
        "2026-06-28T00:00:00.000Z",
        serde_json::to_value(arkret_sdk::SpaceCreatePayload::new(object)).unwrap(),
    )
}

/// The `event_id` a create must carry for the receiver to derive `object_id`.
fn event_id_naming(object_id: &str, kind_prefix: &str) -> String {
    format!(
        "ak:event:{}",
        object_id
            .strip_prefix(kind_prefix)
            .expect("fixture object id carries its kind prefix")
    )
}

fn strand_create_event(id: &str, actor: &str, title: &str, created_at: &str) -> arkret_sdk::Event {
    let mut object = arkret_sdk::StrandCreateObject::new(
        sdk_realm_id(),
        crate::mls_api_helpers::local_account_actor_id(actor).unwrap(),
    )
    .with_metadata_title(title)
    .with_metadata_field("strand_kind", json!("card"));
    object.created_at = created_at.parse().unwrap();
    sdk_event(
        &event_id_naming(id, "ak:strand:"),
        arkret_sdk::EventKind::StrandCreate.as_str(),
        2,
        created_at,
        serde_json::to_value(crate::operation::ak_ops::strand_create_payload(object).unwrap())
            .unwrap(),
    )
}

fn strand_create_and_place_events(
    id: &str,
    actor: &str,
    title: &str,
    board: &str,
    list: &str,
    rank: &str,
    created_at: &str,
) -> Vec<arkret_sdk::Event> {
    let mut event = strand_create_event(id, actor, title, created_at);
    event.payload.insert(
        "initial_placement".into(),
        json!({
            "board_space_id":board,"target_space_id":list,"rank":rank
        }),
    );
    vec![event]
}

fn strand_move_event(
    id: &str,
    board: &str,
    target_list: &str,
    rank: &str,
    created_at: &str,
) -> arkret_sdk::Event {
    let mut event = sdk_event(
        &event_id_naming(id, "ak:strand:"),
        arkret_sdk::EventKind::StrandMove.as_str(),
        3,
        created_at,
        json!({
            "board_space_id": board,
            "strand_id": id,
            "target_space_id": target_list,
            "rank": rank,
        }),
    );
    event.event_id = event
        .derive_event_id_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
        .unwrap();
    event
}

fn strand_archive_event(id: &str) -> arkret_sdk::Event {
    let mut event = sdk_event(
        &event_id_naming(id, "ak:strand:"),
        arkret_sdk::EventKind::StrandArchive.as_str(),
        4,
        "2026-06-28T02:00:00.000Z",
        json!({
            "strand_id": id,
            "expected_commit_id": arkret_wire::StreamCommitId::from_digest([3; 32]),
        }),
    );
    event.event_id = event
        .derive_event_id_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
        .unwrap();
    event
}

fn card_titles(columns: &[KanbanColumn]) -> Vec<(String, Vec<String>)> {
    columns
        .iter()
        .map(|column| {
            (
                column.title.clone(),
                column.cards.iter().map(|card| card.title.clone()).collect(),
            )
        })
        .collect()
}

fn sdk_realm_id() -> arkret_sdk::RealmId {
    crate::test_support::realm_id(REALM)
}

fn sdk_actor_id() -> arkret_sdk::DidCoreId {
    arkret_sdk::DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap()
}

fn sdk_event(
    event_id: &str,
    kind: &str,
    _fixture_index: u64,
    created_at: &str,
    payload: Value,
) -> arkret_sdk::Event {
    let mut event = arkret_wire::test_support::raw_event(
        kind,
        arkret_sdk::ScopeRef::Realm {
            realm_id: sdk_realm_id(),
        },
        sdk_actor_id(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        payload,
    )
    .unwrap();
    event.event_id = arkret_sdk::EventId::new(event_id).unwrap();
    event.created_at = created_at.parse().unwrap();
    event
}

#[test]
fn current_space_baseline_restores_prejoin_board_title_and_accepts_later_updates() {
    let projected = vec![
        crate::state::projection_views::SpaceContainerProjectionView {
            space_id: BOARD.to_owned(),
            realm_id: REALM.to_owned(),
            kind: "board".to_owned(),
            title: "Release board".to_owned(),
            state: arkret_sdk::SpaceState::Active,
            rank: None,
            parent_space_id: None,
        },
        crate::state::projection_views::SpaceContainerProjectionView {
            space_id: LIST_A.to_owned(),
            realm_id: REALM.to_owned(),
            kind: "list".to_owned(),
            title: "Todo".to_owned(),
            state: arkret_sdk::SpaceState::Active,
            rank: Some("U".to_owned()),
            parent_space_id: Some(BOARD.to_owned()),
        },
    ];
    let ops = vec![local_op(
        "op-board-rename-after-join",
        "2026-06-28T04:00:00.000Z",
        json!({
            "kind": "ak.space.update",
            "body": {
                "space_id": BOARD,
                "expected_commit_id": arkret_sdk::StreamCommitId::from_digest([1; 32]),
                "patch": {
                    "title": {"$op": "set", "value": "Release board 2"}
                }
            }
        }),
    )];

    let containers = space_container_views_from_projection_and_ops(&projected, &ops, REALM, &[]);
    let options = board_space_options_from_projection(&containers);
    assert_eq!(options.len(), 1);
    assert_eq!(options[0].id.as_str(), BOARD);
    assert_eq!(options[0].title, "Release board 2");

    let projected_strands = vec![
        serde_json::from_value(json!({
            "strand_id": STRAND,
            "realm_id": REALM,
            "title": "Pre-join current card",
            "board_space_id": BOARD,
            "list_space_id": LIST_A,
            "rank": "U",
            "state": "active"
        }))
        .unwrap(),
    ];
    let (columns, _, selected) =
        project_board_with_projection(&ops, &projected, &projected_strands, BOARD, REALM, None);
    assert_eq!(selected.as_deref(), Some(BOARD));
    assert_eq!(columns.len(), 1);
    assert_eq!(columns[0].title, "Todo");
    assert_eq!(columns[0].cards.len(), 1);
    assert_eq!(columns[0].cards[0].title, "Pre-join current card");
}

/// The decisive cross-member test: two different members each create a card
/// in the same list; the event-sourced projection MUST show BOTH, regardless
/// of which session observed which create. This is exactly the symptom the
/// old `list_strand_projections`-only card path failed (each member saw only
/// their own card).
#[test]
fn two_members_card_creates_both_project_into_the_shared_list() {
    let mut events = vec![
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        "ak:strand:AaDn_ypTG8vV4ToKfz6JtG2xnepF9QDlafPZCT-UYPyR",
        "ak:did_core:web:alice.example",
        "alice card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    events.extend(strand_create_and_place_events(
        "ak:strand:AfHHAbZEhEweHE9b7WfITgHFGzMsezbGka7mm16yesUQ",
        "ak:did_core:web:bob.example",
        "bob card",
        BOARD,
        LIST_A,
        "V",
        "2026-06-28T00:02:00.000Z",
    ));
    let ops = kanban_operations_from_events(&events);
    let (columns, options, board_id) = project_board(&ops, BOARD, REALM, None);

    assert_eq!(board_id.as_deref(), Some(BOARD));
    assert!(options.iter().any(|option| option.id.as_str() == BOARD));
    assert_eq!(columns.len(), 1, "one list column");
    let titles = card_titles(&columns);
    assert_eq!(titles[0].0, "Todos");
    assert_eq!(
        titles[0].1,
        vec!["alice card".to_owned(), "bob card".to_owned()],
        "BOTH members' cards must appear, ordered by rank"
    );
}

#[test]
fn strand_move_relocates_card_to_target_list() {
    let strand = "ak:strand:AbUSKDI2pz1ELsNdkqfrIZykyrA9jKL9yISLtXB_6qU5";
    let mut events = vec![
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
        space_create_event(LIST_B, "list", "Doing", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        strand,
        "ak:did_core:web:alice.example",
        "moving card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    events.push(strand_move_event(
        strand,
        BOARD,
        LIST_B,
        "U",
        "2026-06-28T01:00:00.000Z",
    ));
    let ops = kanban_operations_from_events(&events);
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);

    let todos = columns
        .iter()
        .find(|column| column.title == "Todos")
        .unwrap();
    let doing = columns
        .iter()
        .find(|column| column.title == "Doing")
        .unwrap();
    assert!(todos.cards.is_empty(), "card left the origin list");
    assert_eq!(doing.cards.len(), 1, "card moved into the target list");
    assert_eq!(doing.cards[0].title, "moving card");
}

#[test]
fn accepted_space_events_replay_rebalance_parent_and_tombstone() {
    let board = arkret_wire::SpaceId::new(BOARD).unwrap();
    let list = arkret_wire::SpaceId::new(LIST_A).unwrap();
    let a = arkret_wire::StrandId::new("ak:strand:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4")
        .unwrap();
    let b = arkret_wire::StrandId::new("ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7")
        .unwrap();
    let mut events = vec![
        space_create_event(BOARD, "board", "Board", None),
        space_create_event(LIST_A, "list", "One", Some(BOARD)),
        space_create_event(LIST_B, "list", "Two", Some(BOARD)),
    ];
    for id in [&a, &b] {
        events.extend(strand_create_and_place_events(
            id.as_str(),
            "ak:did_core:web:alice.example",
            "card",
            BOARD,
            LIST_A,
            "P",
            "2026-06-28T00:01:00.000Z",
        ));
    }
    let positions = vec![(a, "P".into()), (b, "P".into())];
    let rebalance =
        arkret_event_draft::prepare_rank_rebalance(board, list, positions.clone()).unwrap();
    let expected = arkret_event_draft::apply_rank_rebalance(&rebalance, positions).unwrap();
    for (i, kind, body) in [
        (4, "ak.space.rebalance_ranks", json!(rebalance)),
        (
            5,
            "ak.space.parent",
            json!({"space_id":LIST_B,"parent_space_id":null,"expected_parent_space_id":BOARD}),
        ),
        (
            6,
            "ak.space.tombstone",
            json!({
                "space_id": LIST_A,
                "expected_commit_id": arkret_sdk::StreamCommitId::from_digest([4; 32])
            }),
        ),
    ] {
        let id = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [i; 32]);
        events.push(sdk_event(
            id.as_str(),
            kind,
            u64::from(i),
            &format!("2026-06-28T00:0{i}:00.000Z"),
            body,
        ));
    }
    let ops = kanban_operations_from_events(&events);
    let strands = strand_views_from_ops(&ops);
    for (id, rank) in expected {
        let row = strands
            .iter()
            .find(|row| row.strand_id == id.as_str())
            .unwrap();
        assert_eq!(row.rank.as_ref(), Some(&rank));
    }
    let spaces = space_container_views_from_ops(&ops, REALM);
    assert_eq!(spaces.len(), 2);
    assert!(
        spaces
            .iter()
            .find(|row| row.space_id == LIST_B)
            .unwrap()
            .parent_space_id
            .is_none()
    );
}

#[test]
fn strand_archive_marks_card_archived_for_maintenance_drawer() {
    let strand = "ak:strand:AdVU7b0NwVjyucaE-ZRGksbrifDFqHbytR9znwTjsAwy";
    let mut events = vec![
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        strand,
        "ak:did_core:web:alice.example",
        "doomed card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    events.push(strand_archive_event(strand));
    let ops = kanban_operations_from_events(&events);
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    let todos = columns
        .iter()
        .find(|column| column.title == "Todos")
        .unwrap();
    assert_eq!(todos.cards.len(), 1);
    assert_eq!(todos.cards[0].lifecycle, StrandLifecycleState::Archived);
    assert!(
        todos
            .cards
            .iter()
            .all(|card| card.lifecycle != StrandLifecycleState::Active),
        "archived card remains available to the drawer but leaves active board rendering"
    );
}

#[test]
fn current_only_lifecycle_wins_over_history_and_preserves_pending_restore() {
    let strand_id = "ak:strand:AdVU7b0NwVjyucaE-ZRGksbrifDFqHbytR9znwTjsAwy";
    let mut events = vec![
        space_create_event(BOARD, "board", "Board", None),
        space_create_event(LIST_A, "list", "List", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        strand_id,
        "ak:did_core:web:alice.example",
        "Card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    let mut ops = kanban_operations_from_events(&events);
    let id = arkret_sdk::StrandId::new(strand_id).unwrap();
    let mut strand = arkret_sdk::Strand::new(
        id.clone(),
        arkret_sdk::RealmId::new(REALM).unwrap(),
        "Card",
        crate::test_support::account_actor("ak:did_core:web:alice.example"),
    );
    strand.state = Some(arkret_sdk::ObjectState::Archived);
    let entries = vec![arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::Strand { strand_id: id },
        revision: arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([9; 32]),
            stream_position: 9,
        },
        value: serde_json::to_value(strand).unwrap(),
    }];
    let (columns, ..) =
        project_board_with_projection_for_actor(&ops, &[], &[], BOARD, REALM, None, "", &entries);
    assert_eq!(
        columns[0].cards[0].lifecycle,
        StrandLifecycleState::Archived
    );
    ops.push(local_op(
        "pending-restore",
        "2026-06-28T03:00:00.000Z",
        json!({
            "kind": "ak.strand.restore",
            "write_state": "queued",
            "body": {
                "strand_id": strand_id,
                "expected_commit_id": arkret_wire::StreamCommitId::from_digest([9; 32]),
            }
        }),
    ));
    let (columns, ..) =
        project_board_with_projection_for_actor(&ops, &[], &[], BOARD, REALM, None, "", &entries);
    assert_eq!(columns[0].cards[0].lifecycle, StrandLifecycleState::Active);
}

#[test]
fn pending_archive_cannot_restore_from_the_active_revision_after_navigation() {
    use StrandLifecycleState::{Active, Archived};

    let strand_id = "ak:strand:AdVU7b0NwVjyucaE-ZRGksbrifDFqHbytR9znwTjsAwy";
    let mut events = vec![
        space_create_event(BOARD, "board", "Board", None),
        space_create_event(LIST_A, "list", "List", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        strand_id,
        "ak:did_core:web:alice.example",
        "Card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    let mut ops = kanban_operations_from_events(&events);
    let view = |state, position: u8| {
        let id = arkret_sdk::StrandId::new(strand_id).unwrap();
        let mut strand = arkret_sdk::Strand::new(
            id.clone(),
            sdk_realm_id(),
            "Card",
            crate::test_support::account_actor("ak:did_core:web:alice.example"),
        );
        strand.state = Some(state);
        let mut entries = vec![arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Strand { strand_id: id },
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_wire::StreamCommitId::from_digest([position; 32]),
                stream_position: u64::from(position),
            },
            value: serde_json::to_value(strand).unwrap(),
        }];
        crate::test_support::complete_realm_baseline(
            &mut entries,
            arkret_sdk::RealmPurpose::Collaboration,
        );
        crate::current_projection::RealmCurrentView::new(REALM, entries, true).unwrap()
    };
    let active = view(arkret_sdk::ObjectState::Active, 6);
    let archived = view(arkret_sdk::ObjectState::Archived, 8);
    let display = |view: &crate::current_projection::RealmCurrentView,
                   ops: &[RawOperationRecord]| {
        let (mut columns, ..) = project_board_with_projection_for_actor(
            ops,
            &[],
            &[],
            BOARD,
            REALM,
            None,
            "",
            &view.entries,
        );
        install_current_card_sources(&mut columns, &view.entries, &[], ops, None, "");
        columns[0].cards[0].clone()
    };
    let before = display(&active, &ops);
    let original = arkret_wire::StreamCommitId::from_digest([6; 32]);
    assert_eq!(
        strand_lifecycle_commit(&active, &before, Archived),
        Some(original.clone())
    );
    ops.push(local_op(
        "pending-archive",
        "2026-06-28T03:00:00.000Z",
        json!({"kind":"ak.strand.archive","write_state":"queued",
            "body":{"strand_id":strand_id,"expected_commit_id":original}}),
    ));
    let optimistic = display(&active, &ops);
    assert_eq!(optimistic.lifecycle, Archived);
    assert!(strand_lifecycle_commit(&active, &optimistic, Active).is_none());
    assert!(strand_lifecycle_commit(&archived, &optimistic, Active).is_none());
    let confirmed = display(&archived, &ops);
    assert_eq!(
        strand_lifecycle_commit(&archived, &confirmed, Active),
        Some(arkret_wire::StreamCommitId::from_digest([8; 32]))
    );
    let changed = view(arkret_sdk::ObjectState::Archived, 9);
    assert!(strand_lifecycle_commit(&changed, &confirmed, Active).is_none());
    let mut partial = archived.clone();
    partial.complete_cut = false;
    assert!(strand_lifecycle_commit(&partial, &confirmed, Active).is_none());
    let mut ambiguous = archived.clone();
    ambiguous.entries.extend(archived.entries.clone());
    assert!(strand_lifecycle_commit(&ambiguous, &confirmed, Active).is_none());
}

/// Build a locally-appended optimistic op record directly (the shape
/// `submit_kanban_*` / `submit_kanban_operation_event` write into
/// `raw_operations`), so the tests prove `project_board` folds the
/// OPTIMISTIC op shape — not just the canonical backfilled envelope.
fn local_op(operation_id: &str, received_at: &str, payload: Value) -> RawOperationRecord {
    RawOperationRecord {
        operation_id: operation_id.to_owned(),
        realm_id: Some(REALM.to_owned()),
        received_at: received_at.parse::<arkret_canonical::Timestamp>().unwrap(),
        payload,
    }
}

/// The queued `ak.strand.create` row `submit_kanban_card_create` writes.
fn queued_card_create_op(
    operation_id: &str,
    received_at: &str,
    list_space_id: &str,
    title: &str,
    rank: &str,
) -> RawOperationRecord {
    local_op(
        operation_id,
        received_at,
        json!({
            "kind": "ak.strand.create",
            "operation_id": operation_id,
            "actor_id": "ak:did_core:web:alice.example",
            "created_at": received_at,
            "cell": format!("{BOARD}#{operation_id}"),
            "effect": {
                "board_space_id": BOARD,
                "list_space_id": list_space_id,
                "title": title,
                "rank": rank,
                "strand_kind": "card",
                "strand_id": operation_id,
            },
            "wire_kind": "ak.strand.create",
            "body": {
                "initial_placement":{"board_space_id":BOARD,"target_space_id":list_space_id,"rank":rank},
                "object": {
                    "realm_id": REALM,
                    "created_by": "ak:did_core:web:alice.example",
                    "metadata": {
                        "title": title,
                        "fields": { "strand_kind": "card" }
                    }
                }
            },
            "local_target_ref": operation_id,
            "write_state": "queued",
        }),
    )
}

#[test]
fn local_optimistic_card_create_op_projects_into_its_list() {
    let ops = [
        kanban_operations_from_events(&[
            space_create_event(BOARD, "board", "Board1", None),
            space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
            space_create_event(LIST_B, "list", "Doing", Some(BOARD)),
        ]),
        vec![queued_card_create_op(
            "op-create-1",
            "2026-06-28T00:05:00.000Z",
            LIST_A,
            "queued card",
            "U",
        )],
    ]
    .concat();
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    let todos = columns
        .iter()
        .find(|column| column.title == "Todos")
        .unwrap();
    let doing = columns
        .iter()
        .find(|column| column.title == "Doing")
        .unwrap();
    assert_eq!(
        todos.cards.len(),
        1,
        "optimistic create lands in the dropped-on list while the creation is pending"
    );
    assert_eq!(todos.cards[0].title, "queued card");
    assert_eq!(todos.cards[0].id, "op-create-1");
    assert!(
        doing.cards.is_empty(),
        "the optimistic card belongs to exactly one column"
    );
}

#[test]
fn strand_creation_projects_its_initial_position() {
    let strand = "ak:strand:AZ4uMkJmy1EmXWTZbtWEDsSNwt-63nCC5vNVKUCLdG9U";
    let mut events = vec![
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        strand,
        "ak:did_core:web:alice.example",
        "placed card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    let ops = kanban_operations_from_events(&events);
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    let todos = columns
        .iter()
        .find(|column| column.title == "Todos")
        .unwrap();
    assert_eq!(todos.cards.len(), 1);
    assert_eq!(todos.cards[0].title, "placed card");
}

#[test]
fn accepted_create_draft_handle_hint_aliases_selection_and_children() {
    let draft_board = "ak:space:AaDn_ypTG8vV4ToKfz6JtG2xnepF9QDlafPZCT-UYPyR";
    let board_create = space_create_event(BOARD, "board", "Board1", None);
    let list_create = space_create_event(LIST_A, "list", "Todos", Some(draft_board));

    let mut ops = kanban_operations_from_events(&[board_create, list_create]);
    ops[0]
        .payload
        .as_object_mut()
        .unwrap()
        .insert("local_target_ref".to_owned(), json!(draft_board));
    let (columns, options, board_id) = project_board(&ops, draft_board, REALM, None);

    assert_eq!(
        board_id.as_deref(),
        Some(BOARD),
        "the draft handle resolves to the accepted Board id"
    );
    assert_eq!(
        options.len(),
        1,
        "no phantom fallback board is minted for the draft parent"
    );
    assert_eq!(options[0].id.as_str(), BOARD);
    assert_eq!(options[0].title, "Board1", "the Board keeps its title");
    assert_eq!(columns.len(), 1, "the draft-parented list attaches");
    assert_eq!(columns[0].title, "Todos");
}

/// The unsigned draft-handle hint is producer-controlled. A hint that
/// claims ANOTHER accepted object's id must never alias that object away.
#[test]
fn draft_handle_hint_cannot_alias_an_accepted_object_away() {
    let second_board = space_create_event(LIST_B, "board", "Board2", None);
    let mut ops = kanban_operations_from_events(&[
        space_create_event(BOARD, "board", "Board1", None),
        second_board,
    ]);
    ops[1]
        .payload
        .as_object_mut()
        .unwrap()
        .insert("local_target_ref".to_owned(), json!(BOARD));
    let aliases = event_derived_target_aliases(&ops);
    assert!(
        !aliases.contains_key(BOARD),
        "an accepted Board id must not be redirected by an unsigned hint"
    );
    let (_, options, board_id) = project_board(&ops, BOARD, REALM, None);
    assert_eq!(board_id.as_deref(), Some(BOARD));
    assert!(options.iter().any(|option| option.title == "Board1"));
    assert!(options.iter().any(|option| option.title == "Board2"));
}

#[test]
fn accepted_create_identity_migration_dedupes_list_and_card_backfill() {
    let temporary_list = LIST_A;
    let canonical_list = LIST_B;
    let temporary_card = "ak:strand:AaDn_ypTG8vV4ToKfz6JtG2xnepF9QDlafPZCT-UYPyR";
    let canonical_card = "ak:strand:AfHHAbZEhEweHE9b7WfITgHFGzMsezbGka7mm16yesUQ";
    let list_operation_alias = "01904100-0000-7000-8000-000000000091";
    let card_operation_alias = "01904100-0000-7000-8000-000000000092";
    let canonical_list_create = space_create_event(canonical_list, "list", "Todo", Some(BOARD));
    let canonical_card_create = strand_create_and_place_events(
        canonical_card,
        "ak:did_core:web:alice.example",
        "same card",
        BOARD,
        temporary_list,
        "U",
        "2026-06-28T00:02:00.000Z",
    )
    .remove(0);

    let mut ops = kanban_operations_from_events(&[
        space_create_event(BOARD, "board", "Board1", None),
        canonical_list_create,
        canonical_card_create,
    ]);
    ops[1].payload.as_object_mut().unwrap().insert(
        "local_operation_idempotency_alias".to_owned(),
        json!(list_operation_alias),
    );
    ops[2].payload.as_object_mut().unwrap().insert(
        "local_operation_idempotency_alias".to_owned(),
        json!(card_operation_alias),
    );
    ops.push(local_op(
        list_operation_alias,
        "2026-06-28T00:00:01.000Z",
        json!({
            "kind": "ak.space.create",
            "operation_id": list_operation_alias,
            "local_target_ref": temporary_list,
            "write_state": "queued",
            "body": {
                "object": {
                    "kind": "list",
                    "title": "Todo",
                    "realm_id": REALM,
                    "parent_space_id": BOARD,
                }
            },
        }),
    ));
    ops.push(local_op(
        card_operation_alias,
        "2026-06-28T00:01:01.000Z",
        json!({
            "kind": "ak.strand.create",
            "operation_id": card_operation_alias,
            "local_target_ref": temporary_card,
            "write_state": "queued",
            // Holder-local placement of the optimistic card, keyed by the
            // still-optimistic List handle: both sides of the alias have to
            // migrate, or the accepted card and its optimistic twin end up
            // in two different columns.
            "effect": {
                "board_space_id": BOARD,
                "list_space_id": temporary_list,
                "title": "same card",
                "rank": "U",
                "strand_kind": "card",
                "strand_id": temporary_card,
            },
            "body": {
                "object": {
                    "schema": "ak.schema.strand.v1",
                    "realm_id": REALM,
                    "metadata": {
                        "title": "same card",
                        "fields": { "strand_kind": "card" }
                    }
                }
            },
        }),
    ));

    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    assert_eq!(columns.len(), 1, "List alias and backfill are one List");
    assert_eq!(columns[0].id, canonical_list);
    assert_eq!(
        columns[0].cards.len(),
        1,
        "Card alias and backfill are one Card"
    );
    assert_eq!(columns[0].cards[0].id, canonical_card);
    assert_eq!(columns[0].cards[0].title, "same card");
}

#[test]
fn position_receipt_hands_off_at_its_own_board_and_strand_revision() {
    let strand = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [12; 32],
    ));
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: sdk_realm_id(),
    };
    let row = local_op(
        "move",
        "2026-06-28T00:06:00.000Z",
        json!({
            "kind": "ak.strand.move", "write_state": "effective",
            "body": {"strand_id": strand, "board_space_id": BOARD, "target_space_id": LIST_A, "rank": "U"},
            "card_display_commit": {"stream_ref": stream, "revision": {
                "stream_position": 7, "commit_id": arkret_sdk::StreamCommitId::from_digest([7;32])}}
        }),
    );
    let cell = |board: &str, position: u64| arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::StrandPosition {
            board_space_id: board.parse().unwrap(),
            strand_id: strand.clone(),
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: arkret_sdk::StreamCommitId::from_digest([position as u8; 32]),
            stream_position: position,
        },
        value: Value::Null,
    };
    assert!(position_ahead_of_current(&row, &[]));
    assert!(position_ahead_of_current(
        &row,
        &[cell(BOARD, 6), cell(LIST_A, 9)]
    ));
    for position in [7, 8] {
        assert!(!position_ahead_of_current(&row, &[cell(BOARD, position)]));
    }
}

/// The local position update (from `submit_strand_position_move`) carries
/// the canonical `strand_move_payload` in `body`; folding it relocates the
/// card without waiting for a server round-trip.
#[test]
fn local_optimistic_position_update_relocates_card() {
    let strand = "ak:strand:AehHUAw7pG3uDCWpiYTXKGpYyIQ9S_ZjiBFq0AkbTrVN";
    let mut events = vec![
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
        space_create_event(LIST_B, "list", "Doing", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        strand,
        "ak:did_core:web:alice.example",
        "moving card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    let mut ops = kanban_operations_from_events(&events);
    ops.push(local_op(
        "op-move-1",
        "2026-06-28T00:06:00.000Z",
        json!({
            "kind": "ak.strand.move",
            "move_id": "op-move-1",
            "board_space_id": BOARD,
            "strand_id": strand,
            "write_state": "submitted",
            "body": {
                "board_space_id": BOARD,
                "strand_id": strand,
                "target_space_id": LIST_B,
                "rank": "U",
            },
        }),
    ));
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    let todos = columns
        .iter()
        .find(|column| column.title == "Todos")
        .unwrap();
    let doing = columns
        .iter()
        .find(|column| column.title == "Doing")
        .unwrap();
    assert!(todos.cards.is_empty(), "card left the origin list");
    assert_eq!(
        doing.cards.len(),
        1,
        "optimistic move folds into the target list"
    );
}

/// Column reorder appends a `ak.space.update` patch op carrying the new
/// `rank`; folding it must re-sort the columns (both the canonical
/// `{$op:set}` patch form and the plain scalar shorthand).
#[test]
fn local_space_update_rank_reorders_columns() {
    for rank_entry in [json!({ "$op": "set", "value": "r001" }), json!("r001")] {
        let mut ops =
            kanban_operations_from_events(&[space_create_event(BOARD, "board", "Board1", None)]);
        // Two lists, A before B by rank.
        ops.extend(kanban_operations_from_events(&[
            space_create_event(LIST_A, "list", "First", Some(BOARD)),
            space_create_event(LIST_B, "list", "Second", Some(BOARD)),
        ]));
        // Give A rank r002 and B rank r003 via create-time rank patches so
        // the initial order is A, B; then bump B to r001 (front).
        ops.push(local_op(
            "op-rank-a",
            "2026-06-28T00:02:00.000Z",
            json!({
                "kind": "ak.space.update",
                "write_state": "queued",
                "body": {
                    "space_id": LIST_A,
                    "expected_commit_id": arkret_sdk::StreamCommitId::from_digest([2; 32]),
                    "patch": { "rank": { "$op": "set", "value": "r002" } }
                },
            }),
        ));
        ops.push(local_op(
            "op-rank-b",
            "2026-06-28T00:03:00.000Z",
            json!({
                "kind": "ak.space.update",
                "write_state": "queued",
                "body": {
                    "space_id": LIST_B,
                    "expected_commit_id": arkret_sdk::StreamCommitId::from_digest([3; 32]),
                    "patch": { "rank": rank_entry.clone() }
                },
            }),
        ));
        let (columns, ..) = project_board(&ops, BOARD, REALM, None);
        assert_eq!(columns.len(), 2);
        assert_eq!(
            columns[0].title, "Second",
            "B moved to the front by its new rank ({rank_entry})"
        );
        assert_eq!(columns[1].title, "First");
    }
}

/// List archive appends a `ak.space.archive` op; folding it flips the
/// column's lifecycle to Archived (kept in the projection for the Archived
/// section, not dropped).
#[test]
fn local_space_archive_marks_column_archived() {
    let mut ops = kanban_operations_from_events(&[
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
    ]);
    ops.push(local_op(
        "op-archive-1",
        "2026-06-28T00:04:00.000Z",
        json!({
            "kind": "ak.space.archive",
            "write_state": "queued",
            "body": { "space_id": LIST_A },
        }),
    ));
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    let todos = columns
        .iter()
        .find(|column| column.title == "Todos")
        .unwrap();
    assert_eq!(
        todos.state,
        SpaceContainerLifecycleState::Archived,
        "archived list keeps its column but flips lifecycle"
    );
}

/// Lock the REAL wire shapes: build the optimistic ops through the same
/// `ak_ops` builders the submit helpers use (`body = event.payload`) so the
/// reducer is proven against the actual serialized payloads, not hand-rolled
/// JSON. Guards against a builder/reducer drift (e.g. a patch entry that
/// serializes differently than `patch_entry_string` expects).
fn local_op_from_builder(
    operation_id: &str,
    received_at: &str,
    kind: &str,
    body: std::collections::BTreeMap<String, Value>,
) -> RawOperationRecord {
    local_op(
        operation_id,
        received_at,
        json!({
            "kind": kind,
            "operation_id": operation_id,
            "write_state": "queued",
            "body": body,
        }),
    )
}

#[test]
fn real_space_update_builder_rank_reorders_columns() {
    let actor = "ak:did_core:web:alice.example";
    let space_update_body = |space_id: &str, rank: &str| {
        crate::operation::ak_ops::space_update_patch(
            REALM,
            actor,
            space_id,
            json!({ "rank": rank }),
            arkret_sdk::StreamCommitId::from_digest([5; 32]),
        )
        .unwrap()
        .build_sdk_event("inkson")
        .unwrap()
        .payload()
        .clone()
    };
    let mut ops = kanban_operations_from_events(&[
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "First", Some(BOARD)),
        space_create_event(LIST_B, "list", "Second", Some(BOARD)),
    ]);
    ops.push(local_op_from_builder(
        "op-rank-a",
        "2026-06-28T00:02:00.000Z",
        "ak.space.update",
        space_update_body(LIST_A, "r002"),
    ));
    ops.push(local_op_from_builder(
        "op-rank-b",
        "2026-06-28T00:03:00.000Z",
        "ak.space.update",
        space_update_body(LIST_B, "r001"),
    ));
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    assert_eq!(columns.len(), 2);
    assert_eq!(
        columns[0].title, "Second",
        "real ak.space.update rank patch folds and re-sorts the columns"
    );
}

#[test]
fn real_position_update_builder_relocates_card() {
    let strand = "ak:strand:ATNM2hIwr2IImD7_Vm-Ze42J3ky6Xpa4CG1kNnH8_Zf3";
    let move_body = crate::operation::ak_ops::strand_position_update(
        REALM,
        "ak:did_core:web:alice.example",
        "ak.strand.move",
        BOARD,
        strand,
        json!({ "list_space_id": LIST_A, "rank": "U" }),
        json!({ "list_space_id": LIST_B, "rank": "U" }),
    )
    .unwrap()
    .build_sdk_event("inkson")
    .unwrap()
    .payload()
    .clone();
    let mut events = vec![
        space_create_event(BOARD, "board", "Board1", None),
        space_create_event(LIST_A, "list", "Todos", Some(BOARD)),
        space_create_event(LIST_B, "list", "Doing", Some(BOARD)),
    ];
    events.extend(strand_create_and_place_events(
        strand,
        "ak:did_core:web:alice.example",
        "moving card",
        BOARD,
        LIST_A,
        "U",
        "2026-06-28T00:01:00.000Z",
    ));
    let mut ops = kanban_operations_from_events(&events);
    ops.push(local_op_from_builder(
        "op-move-real",
        "2026-06-28T00:06:00.000Z",
        "ak.strand.move",
        move_body,
    ));
    let (columns, ..) = project_board(&ops, BOARD, REALM, None);
    let todos = columns
        .iter()
        .find(|column| column.title == "Todos")
        .unwrap();
    let doing = columns
        .iter()
        .find(|column| column.title == "Doing")
        .unwrap();
    assert!(todos.cards.is_empty(), "card left the origin list");
    assert_eq!(
        doing.cards.len(),
        1,
        "real CAS move payload folds into the target list"
    );
}

#[test]
fn ingest_funnel_only_accepts_kanban_kinds() {
    let events = vec![
        space_create_event(BOARD, "board", "Board1", None),
        sdk_event(
            "ak:event:AZDc1EwPcJZuThaCiR4FHq4V7rQ4I9QBR1YmEVB4xroH",
            arkret_sdk::EventKind::MessageCreate.as_str(),
            8,
            "2026-06-28T03:00:00.000Z",
            json!({}),
        ),
        sdk_event(
            "ak:event:AXDc1EwPcJZuThaCiR4FHq4V7rQ4I9QBR1YmEVB4xroH",
            arkret_sdk::EventKind::MlsCommit.as_str(),
            9,
            "2026-06-28T03:00:01.000Z",
            json!({}),
        ),
    ];
    let ops = kanban_operations_from_events(&events);
    assert_eq!(ops.len(), 1, "non-kanban kinds are dropped by the funnel");
}
