use super::*;

#[test]
fn calendar_editor_retains_separate_fields_when_recurrence_is_changed() {
    use glory::render::{Event, Props};
    let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
    let calendar = app.scope().cage(CalendarCardFields::default());
    let status = app.scope().cage(String::new());
    app.mount(super::super::editors::calendar_schedule_edit_form(
        app.scope(),
        context,
        calendar,
        status,
        true.into(),
        || {},
        || {},
    ))
    .unwrap();
    app.flush().unwrap();
    let fields = [
        ("card-detail-calendar-start-input", "2026-10-05T09:00:00"),
        ("card-detail-calendar-end-input", "2026-10-05T10:30:00"),
        ("card-detail-calendar-timezone-input", "Asia/Shanghai"),
        ("card-detail-calendar-location-input", "Meeting room"),
    ];
    for (class, value) in fields {
        let tree = app.tree();
        let mut pending = tree.roots().to_vec();
        let mut root = None;
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|candidate| candidate == class)
            {
                root = Some(id);
                break;
            }
            pending.extend(node.children.iter().copied());
        }
        let mut pending = vec![root.expect("calendar field")];
        let input = loop {
            let id = pending.pop().expect("calendar input descendant");
            let node = tree.node(id).unwrap();
            if let Props::Input(props) = &node.descriptor.view().props {
                break (id, props.revision);
            }
            pending.extend(node.children.iter().copied());
        };
        drop(tree);
        app.dispatch(
            input.0,
            Event::ValueChanged {
                value: value.into(),
                composing: false,
                revision: input.1,
            },
        )
        .unwrap();
        app.flush().unwrap();
    }
    calendar.revise(|draft| draft.recurrence_frequency = "weekly".to_owned());
    app.flush().unwrap();
    let draft = calendar.get_untracked();
    assert_eq!(draft.start, fields[0].1);
    assert_eq!(draft.end, fields[1].1);
    assert_eq!(draft.timezone, fields[2].1);
    assert_eq!(draft.location, fields[3].1);
    let wire = calendar_event_fields_from_draft(&draft).unwrap();
    assert_eq!(wire.start, fields[0].1);
    assert_eq!(wire.end, fields[1].1);
}
use crate::state::projection_views::{RsvpCellProjectionView, RsvpWinnerProjectionView};

const TEST_CALENDAR_STRAND_ID: &str = "ak:strand:Ac_zaRRyp7i2guabQjAsFr7CdWBbP2ULfqGAcp4_we-V";

#[test]
fn content_only_edits_do_not_rewrite_an_existing_calendar() {
    let mut current = test_card(TEST_CALENDAR_STRAND_ID, "U");
    current.description_body = "Original description".to_owned();
    current.synthesis = "Original synthesis".to_owned();
    current.calendar = CalendarCardFields {
        start: "2026-10-31T13:20:00".to_owned(),
        end: "2026-10-31T16:45:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        location: "Community desk".to_owned(),
        ..CalendarCardFields::default()
    };
    for locked in [false, true] {
        current.calendar.location_locked = locked;
        for synthesis in [false, true] {
            let mut draft = card_detail_draft_from_card(&current);
            let path = if synthesis {
                draft.synthesis = "Updated synthesis".to_owned();
                KANBAN_SYNTHESIS_CONTENT_PATH
            } else {
                draft.description_body = "Updated description".to_owned();
                KANBAN_CONTENT_PATH
            };
            let patch = card_detail_update_patch(&current, &draft).unwrap();
            assert_eq!(
                patch
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                vec![path],
                "a content-only grant must not also require calendar/schema permissions or introduce a new schedule revision"
            );
        }
    }
}

#[test]
fn authenticated_structured_location_survives_an_unrelated_schedule_edit() {
    let location = json!({
        "title":"Community entrance desk",
        "address":"Simulated community room",
        "geo_uri":"geo:0,0",
        "uri":"https://example.invalid/community"
    });
    let authenticated: arkret_sdk::CalendarLocation =
        serde_json::from_value(location.clone()).unwrap();
    authenticated.validate().unwrap();
    let fields = json!({"calendar":{
        "start":"2026-10-31T13:20:00", "end":"2026-10-31T16:30:00",
        "timezone":"Asia/Shanghai", "tzdb_version":"2025b",
        "all_day":false, "status":"confirmed",
        "location":{"ciphertext":"verified-envelope", "content_type":"application/json"}
    }});
    let mut current =
        calendar_fields_from_metadata(fields.as_object().unwrap(), None, TEST_CALENDAR_STRAND_ID);
    assert!(current.location_locked);
    // Exercise the production transition after the original Event's sender,
    // envelope and decrypted closed location have been authenticated.
    install_authenticated_calendar_location(&mut current, authenticated);
    assert!(!current.location_locked);
    assert_eq!(current.location, "Community entrance desk");
    let mut draft = current.clone();
    draft.end = "2026-10-31T17:00:00".to_owned();
    let mut patch = serde_json::Map::new();
    calendar_patch_entries(&mut patch, &current, &draft).unwrap();
    assert_eq!(patch[CALENDAR_SUBTREE_PATH]["value"]["location"], location);
}

#[test]
fn calendar_location_uses_the_shared_metadata_encryption_boundary_once() {
    let current = test_card(TEST_CALENDAR_STRAND_ID, "U");
    let mut draft = card_detail_draft_from_card(&current);
    draft.calendar = CalendarCardFields {
        start: "2026-10-31T13:20:00".to_owned(),
        end: "2026-10-31T16:30:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        location: "Community entrance desk".to_owned(),
        ..CalendarCardFields::default()
    };
    let patch = card_detail_update_patch(&current, &draft).unwrap();
    assert!(
        collect_encryptable_private_patch_values(&patch)
            .unwrap()
            .is_empty(),
        "metadata must not acquire an inner ciphertext whose producer context disappears when EventSubmitter seals the whole metadata"
    );
    let event = build_card_detail_update_operation(
        TEST_REALM_ID,
        "ak:did_core:web:alice.example",
        TEST_CALENDAR_STRAND_ID,
        patch,
        None,
    )
    .unwrap();
    for security in [Some(true), None] {
        assert!(
            kanban_plaintext_block_reason(security, &event).is_some(),
            "the unchanged guard must reject metadata until the shared boundary seals it"
        );
    }
}

#[test]
fn calendar_location_is_bound_to_its_signed_subtree_patch() {
    let envelope = json!({"ciphertext": "opaque", "content_type": "application/json"});
    let patch = json!({
        CALENDAR_SUBTREE_PATH: {"$op": "set", "value": {
            "start": "2026-10-31T13:20:00",
            "location": envelope.clone()
        }}
    });
    let op = patch_op_for_private_path(patch.as_object().unwrap(), CALENDAR_LOCATION_PRIVATE_PATH)
        .expect("the signed calendar subtree contains the exact encrypted location");
    assert_eq!(op.as_ref(), &json!({"$op": "set", "value": envelope}));
}

#[test]
fn calendar_location_without_a_signed_parent_value_stays_unavailable() {
    for patch in [
        json!({CALENDAR_SUBTREE_PATH: {"$op": "unset"}}),
        json!({CALENDAR_SUBTREE_PATH: {"$op": "set", "value": {"start": "2026-10-31T13:20:00"}}}),
        json!({"metadata.fields.calendar_elsewhere": {"$op": "set", "value": {"location": "unrelated"}}}),
    ] {
        assert!(
            patch_op_for_private_path(patch.as_object().unwrap(), CALENDAR_LOCATION_PRIVATE_PATH,)
                .is_none()
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn unverified_calendar_update_cannot_reuse_an_unrelated_location_cache() {
    let mut store = isolated_store_for_tests("calendar-unverified-location");
    store.save_private_plaintext(
        TEST_REALM_ID,
        TEST_CALENDAR_STRAND_ID,
        CALENDAR_LOCATION_PRIVATE_PATH,
        "{\"title\":\"old author-only location\"}",
    );
    let authority =
        fixture::authority_at_station("ak:did_core:web:alice.example", fixture::SERVER_STATION_ID);
    let ctx = MlsDecryptCtx {
        state_store: &store,
        realm_id: TEST_REALM_ID,
        identity: Some((&authority, "ak:device:01904100-0000-7000-8000-0000000000a1")),
    };
    let fields = json!({"calendar": {"location": {
        "ciphertext": "unverified", "content_type": "application/json"
    }}});
    let fields = fields.as_object().unwrap();
    assert!(
        !calendar_fields_from_metadata(fields, Some(&ctx), TEST_CALENDAR_STRAND_ID).location_locked
    );
    for actor in [
        serde_json::to_value(fixture::account_actor("ak:did_core:web:alice.example")).unwrap(),
        serde_json::to_value(fixture::account_actor("ak:did_core:web:bob.example")).unwrap(),
    ] {
        let unverified_event = json!({"actor_id": actor});
        let result = calendar_fields_from_metadata_and_event(
            fields,
            Some(&ctx),
            TEST_CALENDAR_STRAND_ID,
            Some(&unverified_event),
        );
        assert!(result.location_locked);
        assert!(result.location.is_empty());
    }
}

#[test]
fn calendar_patch_writes_one_activation_pair() {
    let current = test_card(TEST_CALENDAR_STRAND_ID, "U");
    let mut draft = card_detail_draft_from_card(&current);
    draft.calendar = CalendarCardFields {
        start: "2026-06-20T09:00:00".to_owned(),
        end: "2026-06-20T10:00:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        recurrence_frequency: "weekly".to_owned(),
        recurrence_interval: "1".to_owned(),
        recurrence_by_day: "MO, WE".to_owned(),
        location: "Board room".to_owned(),
        ..CalendarCardFields::default()
    };

    let patch = card_detail_update_patch(&current, &draft).unwrap();

    // Activation is exactly one pair: the schema ref plus the whole subtree.
    assert_eq!(
        patch["schema_refs"]["value"],
        json!([arkret_sdk::SchemaId::CALENDAR_EVENT_V1])
    );
    let calendar = &patch["metadata.fields.calendar"]["value"];
    assert_eq!(calendar["start"], "2026-06-20T09:00:00");
    assert_eq!(calendar["end"], "2026-06-20T10:00:00");
    assert_eq!(calendar["timezone"], "Asia/Shanghai");
    assert_eq!(calendar["tzdb_version"], DEFAULT_CALENDAR_TZDB_VERSION);
    assert_eq!(calendar["status"], "confirmed");
    assert_eq!(
        calendar["recurrence"],
        json!({
            "frequency": "weekly",
            "interval": 1,
            "by_day": [{"day": "mo"}, {"day": "we"}]
        })
    );
    // The whole calendar subtree is one atomic patch value. The private-value
    // pipeline discovers the nested location without adding an overlapping
    // child patch path.
    assert_eq!(calendar["location"], json!({ "title": "Board room" }));

    // The activation pair owns the complete schedule. Metadata is sealed at
    // the shared producer boundary; no flat field or profile-id impostor enters.
    for path in [
        "metadata.fields.profile",
        "metadata.fields.profile_refs",
        "metadata.fields.start",
        "metadata.fields.end",
        "metadata.fields.timezone",
        "metadata.fields.all_day",
        "metadata.fields.recurrence",
        "metadata.fields.location",
    ] {
        assert!(patch.get(path).is_none(), "{path} must not be written");
    }

    assert!(
        collect_encryptable_private_patch_values(&patch)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        patch[CALENDAR_SUBTREE_PATH]["value"]["location"]["title"],
        "Board room"
    );
}

#[test]
fn clearing_the_schedule_unsets_the_ref_and_the_subtree_together() {
    let mut current = test_card(TEST_CALENDAR_STRAND_ID, "U");
    current.calendar = CalendarCardFields {
        start: "2026-06-20T09:00:00".to_owned(),
        end: "2026-06-20T10:00:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        ..CalendarCardFields::default()
    };
    let mut draft = card_detail_draft_from_card(&current);
    draft.calendar = CalendarCardFields::default();

    let patch = card_detail_update_patch(&current, &draft).unwrap();

    // A lone ref or a lone subtree is calendar_activation_mismatch, so both
    // sides have to go in the same patch.
    assert_eq!(patch["schema_refs"]["$op"], "unset");
    assert_eq!(patch["metadata.fields.calendar"]["$op"], "unset");
}

#[test]
fn calendar_rsvp_operation_carries_the_complete_entry_and_effect() {
    let basis = arkret_sdk::Hash::new(
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    let basis_event = arkret_sdk::EventId::from_event_digest(&basis).unwrap();
    let calendar = CalendarCardFields {
        start: "2026-06-20T09:00:00".to_owned(),
        end: "2026-06-20T10:00:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        tzdb_version: "2025a".to_owned(),
        recurrence_frequency: "weekly".to_owned(),
        recurrence_count: "10".to_owned(),
        ..CalendarCardFields::default()
    };

    let event = calendar_rsvp_operation(
        TEST_REALM_ID,
        "ak:did_core:web:auth.local.host:users:alice",
        TEST_CALENDAR_STRAND_ID,
        "accepted",
        "2026-06-20T09:00:00[Asia/Shanghai]",
        &calendar,
        vec![basis_event.clone()],
    )
    .unwrap();

    assert_eq!(event.kind().as_str(), "ak.rsvp.set");
    assert_eq!(event.local_target_ref(), None);
    assert_eq!(event.payload()["event_strand_id"], TEST_CALENDAR_STRAND_ID);
    assert_eq!(
        event.payload()["occurrence"],
        "2026-06-20T09:00:00[Asia/Shanghai]"
    );
    // The response lives inside the complete entry together with the basis.
    assert_eq!(event.payload()["entry"]["response"]["status"], "accepted");
    assert_eq!(
        event.payload()["entry"]["schedule_basis_event_ids"],
        json!([basis_event.as_str()])
    );
    assert_registered_payload_valid(&event);
}

#[test]
fn calendar_rsvp_update_carries_only_the_typed_schedule_basis() {
    let schedule = arkret_sdk::Hash::new(SCHEDULE_SOURCE).unwrap();
    let schedule_event = arkret_sdk::EventId::from_event_digest(&schedule).unwrap();
    let calendar = CalendarCardFields {
        start: "2026-06-20T09:00:00".to_owned(),
        end: "2026-06-20T10:00:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        tzdb_version: "2025a".to_owned(),
        ..CalendarCardFields::default()
    };

    let event = calendar_rsvp_operation(
        TEST_REALM_ID,
        "ak:did_core:web:alice.example",
        TEST_CALENDAR_STRAND_ID,
        "declined",
        "",
        &calendar,
        vec![schedule_event.clone()],
    )
    .unwrap();

    assert_eq!(
        event.payload()["entry"]["schedule_basis_event_ids"],
        json!([schedule_event])
    );
}

#[test]
fn calendar_rsvp_without_an_observed_schedule_fails_closed() {
    let calendar = CalendarCardFields {
        start: "2026-06-20T09:00:00".to_owned(),
        end: "2026-06-20T10:00:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        tzdb_version: "2025a".to_owned(),
        ..CalendarCardFields::default()
    };
    // No Station-selected schedule source means authoring refuses instead of
    // signing an unbacked basis.
    assert!(
        calendar_rsvp_operation(
            TEST_REALM_ID,
            "ak:did_core:web:auth.local.host:users:alice",
            TEST_CALENDAR_STRAND_ID,
            "accepted",
            "",
            &calendar,
            Vec::new(),
        )
        .is_err()
    );
}

#[test]
fn calendar_projection_reads_schedule_and_plain_location() {
    // The schedule lives under one `calendar` namespace; `profile` /
    // `profile_refs` and flat schedule keys are rejected activation impostors.
    let fields = Map::from_iter([(
        "calendar".to_owned(),
        json!({
            "start": "2026-06-20T09:00:00",
            "end": "2026-06-20T10:00:00",
            "timezone": "Asia/Shanghai",
            "tzdb_version": "2025a",
            "all_day": false,
            "status": "confirmed",
            "recurrence": {
                "frequency": "weekly",
                "interval": 1,
                "by_day": [{"day": "mo"}, {"day": "we"}]
            },
            "location": { "title": "Board room" }
        }),
    )]);
    let strand = crate::state::projection_views::StrandProjectionView {
        strand_id: TEST_CALENDAR_STRAND_ID.to_owned(),
        realm_id: TEST_REALM_ID.to_owned(),
        title: "Planning session".to_owned(),
        summary: Some("Release planning".to_owned()),
        content: None,
        encrypted_content: None,
        tracks: Default::default(),
        board_space_id: None,
        list_space_id: None,
        rank: Some("U".to_owned()),
        assigned_actor_ids: Vec::new(),
        assigned_to_relations: Vec::new(),
        fields,
        schema_refs: vec![arkret_sdk::SchemaId::CALENDAR_EVENT_V1.to_owned()],
        rsvps: Vec::new(),
        schedule_revision_source: Some(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        ),
        state: arkret_sdk::ObjectState::Active,
        created_by: None,
        created_at: None,
        updated_by: None,
        updated_at: None,
    };

    let card = card_from_strand_projection(&strand, None);

    assert_eq!(card.calendar.start, "2026-06-20T09:00:00");
    assert_eq!(card.calendar.end, "2026-06-20T10:00:00");
    assert_eq!(card.calendar.tzdb_version, "2025a");
    assert_eq!(card.calendar.status, "confirmed");
    assert_eq!(card.calendar.timezone, "Asia/Shanghai");
    assert_eq!(card.calendar.recurrence_frequency, "weekly");
    assert_eq!(card.calendar.recurrence_interval, "1");
    assert_eq!(card.calendar.recurrence_by_day, "MO, WE");
    assert_eq!(card.calendar.location, "Board room");
    assert!(!card.calendar.location_locked);
    // The Station-selected schedule source reaches the card, which lets RSVP
    // authoring name the exact schedule Event it was shown.
    assert_eq!(card.calendar_schedule_basis_refs().len(), 1);
}

#[test]
fn calendar_editor_round_trips_the_complete_v1_schedule() {
    let source = json!({
        "start": "2026-06-22T09:00:00",
        "end": "2026-06-22T10:00:00",
        "timezone": "America/Los_Angeles",
        "tzdb_version": DEFAULT_CALENDAR_TZDB_VERSION,
        "all_day": false,
        "status": "tentative",
        "recurrence": {
            "frequency": "monthly",
            "interval": 2,
            "by_day": [{"day": "fr", "nth_of_period": -1}],
            "by_month": ["1", "3", "5"],
            "by_month_day": [-1],
            "by_set_position": [-1],
            "first_day_of_week": "su",
            "until": "2027-12-31T09:00:00"
        },
        "location": {
            "title": "Planning room",
            "address": "1 Example Street",
            "geo_uri": "geo:31.2304,121.4737",
            "uri": "https://meet.example/room"
        },
        "call_id": "ak:call:AWXbZ-mBelWXBOM1haN1Q6WcwR_RscrylSZph2icMZ6y",
        "attendees": [
            {
                "actor_id": {"kind":"account","account_id":{
                    "principal_id":"ak:did_core:web:alice.example",
                    "station_id":"ak:did_core:web:principal.example"
                }},
                "role": "organizer",
                "display_name_snapshot": "Alice"
            },
            {
                "actor_id": {"kind":"account","account_id":{
                    "principal_id":"ak:did_core:web:bob.example",
                    "station_id":"ak:did_core:web:principal.example"
                }},
                "role": "required",
                "display_name_snapshot": "Bob"
            }
        ]
    });
    let fields = Map::from_iter([("calendar".to_owned(), source.clone())]);
    let editor = calendar_fields_from_metadata(&fields, None, TEST_CALENDAR_STRAND_ID);

    assert_eq!(editor.recurrence_by_day, "-1FR");
    assert_eq!(editor.recurrence_by_month, "1, 3, 5");
    assert_eq!(editor.recurrence_by_month_day, "-1");
    assert_eq!(editor.recurrence_by_set_position, "-1");
    assert_eq!(editor.recurrence_first_day_of_week, "SU");
    assert_eq!(
        editor.call_id,
        "ak:call:AWXbZ-mBelWXBOM1haN1Q6WcwR_RscrylSZph2icMZ6y"
    );
    assert!(editor.attendees_json.contains("display_name_snapshot"));

    let rebuilt = calendar_event_fields_from_draft(&editor).unwrap();
    assert_eq!(serde_json::to_value(rebuilt).unwrap(), source);
}

#[test]
fn calendar_editor_rejects_duplicate_attendee_actor_ids() {
    let calendar = CalendarCardFields {
        start: "2026-06-22T09:00:00".to_owned(),
        end: "2026-06-22T10:00:00".to_owned(),
        timezone: "Etc/UTC".to_owned(),
        tzdb_version: DEFAULT_CALENDAR_TZDB_VERSION.to_owned(),
        status: "confirmed".to_owned(),
        attendees_json: json!([
            {"actor_id": {"kind":"account","account_id":{
                "principal_id":"ak:did_core:web:alice.example",
                "station_id":"ak:did_core:web:principal.example"
            }}, "role": "organizer"},
            {"actor_id": {"kind":"account","account_id":{
                "principal_id":"ak:did_core:web:alice.example",
                "station_id":"ak:did_core:web:principal.example"
            }}, "role": "required"}
        ])
        .to_string(),
        ..CalendarCardFields::default()
    };

    assert!(calendar_event_fields_from_draft(&calendar).is_err());
}

#[test]
fn calendar_agenda_uses_shared_recurrence_expansion() {
    let calendar = CalendarCardFields {
        start: "2026-06-22T09:00:00".to_owned(),
        end: "2026-06-22T10:00:00".to_owned(),
        timezone: "Etc/UTC".to_owned(),
        tzdb_version: DEFAULT_CALENDAR_TZDB_VERSION.to_owned(),
        status: "confirmed".to_owned(),
        recurrence_frequency: "weekly".to_owned(),
        recurrence_count: "4".to_owned(),
        ..CalendarCardFields::default()
    };
    let now = "2026-06-21T00:00:00Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    let items = calendar_agenda(&calendar, &[SCHEDULE_SOURCE.to_owned()], now).unwrap();
    assert_eq!(
        items
            .iter()
            .map(|item| item.local_start.as_str())
            .collect::<Vec<_>>(),
        [
            "2026-06-22T09:00:00",
            "2026-06-29T09:00:00",
            "2026-07-06T09:00:00",
            "2026-07-13T09:00:00"
        ]
    );
}

#[test]
fn card_without_a_projected_schedule_source_cannot_author_an_rsvp() {
    let card = test_card(TEST_CALENDAR_STRAND_ID, "U");
    assert!(card.calendar_schedule_basis_refs().is_empty());
}

#[test]
fn locally_accepted_rsvp_does_not_supply_missing_schedule_current() {
    let source_event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [9_u8; 32]);
    let projected = vec![crate::state::projection_views::StrandProjectionView {
        strand_id: TEST_CALENDAR_STRAND_ID.to_owned(),
        realm_id: TEST_REALM_ID.to_owned(),
        title: "Calendar".to_owned(),
        summary: None,
        content: None,
        encrypted_content: None,
        tracks: Default::default(),
        board_space_id: None,
        list_space_id: None,
        rank: None,
        assigned_actor_ids: Vec::new(),
        assigned_to_relations: Vec::new(),
        fields: Default::default(),
        schema_refs: Vec::new(),
        rsvps: Vec::new(),
        schedule_revision_source: None,
        state: arkret_sdk::ObjectState::Active,
        created_by: None,
        created_at: None,
        updated_by: None,
        updated_at: None,
    }];
    let accepted = RawOperationRecord {
        operation_id: source_event_id.to_string(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.rsvp.set",
            "event_id": source_event_id,
            "actor_id": "ak:did_core:web:alice.example",
            "write_state": "synced",
            "body": {
                "event_strand_id": TEST_CALENDAR_STRAND_ID,
                "entry": {
                    "schedule_basis_event_ids": [schedule_event(SCHEDULE_SOURCE)],
                    "response": {"status": "accepted"}
                }
            }
        }),
    };

    let views = strand_views_from_projection_and_ops(&projected, &[accepted]);
    assert!(views[0].schedule_revision_source.is_none());
    assert_eq!(views[0].rsvps.len(), 1);

    let schedule_event_id = schedule_event(SCHEDULE_SOURCE);
    let schedule_update = RawOperationRecord {
        operation_id: schedule_event_id.to_string(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.update",
            "event_id": schedule_event_id,
            "write_state": "synced",
            "body": {
                "strand_id": TEST_CALENDAR_STRAND_ID,
                "patch": {"metadata.fields.calendar": {"$op": "set", "value": {"start": "2026-06-20T09:00:00"}}}
            }
        }),
    };
    let views = strand_views_from_projection_and_ops(&projected, &[schedule_update]);
    assert_eq!(
        views[0].schedule_revision_source.as_deref(),
        Some(SCHEDULE_SOURCE)
    );
}

#[test]
fn calendar_overlay_replaces_the_whole_schedule_subtree() {
    let mut card = test_card(TEST_CALENDAR_STRAND_ID, "U");
    card.calendar = CalendarCardFields {
        start: "2026-06-20T09:00:00".to_owned(),
        end: "2026-06-20T10:00:00".to_owned(),
        timezone: "Asia/Shanghai".to_owned(),
        recurrence_frequency: "weekly".to_owned(),
        recurrence_interval: "1".to_owned(),
        recurrence_by_day: "MO, WE".to_owned(),
        location: "Board room".to_owned(),
        ..CalendarCardFields::default()
    };
    let columns = vec![KanbanColumn {
        id: "ak:space:list-a".to_owned(),
        title: "A".to_owned(),
        rank: "U".to_owned(),
        cards: vec![card],
        state: SpaceContainerLifecycleState::Active,
    }];
    let queued = RawOperationRecord {
        operation_id: "op-calendar-start".to_owned(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.update",
            "operation_id": "op-calendar-start",
            "write_state": "queued",
            "body": {
                "strand_id": TEST_CALENDAR_STRAND_ID,
                "patch": {
                    "metadata.fields.calendar": {
                        "$op": "set",
                        "value": {
                            "start": "2026-06-20T11:00:00",
                            "end": "2026-06-20T12:00:00",
                            "timezone": "Asia/Shanghai",
                            "tzdb_version": "2025a",
                            "all_day": false,
                            "status": "confirmed",
                            "recurrence": {
                                "frequency": "weekly",
                                "interval": 1,
                                "by_day": [{"day": "mo"}, {"day": "we"}]
                            },
                            "location": { "title": "Board room" }
                        }
                    }
                }
            }
        }),
    };

    let overlaid = overlay_local_card_update_records(columns, &[queued], None);
    let calendar = &overlaid[0].cards[0].calendar;

    // The schedule is one signed object, so a queued patch replaces it whole
    // rather than merging field by field.
    assert_eq!(calendar.start, "2026-06-20T11:00:00");
    assert_eq!(calendar.end, "2026-06-20T12:00:00");
    assert_eq!(calendar.timezone, "Asia/Shanghai");
    assert_eq!(calendar.recurrence_frequency, "weekly");
    assert_eq!(calendar.recurrence_by_day, "MO, WE");
    assert_eq!(calendar.location, "Board room");
}

#[test]
fn calendar_overlay_does_not_invent_a_schedule_source_from_one_update() {
    let mut card = test_card(TEST_CALENDAR_STRAND_ID, "U");
    card.calendar_schedule_basis_refs = vec![SCHEDULE_SOURCE.to_owned()];
    let columns = vec![KanbanColumn {
        id: "ak:space:list-a".to_owned(),
        title: "A".to_owned(),
        rank: "U".to_owned(),
        cards: vec![card],
        state: SpaceContainerLifecycleState::Active,
    }];
    let event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [9_u8; 32]);
    let accepted = RawOperationRecord {
        operation_id: "0196419b-0000-7000-8000-00000000ca11".to_owned(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.update",
            "operation_id": "0196419b-0000-7000-8000-00000000ca11",
            "event_id": event_id,
            "write_state": "synced",
            "body": {
                "strand_id": TEST_CALENDAR_STRAND_ID,
                "patch": {
                    "metadata.fields.calendar": {
                        "$op": "set",
                        "value": {
                            "start": "2026-06-20T11:00:00",
                            "end": "2026-06-20T12:00:00",
                            "timezone": "Asia/Shanghai",
                            "tzdb_version": "2025a",
                            "all_day": false,
                            "status": "confirmed"
                        }
                    }
                }
            }
        }),
    };

    let overlaid = overlay_local_card_update_records(columns, &[accepted], None);
    assert_eq!(
        overlaid[0].cards[0].calendar_schedule_basis_refs,
        vec![SCHEDULE_SOURCE.to_owned()]
    );
}

fn rsvp_winner(digest_byte: u8, basis: &str, status: &str) -> RsvpWinnerProjectionView {
    let source_event_id = arkret_sdk::EventId::from_digest(
        arkret_sdk::canonical::DigestSuite::Sha256,
        [digest_byte; 32],
    );
    RsvpWinnerProjectionView {
        source_event_id: source_event_id.to_string(),
        source_event_digest: format!("sha256:{}", format!("{digest_byte:02x}").repeat(32)),
        entry: json!({
            "schedule_basis_event_ids": [schedule_event(basis)],
            "response": {"status": status}
        }),
    }
}

fn schedule_event(digest: &str) -> arkret_sdk::EventId {
    arkret_sdk::EventId::from_event_digest(&arkret_sdk::Hash::new(digest.to_owned()).unwrap())
        .unwrap()
}

const SCHEDULE_SOURCE: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn strand_current_retains_the_independently_folded_rsvp_cells() {
    let id = TEST_CALENDAR_STRAND_ID;
    let actor = "ak:did_core:web:alice.example";
    let mut card = test_card(id, "U");
    // A pre-current fold may still display an answer against its old source.
    // Installing current must classify the retained cells against current's
    // verified source, including closing an unavailable source.
    card.calendar_rsvp = CalendarRsvpDisplay {
        own_status: Some("accepted".into()),
        accepted: 1,
        ..Default::default()
    };
    card.calendar_rsvp_cells = vec![RsvpCellProjectionView {
        occurrence: None,
        actor_id: actor.to_owned(),
        winner: Some(rsvp_winner(1, SCHEDULE_SOURCE, "accepted")),
        retained_writes: Vec::new(),
    }];
    let expected = card.calendar_rsvp_cells[0]
        .winner
        .as_ref()
        .unwrap()
        .entry
        .clone();
    let mut columns = vec![KanbanColumn {
        id: "list".into(),
        title: "List".into(),
        rank: "U".into(),
        cards: vec![card],
        state: SpaceContainerLifecycleState::Active,
    }];
    let row = arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::Strand {
            strand_id: id.parse().unwrap(),
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([2; 32]),
            stream_position: 2,
        },
        value: json!({
            "id":id,"schema":"ak.schema.strand.v1","realm_id":TEST_REALM_ID,
            "metadata":{"title":"Current title"},"tracks":{"synthesis":{"enabled":true,"primary":true}},
            "created_by":{"kind":"account","account_id":{"principal_id":actor,
                "station_id":"ak:did_core:web:station.example"}},
            "created_at":"2026-10-07T00:00:00.000Z"
        }),
    };
    install_current_card_sources(&mut columns, &[row], &[], &[], None, actor);
    let current = &columns[0].cards[0];
    assert_eq!(current.title, "Current title");
    assert_eq!(current.calendar_rsvp_cells.len(), 1);
    assert_eq!(current.calendar_rsvp.own_status, None);
    assert_eq!(current.calendar_rsvp.accepted, 0);
    assert_eq!(current.calendar_rsvp.excluded, 1);
    assert_eq!(
        current.calendar_rsvp_cells[0]
            .winner
            .as_ref()
            .unwrap()
            .entry,
        expected
    );
}

#[test]
fn rsvp_display_shows_own_answer_and_aggregate() {
    let cells = vec![
        RsvpCellProjectionView {
            occurrence: None,
            actor_id: "ak:did_core:web:alice.example".to_owned(),
            winner: Some(rsvp_winner(1, SCHEDULE_SOURCE, "accepted")),
            retained_writes: Vec::new(),
        },
        RsvpCellProjectionView {
            occurrence: None,
            actor_id: "ak:did_core:web:bob.example".to_owned(),
            winner: Some(rsvp_winner(2, SCHEDULE_SOURCE, "declined")),
            retained_writes: Vec::new(),
        },
    ];

    let display = calendar_rsvp_display(
        &cells,
        &[SCHEDULE_SOURCE.to_owned()],
        None,
        "ak:did_core:web:alice.example",
    );
    assert_eq!(display.own_status.as_deref(), Some("accepted"));
    assert_eq!(display.accepted, 1);
    assert_eq!(display.declined, 1);
    assert_eq!(display.excluded, 0);
}

#[test]
fn rsvp_display_matches_a_complete_account_actor_to_the_self_principal() {
    let cells = vec![RsvpCellProjectionView {
        occurrence: None,
        actor_id: r#"{"account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"},"kind":"account"}"#.to_owned(),
        winner: Some(rsvp_winner(1, SCHEDULE_SOURCE, "accepted")),
        retained_writes: Vec::new(),
    }];

    let display = calendar_rsvp_display(
        &cells,
        &[SCHEDULE_SOURCE.to_owned()],
        None,
        "ak:did_core:web:alice.example",
    );

    assert_eq!(display.own_status.as_deref(), Some("accepted"));
}

#[test]
fn rsvp_display_uses_the_deterministic_concurrent_winner() {
    let cells = vec![RsvpCellProjectionView {
        occurrence: None,
        actor_id: "ak:did_core:web:alice.example".to_owned(),
        winner: Some(rsvp_winner(2, SCHEDULE_SOURCE, "declined")),
        retained_writes: Vec::new(),
    }];

    let display = calendar_rsvp_display(
        &cells,
        &[SCHEDULE_SOURCE.to_owned()],
        None,
        "ak:did_core:web:alice.example",
    );
    assert_eq!(display.own_status.as_deref(), Some("declined"));
    assert_eq!(display.declined, 1);
}

#[test]
fn rsvp_display_excludes_winners_resting_on_an_unknown_schedule() {
    let stale = "sha256:9999999999999999999999999999999999999999999999999999999999999999";
    let cells = vec![RsvpCellProjectionView {
        occurrence: None,
        actor_id: "ak:did_core:web:alice.example".to_owned(),
        winner: Some(rsvp_winner(1, stale, "accepted")),
        retained_writes: Vec::new(),
    }];

    let display = calendar_rsvp_display(
        &cells,
        &[SCHEDULE_SOURCE.to_owned()],
        None,
        "ak:did_core:web:alice.example",
    );
    assert!(display.own_status.is_none());
    assert_eq!(display.excluded, 1);
    assert_eq!(display.accepted, 0);
}

#[test]
fn rsvp_display_prefers_the_instance_answer_over_the_series_fallback() {
    let occurrence = "2026-06-20T09:00:00[Asia/Shanghai]";
    let cells = vec![
        RsvpCellProjectionView {
            occurrence: None,
            actor_id: "ak:did_core:web:alice.example".to_owned(),
            winner: Some(rsvp_winner(1, SCHEDULE_SOURCE, "accepted")),
            retained_writes: Vec::new(),
        },
        RsvpCellProjectionView {
            occurrence: Some(occurrence.to_owned()),
            actor_id: "ak:did_core:web:alice.example".to_owned(),
            winner: Some(rsvp_winner(2, SCHEDULE_SOURCE, "declined")),
            retained_writes: Vec::new(),
        },
    ];

    let display = calendar_rsvp_display(
        &cells,
        &[SCHEDULE_SOURCE.to_owned()],
        Some(occurrence),
        "ak:did_core:web:alice.example",
    );
    // Instance overrides series; the two tiers are never unioned.
    assert_eq!(display.own_status.as_deref(), Some("declined"));
}

#[test]
fn instance_edit_preserves_neighbours_and_cancelled_instances_can_be_restored() {
    let calendar = CalendarCardFields {
        start: "2026-10-05T09:00:00".into(),
        end: "2026-10-05T10:00:00".into(),
        timezone: "Asia/Shanghai".into(),
        status: "confirmed".into(),
        recurrence_frequency: "weekly".into(),
        ..Default::default()
    };
    let fields = calendar_event_fields_from_draft(&calendar).unwrap();
    let now = "2026-10-01T00:00:00Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    let basis = vec![format!("sha256:{}", "1".repeat(64))];
    let original = calendar_agenda(&calendar, &basis, now).unwrap();
    let first = &original[0].occurrence;
    let second = &original[1].occurrence;
    let cancelled = |key: &str| arkret_sdk::CalendarOccurrenceOverride {
        occurrence_key: key.into(),
        status: arkret_sdk::CalendarOccurrenceOverrideStatus::Cancelled,
        start: None,
        end: None,
        location: None,
        call_id: None,
    };
    let updated =
        calendar_with_occurrence_override(&calendar, second, Some(cancelled(second))).unwrap();
    let updated =
        calendar_with_occurrence_override(&updated, first, Some(cancelled(first))).unwrap();
    let typed = calendar_event_fields_from_draft(&updated).unwrap();
    let overrides = typed.occurrence_overrides.as_ref().unwrap();
    assert_eq!(overrides.len(), 2);
    assert!(overrides[0].occurrence_key.as_bytes() < overrides[1].occurrence_key.as_bytes());
    assert_eq!(typed.start, fields.start);
    assert_eq!(typed.recurrence, fields.recurrence);
    assert!(
        !calendar_agenda(&updated, &basis, now)
            .unwrap()
            .iter()
            .any(|item| item.occurrence == *first)
    );
    assert!(
        calendar_display_agenda(&updated, &basis, now)
            .unwrap()
            .iter()
            .any(|item| item.occurrence == *first && item.cancelled)
    );
    let restored = calendar_with_occurrence_override(&updated, first, None).unwrap();
    assert_eq!(
        calendar_event_fields_from_draft(&restored)
            .unwrap()
            .occurrence_overrides
            .unwrap()
            .len(),
        1
    );
    assert!(
        calendar_agenda(&restored, &basis, now)
            .unwrap()
            .iter()
            .any(|item| item.occurrence == *first)
    );
}

#[test]
fn calendar_patch_rejects_invalid_location_before_writing_either_field() {
    let draft = CalendarCardFields {
        start: "2026-06-20T09:00:00".into(),
        end: "2026-06-20T10:00:00".into(),
        timezone: "Asia/Shanghai".into(),
        location: "x".repeat(257),
        ..Default::default()
    };
    let mut patch = serde_json::Map::new();
    assert!(calendar_patch_entries(&mut patch, &CalendarCardFields::default(), &draft).is_err());
    assert!(patch.is_empty());
}

#[test]
#[ignore = "run in isolation with --ignored --nocapture to measure cold and repeated writes"]
fn calendar_patch_timings() {
    let current = CalendarCardFields::default();
    let draft = CalendarCardFields {
        start: "2026-06-20T09:00:00".into(),
        end: "2026-06-20T10:00:00".into(),
        timezone: "Asia/Shanghai".into(),
        location: "Board room".into(),
        ..Default::default()
    };
    let write = || {
        let mut patch = serde_json::Map::new();
        calendar_patch_entries(&mut patch, &current, &draft).unwrap();
        assert_eq!(std::hint::black_box(patch).len(), 2);
    };
    let start = std::time::Instant::now();
    write();
    let first = start.elapsed();
    let start = std::time::Instant::now();
    for _ in 0..1000 {
        write();
    }
    eprintln!(
        "First write {first:?}, mean of next 1000 {:?}",
        start.elapsed() / 1000
    );
}
