use super::*;

#[test]
fn uncertain_card_delivery_blocks_a_second_event_without_rebasing_the_open_draft() {
    let mut current = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    current.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([0x61; 32]),
        stream_position: 4,
    });
    current.synthesis_basis = current.authoring_basis.clone();
    current.synthesis = "captured draft source".to_owned();
    let mut operation = RawOperationRecord {
        operation_id: "draft-write".to_owned(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind":"ak.strand.update", "write_state":"queued", "body":{"strand_id":current.id,"patch":{"tracks.synthesis.content":{"type":"text/plain","text":"local edit"}}}
        }),
    };
    for state in [
        "queued",
        "submitting",
        "submitted",
        "pending_commit",
        "unconfirmed",
    ] {
        operation.payload["write_state"] = json!(state);
        assert!(card_has_pending_update(
            std::slice::from_ref(&operation),
            TEST_REALM_ID,
            &current.id
        ));
        assert!(!card_has_pending_update(
            std::slice::from_ref(&operation),
            "another-realm",
            &current.id
        ));
    }
    operation.payload["write_state"] = json!("failed");
    assert!(!card_has_pending_update(
        std::slice::from_ref(&operation),
        TEST_REALM_ID,
        &current.id
    ));
    let mut remote = current.clone();
    remote.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([0x62; 32]),
        stream_position: 5,
    });
    remote.synthesis_basis = remote.authoring_basis.clone();
    remote.synthesis = "concurrent accepted replacement".to_owned();
    let mut columns = seed_columns();
    columns[0].cards = vec![remote];
    assert_eq!(
        selected_card_projection_update(&current, &columns, &[operation], true),
        None
    );
    assert_eq!(current.synthesis, "captured draft source");
    assert_eq!(current.synthesis_basis.as_ref().unwrap().stream_position, 4);
}

#[test]
fn card_edit_waits_for_the_complete_accepted_current() {
    let event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [0x24; 32]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&event_id);
    let mut card = test_card(strand_id.as_str(), "U");
    card.state = CardState::Synced;
    assert!(!card_detail_write_ready(&card));
    card.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([0x24; 32]),
        stream_position: 1,
    });
    assert!(card_detail_write_ready(&card));
    for state in [
        CardState::Optimistic,
        CardState::Queued,
        CardState::Submitted,
        CardState::Accepted,
        CardState::SoftFailed,
        CardState::Quarantined,
        CardState::Conflict,
    ] {
        card.state = state;
        assert!(!card_detail_write_ready(&card));
    }
    card.state = CardState::Synced;
    card.id = "0196419b-0000-7000-8000-000000000001".to_owned();
    assert!(!card_detail_write_ready(&card));
}

#[test]
fn pending_card_can_open_a_draft_and_acquire_the_next_current_basis() {
    let mut card = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    card.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([1; 32]),
        stream_position: 1,
    });
    for state in [
        CardState::Queued,
        CardState::Submitted,
        CardState::Accepted,
        CardState::Quarantined,
    ] {
        card.state = state;
        assert!(card_detail_edit_ready(&card));
        assert!(!card_detail_write_ready(&card));
        let editing = card_detail_editor_basis(&card);
        assert!(editing.authoring_basis.is_none());
        let mut accepted = card.clone();
        accepted.state = CardState::Synced;
        accepted.authoring_basis.as_mut().unwrap().stream_position = 2;
        let mut columns = seed_columns();
        columns[0].cards = vec![accepted.clone()];
        assert_eq!(
            selected_card_projection_update(&editing, &columns, &[], true),
            Some(accepted.clone())
        );
        assert!(card_detail_write_ready(&accepted));
        assert_eq!(card_detail_editor_basis(&accepted), accepted);
    }
    card.id = "0196419b-0000-7000-8000-000000000001".to_owned();
    assert!(!card_detail_edit_ready(&card));
}

#[test]
fn accepted_card_route_migrates_only_its_local_handle_with_a_complete_basis() {
    let local_id = "0196419b-0000-7000-8000-000000000001";
    let event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [0x25; 32]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&event_id);
    let mut card = test_card(strand_id.as_str(), "U");
    card.state = CardState::Synced;
    card.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([0x25; 32]),
        stream_position: 1,
    });
    let receipt = RawOperationRecord {
        operation_id: local_id.to_owned(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.create",
            "event_id": event_id,
            "local_temporary_target_ref": local_id,
            "write_state": "synced"
        }),
    };
    let board_id = arkret_sdk::SpaceId::from_event_id(&event_id).to_string();
    let route = Route::KanbanBoardTask {
        realm_id: TEST_REALM_ID.to_owned(),
        board_id: board_id.clone(),
        task_id: local_id.to_owned(),
        tab: "discussion".to_owned(),
    };
    let accepted_route = Route::KanbanBoardTask {
        realm_id: TEST_REALM_ID.to_owned(),
        board_id,
        task_id: strand_id.to_string(),
        tab: "discussion".to_owned(),
    };
    assert_eq!(card_task_route_after_acceptance(&route, &card, &[]), None);
    assert_eq!(
        card_task_route_after_acceptance(&route, &card, std::slice::from_ref(&receipt)),
        Some(accepted_route.clone())
    );
    assert_eq!(
        card_task_route_after_acceptance(&accepted_route, &card, std::slice::from_ref(&receipt)),
        None
    );
    let without_board = Route::KanbanTask {
        realm_id: TEST_REALM_ID.to_owned(),
        task_id: local_id.to_owned(),
        tab: "discussion".to_owned(),
    };
    assert_eq!(
        card_task_route_after_acceptance(&without_board, &card, std::slice::from_ref(&receipt)),
        Some(Route::KanbanTask {
            realm_id: TEST_REALM_ID.to_owned(),
            task_id: strand_id.to_string(),
            tab: "discussion".to_owned(),
        })
    );
    let unrelated = Route::KanbanTask {
        realm_id: TEST_REALM_ID.to_owned(),
        task_id: "0196419b-0000-7000-8000-000000000002".to_owned(),
        tab: "discussion".to_owned(),
    };
    assert_eq!(
        card_task_route_after_acceptance(&unrelated, &card, std::slice::from_ref(&receipt)),
        None
    );
    card.authoring_basis = None;
    assert_eq!(
        card_task_route_after_acceptance(&route, &card, std::slice::from_ref(&receipt)),
        None
    );
    card.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([0x25; 32]),
        stream_position: 1,
    });
    card.state = CardState::Accepted;
    assert_eq!(
        card_task_route_after_acceptance(&route, &card, &[receipt]),
        None
    );
}

#[test]
fn discussion_waits_for_accepted_strand_current() {
    let mut pending = test_card("0196419b-0000-7000-8000-000000000001", "U");
    pending.primary_strand_id = "0196419b-0000-7000-8000-000000000001".to_owned();
    assert!(!card_discussion_target_ready(&pending));

    let event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [0x23; 32]);
    let canonical_strand_id = arkret_sdk::StrandId::from_event_id(&event_id);
    let mut canonical = test_card(canonical_strand_id.as_str(), "U");
    canonical.primary_strand_id = canonical_strand_id.to_string();
    for state in [CardState::Queued, CardState::Submitted, CardState::Accepted] {
        canonical.state = state;
        assert!(!card_discussion_target_ready(&canonical));
    }
    canonical.state = CardState::Synced;
    assert!(!card_discussion_target_ready(&canonical));
    canonical.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([0x24; 32]),
        stream_position: 1,
    });
    assert!(card_discussion_target_ready(&canonical));
    canonical.state = CardState::Accepted;
    assert!(!card_discussion_target_ready(&canonical));
}

#[test]
fn card_detail_deep_link_targets_kanban_task_route() {
    assert_eq!(
        strand_detail_deep_link_path(
            "ak:space:ops",
            "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"
        ),
        "/kanban/ak:space:ops/task/ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"
    );
    assert_eq!(
        strand_detail_deep_link_path("", "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"),
        format!(
            "/kanban/{DEMO_BOARD_SPACE_ID}/task/ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"
        )
    );
}

#[test]
fn card_detail_tab_deep_link_round_trips() {
    assert_eq!(
        card_detail_tab_slug(CardDetailContentTab::Description),
        "description"
    );
    assert_eq!(
        card_detail_tab_slug(CardDetailContentTab::Synthesis),
        "synthesis"
    );
    assert_eq!(
        card_detail_tab_from_slug("SYNTHESIS"),
        Some(CardDetailContentTab::Synthesis)
    );
    assert_eq!(
        card_detail_tab_from_slug("discussion"),
        Some(CardDetailContentTab::Discussion)
    );
    assert_eq!(
        card_detail_tab_from_slug("description"),
        Some(CardDetailContentTab::Description)
    );
    assert_eq!(
        CardDetailContentTab::default(),
        CardDetailContentTab::Description
    );
}

#[test]
fn card_detail_router_round_trip_preserves_deep_link_tabs() {
    for prefix in [
        "/kanban/ak:realm:r/task/ak:strand:f",
        "/kanban/ak:realm:r/board/ak:space:b/task/ak:strand:f",
    ] {
        for tab in [
            CardDetailContentTab::Description,
            CardDetailContentTab::Synthesis,
            CardDetailContentTab::Discussion,
        ] {
            let href = format!("{prefix}?tab={}", card_detail_tab_slug(tab));
            let route: Route = href.parse().expect("card deep link must route");
            assert_eq!(route.to_string(), href);
            assert_eq!(card_detail_tab_from_route(&route), tab);
            let restarted: Route = route.to_string().parse().unwrap();
            assert_eq!(card_detail_tab_from_route(&restarted), tab);

            let switched = card_task_route_with_tab(&route, CardDetailContentTab::Discussion)
                .expect("the same card can switch its content tab");
            assert_eq!(switched.to_string(), format!("{prefix}?tab=discussion"));
        }
        for suffix in ["", "?tab=invalid"] {
            let route: Route = format!("{prefix}{suffix}").parse().unwrap();
            assert_eq!(
                card_detail_tab_from_route(&route),
                CardDetailContentTab::Description
            );
        }
    }
    assert_eq!(
        card_task_route_with_tab(&Route::Kanban, CardDetailContentTab::Discussion),
        None
    );
}

#[test]
fn card_detail_share_link_carries_current_tab() {
    assert_eq!(
        strand_detail_deep_link_path_with_tab(
            "ak:space:ops",
            "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg",
            CardDetailContentTab::Discussion
        ),
        "/kanban/ak:space:ops/task/ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg?tab=discussion"
    );
}

#[test]
fn route_card_strand_id_reads_task_segment_only() {
    assert_eq!(
        route_card_strand_id(&Route::KanbanTask {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            task_id: "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned(),
            tab: "description".to_owned(),
        }),
        Some("ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned())
    );
    assert_eq!(
        route_card_strand_id(&Route::KanbanBoardTask {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            board_id: "ak:space:board".to_owned(),
            task_id: "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned(),
            tab: "description".to_owned(),
        }),
        Some("ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned())
    );
    assert_eq!(route_card_strand_id(&Route::Kanban), None);
}

#[test]
fn route_board_id_reads_board_segment_only() {
    let board = "ak:space:AaDn_ypTG8vV4ToKfz6JtG2xnepF9QDlafPZCT-UYPyR";
    let parsed = arkret_sdk::SpaceId::new(board).ok();
    assert_eq!(
        route_board_id(&Route::KanbanBoard {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            board_id: board.to_owned(),
        }),
        parsed
    );
    assert_eq!(
        route_board_id(&Route::KanbanBoardTask {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            board_id: board.to_owned(),
            task_id: "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned(),
            tab: "description".to_owned(),
        }),
        parsed
    );
    // The board-less routes carry no board id — it is resolved from
    // the projection on arrival.
    assert_eq!(
        route_board_id(&Route::KanbanTask {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            task_id: "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned(),
            tab: "description".to_owned(),
        }),
        None
    );
    assert_eq!(
        route_board_id(&Route::KanbanRealm {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
        }),
        None
    );
}

/// The URL segment is untrusted: a holder-local operation id (or any malformed
/// value) must fail closed to `None` instead of entering the Board selection.
#[test]
fn route_board_id_fails_closed_on_non_space_id_segments() {
    let route_with = |board_id: &str| Route::KanbanBoard {
        realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
        board_id: board_id.to_owned(),
    };
    assert_eq!(route_board_id(&route_with("")), None);
    assert_eq!(
        route_board_id(&route_with("01a01bdd-804b-7ad0-bee8-194898437ad7")),
        None,
        "a pending create's holder-local id is never a Board route"
    );
    assert_eq!(route_board_id(&route_with("ak:space:board")), None);
    assert_eq!(
        route_board_id(&route_with(
            "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"
        )),
        None
    );
}

#[test]
fn kanban_board_route_carries_board_or_falls_back() {
    assert_eq!(
        kanban_board_route(
            "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U",
            "ak:space:board"
        ),
        Route::KanbanBoard {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            board_id: "ak:space:board".to_owned(),
        }
    );
    assert_eq!(
        kanban_board_route("ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U", ""),
        Route::KanbanRealm {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
        }
    );
}

#[test]
fn kanban_card_task_route_carries_board_or_falls_back() {
    assert_eq!(
        kanban_card_task_route(
            "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U",
            "ak:space:board",
            "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"
        ),
        Route::KanbanBoardTask {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            board_id: "ak:space:board".to_owned(),
            task_id: "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned(),
            tab: "description".to_owned(),
        }
    );
    assert_eq!(
        kanban_card_task_route(
            "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U",
            "",
            "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg"
        ),
        Route::KanbanTask {
            realm_id: "ak:realm:At9cQzHAltYPBAr08k50aWUnPgEYe-038vPA2q3wBT5U".to_owned(),
            task_id: "ak:strand:ARLfbkLnSkVpiiEUORJ1StQffis7S7-xfOV6V1_PuAPg".to_owned(),
            tab: "description".to_owned(),
        }
    );
}

#[test]
fn find_card_by_strand_id_matches_card_or_primary_strand() {
    let columns = seed_columns();
    assert_eq!(
        find_card_by_strand_id(&columns, DEMO_STRAND_LEGAL_REVIEW_ID).map(|card| card.title),
        Some("Legal review for public beta".to_owned())
    );
    assert_eq!(
        find_card_by_strand_id(&columns, DEMO_STRAND_REVIEW_DISCUSSION_ID).map(|card| card.id),
        Some(DEMO_STRAND_LEGAL_REVIEW_ID.to_owned())
    );
}

#[test]
fn open_pending_card_editor_resolves_its_receipt_without_rebasing_accepted_edits() {
    let local_id = "0196419b-0000-7000-8000-000000000001";
    let event_id =
        arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [0x23; 32]);
    let strand_id = arkret_sdk::StrandId::from_event_id(&event_id);
    let pending = test_card(local_id, "U");
    let mut accepted = pending.clone();
    accepted.id = strand_id.to_string();
    accepted.primary_strand_id = strand_id.to_string();
    accepted.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([1; 32]),
        stream_position: 1,
    });
    let mut columns = seed_columns();
    columns[0].cards = vec![accepted.clone()];
    let receipt = RawOperationRecord {
        operation_id: local_id.to_owned(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.create",
            "event_id": event_id,
            "local_temporary_target_ref": local_id,
            "write_state": "synced"
        }),
    };
    assert_eq!(
        selected_card_projection_update(&pending, &columns, &[], true),
        None,
        "a visible projection alone cannot promote a holder-local handle"
    );
    assert!(card_detail_write_ready(&accepted));
    let mut incomplete = accepted.clone();
    incomplete.state = CardState::Accepted;
    incomplete.authoring_basis = None;
    columns[0].cards = vec![incomplete.clone()];
    assert!(!card_detail_write_ready(&incomplete));
    assert_eq!(
        selected_card_projection_update(&pending, &columns, std::slice::from_ref(&receipt), true),
        None,
        "a canonical identity alone is not an editable accepted current"
    );
    columns[0].cards = vec![accepted.clone()];
    assert_eq!(
        selected_card_projection_update(&pending, &columns, &[receipt], true),
        Some(accepted.clone())
    );
    assert_eq!(
        selected_card_projection_update(&incomplete, &columns, &[], true),
        Some(accepted.clone()),
        "an editor opened after ID acceptance still waits for its first complete basis"
    );
    let mut pending_receipt = accepted.clone();
    pending_receipt.state = CardState::Accepted;
    assert!(!card_detail_write_ready(&pending_receipt));
    columns[0].cards[0].description = "do not rebase captured content".to_owned();
    assert_eq!(
        selected_card_projection_update(&pending_receipt, &columns, &[], true),
        Some(accepted.clone()),
        "receipt state settles without replacing the captured value/source"
    );
    columns[0].cards[0]
        .authoring_basis
        .as_mut()
        .unwrap()
        .stream_position = 2;
    assert_eq!(
        selected_card_projection_update(&pending_receipt, &columns, &[], true),
        None,
        "a new source cannot settle an older captured editor basis"
    );
    columns[0].cards[0].description = "remote replacement".to_owned();
    assert_eq!(
        selected_card_projection_update(&accepted, &columns, &[], true),
        None,
        "an accepted editor keeps its captured source/value"
    );
    assert_eq!(
        selected_card_projection_update(&accepted, &columns, &[], false),
        Some(columns[0].cards[0].clone())
    );
}

#[test]
fn detail_refresh_retains_content_without_retaining_write_authority() {
    let mut current = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    current.description_body = "saved description".to_owned();
    current.synthesis = "saved synthesis".to_owned();
    current.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([1; 32]),
        stream_position: 1,
    });
    let mut columns = seed_columns();
    columns[0].cards = vec![current.clone()];
    install_current_card_sources(&mut columns, &[], &[], &[], None, "");
    let mut refreshing = columns[0].cards[0].clone();
    assert!(refreshing.description_body.is_empty());
    retain_selected_card_presentation(&current, &mut refreshing);
    assert_eq!(refreshing.description_body, "saved description");
    assert_eq!(refreshing.synthesis, "saved synthesis");
    assert!(refreshing.authoring_basis.is_none());
    assert!(!card_detail_write_ready(&refreshing));

    let mut replacement = current.clone();
    replacement.description_body.clear();
    replacement.synthesis.clear();
    replacement
        .authoring_basis
        .as_mut()
        .unwrap()
        .stream_position = 2;
    retain_selected_card_presentation(&refreshing, &mut replacement);
    assert!(replacement.description_body.is_empty());
    assert!(replacement.synthesis.is_empty());
    assert!(card_detail_write_ready(&replacement));

    let mut queued = current.clone();
    queued.authoring_basis = None;
    queued.state = CardState::Queued;
    queued.description_body = "next local draft".to_owned();
    retain_selected_card_presentation(&current, &mut queued);
    assert_eq!(queued.description_body, "next local draft");
}

#[test]
fn selected_card_refresh_does_not_publish_an_unchanged_retained_presentation() {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    let mut current = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    current.description_body = "saved description".to_owned();
    current.synthesis = "saved synthesis".to_owned();
    current.authoring_basis = None;
    current.state = CardState::Quarantined;
    let mut columns = seed_columns();
    let mut replacement = current.clone();
    replacement.description_body.clear();
    replacement.synthesis.clear();
    columns[0].cards = vec![replacement.clone()];
    let app = glory::ui::App::memory();
    let scope = app.scope();
    let selected = scope.cage(Some(current.clone()));
    let renders = Rc::new(Cell::new(0));
    let observed = Rc::new(RefCell::new(None));
    {
        let renders = renders.clone();
        let observed = observed.clone();
        scope.effect(move || {
            *observed.borrow_mut() = selected.get();
            renders.set(renders.get() + 1);
        });
    }
    app.flush().unwrap();
    for _ in 0..4 {
        sync_selected_card_from_columns(selected, &columns, &[], false, true);
        app.flush().unwrap();
    }
    assert_eq!(
        renders.get(),
        1,
        "retaining identical presentation must not wake its subscribed reconciliation effect"
    );
    assert_eq!(observed.borrow().as_ref(), Some(&current));
    assert!(!card_detail_write_ready(
        observed.borrow().as_ref().unwrap()
    ));

    // A genuinely new complete accepted basis still publishes and replaces old content.
    replacement.state = CardState::Synced;
    replacement.authoring_basis = Some(arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
        stream_position: 3,
    });
    columns[0].cards = vec![replacement.clone()];
    sync_selected_card_from_columns(selected, &columns, &[], false, true);
    app.flush().unwrap();
    assert_eq!(renders.get(), 2);
    assert_eq!(observed.borrow().as_ref(), Some(&replacement));
    assert!(card_detail_write_ready(observed.borrow().as_ref().unwrap()));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn live_route_tab_updates_same_page_node_without_another_store_revision() {
    use glory::render::Props;
    let app = glory::App::memory();
    let directory = tempfile::Builder::new()
        .prefix("kanban-tab-route-")
        .tempdir()
        .unwrap();
    let context = crate::presentation::InksonContext::new(
        app.scope(),
        crate::presentation::BootState {
            config_store: crate::config::LocalConfigStore::with_path(
                directory.path().join("config.json"),
            ),
            config: crate::config::ClientConfig::default(),
            state_store: crate::presentation::SharedStateStore::new(
                crate::state::LocalStateStore::with_path(directory.path().join("state.json")),
            ),
            initial_credential: String::new(),
            realm_tree_nodes: vec![],
        },
        Route::KanbanTask {
            realm_id: TEST_REALM_ID.into(),
            task_id: "ak:strand:AVFSR4O2uTcP6zGsyewp0OdaGeDZBXQAUZ9VIEKLSXYo".into(),
            tab: "description".into(),
        },
        |_| Box::pin(std::future::pending()),
    );
    let selected = app.scope().cage(CardDetailContentTab::Description);
    app.scope().effect({
        let context = context.clone();
        move || {
            let tab = card_detail_tab_from_current_route(&context);
            if selected.get_untracked() != tab {
                selected.revise(|value| *value = tab);
            }
        }
    });
    app.mount(
        glory::ui::text().content(
            app.scope()
                .bond(move || card_detail_tab_slug(selected.get()).to_owned()),
        ),
    )
    .unwrap();
    app.flush().unwrap();
    let node = app.tree().roots()[0];
    let owners = app.stats().owners;
    for expected in [
        CardDetailContentTab::Synthesis,
        CardDetailContentTab::Discussion,
        CardDetailContentTab::Description,
    ] {
        context
            .route
            .revise(|route| *route = card_task_route_with_tab(route, expected).unwrap());
        app.flush().unwrap();
        assert_eq!(selected.get_untracked(), expected);
        assert_eq!(app.tree().roots(), &[node]);
        assert_eq!(app.stats().owners, owners);
        assert!(
            matches!(app.tree().node(node).unwrap().descriptor.view().props, Props::Text(text) if text.content == card_detail_tab_slug(expected))
        );
    }
}
