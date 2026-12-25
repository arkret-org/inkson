use super::*;

#[test]
fn markdown_drafts_and_typed_patches_preserve_source_whitespace_and_unicode() {
    let source = "    code\n\nUnicode e\u{301} 🙂  \n\n";
    let mut current = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    current.description_body = source.trim().to_owned();
    current.synthesis = source.trim().to_owned();
    for (scope, path) in [
        (CardEditScope::Description, KANBAN_CONTENT_PATH),
        (CardEditScope::Synthesis, KANBAN_SYNTHESIS_CONTENT_PATH),
    ] {
        let (draft, revision) = card_detail_draft_for_edit_scope(
            &current,
            scope,
            &[],
            None,
            "",
            "",
            source,
            source,
            "",
            "",
            "",
        );
        let patch = card_detail_update_patch(&current, &draft).unwrap();
        assert_eq!(patch[path]["value"]["body"], source);
        if scope == CardEditScope::Synthesis {
            assert_eq!(revision.as_deref(), Some(source));
        }
    }
}

#[test]
fn synthesis_entry_boundaries_preserve_code_blocks_headings_and_edge_whitespace() {
    let first = "    indented code\n\nTitle\n---\n\n```markdown\n\n---\n\n```\n\nTail  \n";
    let second = "\n# Next\n\n- [ ] task  \n\n";
    let bodies = vec![first.to_owned(), second.to_owned()];
    let joined = join_synthesis_entry_bodies(bodies.clone());
    assert_eq!(
        split_synthesis_entry_bodies_preserving(&joined, &bodies),
        bodies
    );
    assert_eq!(split_synthesis_entry_bodies(&joined), vec![joined.clone()]);
    assert_eq!(split_synthesis_entry_bodies(first), vec![first]);
    assert_eq!(join_synthesis_entry_bodies(vec!["  \n".into()]), "  \n");
}

#[test]
fn known_synthesis_entry_keeps_its_own_thematic_breaks_in_mixed_history() {
    let source = "    code\n\n# Markdown synthesis\n\n---\n\nTail  \n\n";
    let bodies = vec!["Previously projected entry".to_owned(), source.to_owned()];
    let joined = join_synthesis_entry_bodies(bodies.clone());
    assert_eq!(
        split_synthesis_entry_bodies_preserving(&joined, &[source.to_owned()]),
        bodies,
    );
}

#[test]
fn synthesis_history_preserves_explicit_source_and_does_not_restore_cleared_content() {
    let source = "    code\n\n# Markdown\n\n---\n\nTail  \n\n";
    let mut card = test_card(DEMO_STRAND_LEGAL_REVIEW_ID, "U");
    card.synthesis = source.to_owned();
    let record = |id: &str, body: &str, created_at: &str| RawOperationRecord {
        operation_id: id.to_owned(),
        realm_id: Some(TEST_REALM_ID.to_owned()),
        received_at: created_at.parse::<arkret_canonical::Timestamp>().unwrap(),
        payload: json!({
            "kind": "ak.strand.update", "operation_id": id,
            "created_at": created_at, "write_state": "queued",
            "synthesis_entry_id": "entry", "synthesis_revision_body": body,
            "body": {"strand_id": card.id, "patch": {
                "tracks.synthesis.content": content_patch_value(body)
            }}
        }),
    };
    let first = record("first", source, "2026-05-22T10:00:00.000Z");
    let cleared = record("cleared", "", "2026-05-22T11:00:00.000Z");
    let entries = card_synthesis_track_entries(
        &card,
        std::slice::from_ref(&first),
        &LocalStateStore::default(),
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].body, source);
    assert_eq!(entries[0].revisions[0].body, source);
    card.synthesis.clear();
    // Pending nonempty writes still take precedence over a stale empty Current.
    assert_eq!(
        card_synthesis_track_entries(
            &card,
            std::slice::from_ref(&first),
            &LocalStateStore::default()
        )[0]
        .body,
        source
    );
    assert!(
        card_synthesis_track_entries(&card, &[first, cleared], &LocalStateStore::default())
            .is_empty()
    );
}

#[test]
fn sparse_and_dense_board_edits_preserve_untouched_cards_and_operation_order() {
    for count in [100usize, 1_000] {
        let mut columns = seed_columns();
        columns[0].cards = (0..count)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                let id = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    bytes,
                ));
                test_card(id.as_str(), "U")
            })
            .collect();
        for pending in [1, 100] {
            let edits = (0..pending)
                .map(|i| RawOperationRecord {
                    operation_id: format!("save-{i}"),
                    realm_id: Some(TEST_REALM_ID.to_owned()),
                    received_at: arkret_canonical::Timestamp::now(),
                    payload: json!({
                        "kind":"ak.strand.update", "write_state":"queued",
                        "body":{"strand_id":columns[0].cards[count - 1 - (i / 2)].id,
                            "patch":{"metadata.title":{"$op":"set","value":format!("edit-{i}")}}}
                    }),
                })
                .collect::<Vec<_>>();
            let displayed = overlay_pending_card_updates(columns.clone(), &edits, &[], None);
            for (offset, card) in displayed[0].cards.iter().rev().enumerate() {
                if offset * 2 < pending {
                    assert_eq!(
                        card.title,
                        format!("edit-{}", (offset * 2 + 1).min(pending - 1))
                    );
                } else {
                    assert_eq!(card.title, "test");
                }
            }
        }
    }
}

#[test]
fn saved_card_content_never_rolls_back_between_receipt_backfill_and_current() {
    let id = DEMO_STRAND_LEGAL_REVIEW_ID;
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_sdk::RealmId::new(TEST_REALM_ID).unwrap(),
    };
    let revision = |position| arkret_wire::CurrentRevision {
        commit_id: arkret_wire::StreamCommitId::from_digest([position as u8; 32]),
        stream_position: position,
    };
    let current = |position, value: Value| arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::Strand {
            strand_id: arkret_sdk::StrandId::new(id).unwrap(),
        },
        revision: revision(position),
        value,
    };
    for previous in ["", "before edit"] {
        let mut card = test_card(id, "U");
        card.description_body = previous.to_owned();
        card.synthesis = previous.to_owned();
        card.authoring_basis = Some(revision(1));
        let mut columns = seed_columns();
        columns[0].cards = vec![card.clone()];
        let mut record = RawOperationRecord {
            operation_id: "pending-save".to_owned(),
            realm_id: Some(TEST_REALM_ID.to_owned()),
            received_at: arkret_canonical::Timestamp::now(),
            payload: json!({
                "kind": "ak.strand.update", "write_state": "queued",
                "body": {"strand_id": id, "patch": {
                    "content": content_patch_value("after edit"),
                    "tracks.synthesis.content": content_patch_value("after edit"),
                }},
            }),
        };
        let old = vec![current(1, json!({"id": id}))];
        for (state, expected, has_commit) in [
            ("queued", CardState::Queued, false),
            ("pending", CardState::Submitted, false),
            ("accepted", CardState::Accepted, true),
            ("effective", CardState::Accepted, true),
            ("synced", CardState::Accepted, true),
        ] {
            record.payload["write_state"] = json!(state);
            if has_commit {
                record.payload["card_display_commit"] = json!({
                    "stream_ref": stream, "revision": revision(2),
                });
            }
            let displayed =
                overlay_pending_card_updates(columns.clone(), &[record.clone()], &old, None);
            assert_eq!(
                displayed[0].cards[0].description_body, "after edit",
                "{state}"
            );
            assert_eq!(displayed[0].cards[0].synthesis, "after edit", "{state}");
            assert_eq!(
                displayed[0].cards[0].state, expected,
                "an existing Strand does not confirm its next edit: {state}"
            );
            assert_native_badge(displayed[0].cards[0].state, expected);
            assert!(card_detail_edit_ready(&displayed[0].cards[0]));
            assert!(!card_detail_write_ready(&displayed[0].cards[0]));
        }
        let duplicates = [current(1, json!({"id": id})), current(2, json!({"id": id}))];
        let ambiguous = overlay_pending_card_updates(
            columns.clone(),
            std::slice::from_ref(&record),
            &duplicates,
            None,
        );
        assert_eq!(ambiguous[0].cards[0].description_body, previous);

        let mut repeated = columns.clone();
        repeated[0].cards.push(card.clone());
        repeated.push(repeated[0].clone());
        let last = repeated.len() - 1;
        let displayed =
            overlay_pending_card_updates(repeated, std::slice::from_ref(&record), &old, None);
        for column in [0, last] {
            assert_eq!(displayed[column].cards[0].description_body, "after edit");
            assert_eq!(displayed[column].cards[1].description_body, previous);
            assert!(displayed[column].cards.iter().all(|card| card.state == CardState::Accepted && card.authoring_basis.is_none()));
        }

        let missing = overlay_pending_card_updates(columns.clone(), &[record.clone()], &[], None);
        assert_eq!(missing[0].cards[0].description_body, "after edit");

        card.description_body = "after edit".to_owned();
        card.synthesis = "after edit".to_owned();
        card.state = CardState::Accepted;
        card.authoring_basis = Some(revision(2));
        columns[0].cards = vec![card];
        let caught_up = vec![current(2, json!({"id": id}))];
        let settled =
            overlay_pending_card_updates(columns.clone(), &[record.clone()], &caught_up, None);
        assert_eq!(settled[0].cards[0].description_body, "after edit");
        assert_eq!(settled[0].cards[0].state, CardState::Synced);
        assert!(card_detail_write_ready(&settled[0].cards[0]));
        assert!(card_detail_edit_ready(&settled[0].cards[0]));

        columns[0].cards[0].description_body = "newer remote edit".to_owned();
        let newer = vec![current(3, json!({"id": id}))];
        let displayed =
            overlay_pending_card_updates(columns.clone(), &[record.clone()], &newer, None);
        assert_eq!(displayed[0].cards[0].description_body, "newer remote edit");

        record.payload["write_state"] = json!("failed");
        let failed = overlay_pending_card_updates(columns.clone(), &[record.clone()], &old, None);
        assert_eq!(failed[0].cards[0].description_body, "newer remote edit");
        record.payload["write_state"] = json!("accepted");
        let unavailable = vec![current(2, Value::Null)];
        columns[0].cards[0].description_body.clear();
        let displayed = overlay_pending_card_updates(columns, &[record], &unavailable, None);
        assert!(displayed[0].cards[0].description_body.is_empty());
    }
}

#[test]
fn save_requires_mls_only_when_the_actual_patch_encrypts_private_values() {
    let mut current = test_card(
        "ak:strand:AYn5t7vVVEpjWpz-OryzuNs9zqzSHqMj2K5GK36I3Z5Q",
        "U",
    );
    current.security_encrypted = Some(true);
    let mut draft = card_detail_draft_from_card(&current);
    draft.title = "Public title only".to_owned();
    assert!(!card_detail_patch_needs_encryption(&current, &draft).unwrap());
    draft.description_body = "Private description".to_owned();
    assert!(card_detail_patch_needs_encryption(&current, &draft).unwrap());
    draft.title.clear();
    assert!(card_detail_patch_needs_encryption(&current, &draft).is_err());
}

/// Canonical content patch op shared by Description and Synthesis values. The
/// owning path, not the ContentBlock shape, determines which surface it edits.
fn content_patch_value(body: &str) -> serde_json::Value {
    json!({
        "$op": "set",
        "value": { "kind": "ak.content.text", "format": "markdown", "body": body }
    })
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sidecar_private_editor_rejects_realm_scoped_image_uploads() {
    let error = markdown_editor_upload_via_api(
        "http://127.0.0.1:1",
        "unused".to_owned(),
        TEST_REALM_ID,
        false,
        &json!({
            "content_base64": "cHJpdmF0ZQ==",
            "media_type": "image/png"
        }),
    )
    .await
    .unwrap_err();

    assert_eq!(
        error,
        "image upload is unavailable for this encrypted scope"
    );
}

#[test]
fn sidecar_transition_suspends_only_track_edits_without_mixing_drafts() {
    let private = suspend_track_edit(
        CardEditScope::Synthesis,
        "private draft".to_owned(),
        Some("private-entry".to_owned()),
    )
    .unwrap();

    assert_eq!(private.scope, CardEditScope::Synthesis);
    assert_eq!(private.synthesis, "private draft");
    assert_eq!(
        private.synthesis_target_id.as_deref(),
        Some("private-entry")
    );
    assert!(suspend_track_edit(CardEditScope::Summary, "summary".to_owned(), None).is_none());
    assert!(suspend_track_edit(CardEditScope::Calendar, String::new(), None).is_none());
}

#[test]
fn content_tab_switch_retargets_only_content_editors() {
    assert_eq!(
        content_edit_scope_for_tab(
            true,
            CardEditScope::Description,
            CardDetailContentTab::Synthesis,
        ),
        Some(CardEditScope::Synthesis)
    );
    assert_eq!(
        content_edit_scope_for_tab(
            true,
            CardEditScope::Synthesis,
            CardDetailContentTab::Description,
        ),
        Some(CardEditScope::Description)
    );
    assert_eq!(
        content_edit_scope_for_tab(
            true,
            CardEditScope::Synthesis,
            CardDetailContentTab::Discussion,
        ),
        None
    );
    assert_eq!(
        content_edit_scope_for_tab(
            true,
            CardEditScope::Summary,
            CardDetailContentTab::Synthesis,
        ),
        None
    );
    assert_eq!(
        content_edit_scope_for_tab(
            false,
            CardEditScope::Description,
            CardDetailContentTab::Synthesis,
        ),
        None
    );
}

#[test]
fn local_card_update_overlay_replays_queued_summary_and_content_on_top_of_projection() {
    // Simulate: server projection returns the pre-edit card; the user
    // had queued a ak.strand.update locally that bumped summary + content.
    // After page refresh, the overlay must re-apply that patch so the
    // user doesn't see their edits silently disappear.
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.title = "old title".to_owned();
    card.description = "old summary".to_owned();
    card.description_body = "old description".to_owned();
    card.synthesis = "old synthesis".to_owned();
    let columns = vec![KanbanColumn {
        id: "ak:space:list-a".to_owned(),
        title: "A".to_owned(),
        rank: "U".to_owned(),
        cards: vec![card],
        state: SpaceContainerLifecycleState::Active,
    }];
    let queued = RawOperationRecord {
        operation_id: "op-1".to_owned(),
        realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.update",
            "operation_id": "op-1",
            "write_state": "queued",
            "body": {
                "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
                "patch": {
                    "metadata.title": { "$op": "set", "value": "new title" },
                    "metadata.summary": { "$op": "set", "value": "new summary" },
                    "content": content_patch_value("new description"),
                    "tracks.synthesis.content": content_patch_value("new synthesis"),
                },
            },
        }),
    };
    for keep_new_field in [false, true] {
        let mut retired = queued.clone();
        let body = retired.payload["body"].as_object_mut().unwrap();
        let strand_id = body["strand_id"].clone();
        if !keep_new_field {
            body.remove("strand_id");
        }
        body.insert("target_ref".to_owned(), strand_id);
        let untouched = overlay_local_card_update_records(columns.clone(), &[retired], None);
        assert_eq!(untouched[0].cards[0].title, "old title");
        assert_eq!(untouched[0].cards[0].description_body, "old description");
        assert_eq!(untouched[0].cards[0].synthesis, "old synthesis");
    }
    let overlaid = overlay_local_card_update_records(columns, &[queued], None);
    let card = &overlaid[0].cards[0];
    assert_eq!(card.title, "new title");
    assert_eq!(card.description, "new summary");
    assert_eq!(card.description_body, "new description");
    assert_eq!(card.synthesis, "new synthesis");
    assert_eq!(card.state, CardState::Queued);
}

#[test]
fn terminally_failed_card_update_never_overlays_the_projection() {
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.title = "accepted title".to_owned();
    let columns = vec![KanbanColumn {
        id: "ak:space:list-a".to_owned(),
        title: "A".to_owned(),
        rank: "U".to_owned(),
        cards: vec![card],
        state: SpaceContainerLifecycleState::Active,
    }];
    let failed = RawOperationRecord {
        operation_id: "op-failed".to_owned(),
        realm_id: None,
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.update",
            "write_state": "failed",
            "body": {
                "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
                "patch": {
                    "metadata.title": { "$op": "set", "value": "rejected title" }
                }
            }
        }),
    };

    let overlaid = overlay_local_card_update_records(columns, &[failed], None);
    assert_eq!(overlaid[0].cards[0].title, "accepted title");
    assert_eq!(overlaid[0].cards[0].state, CardState::Synced);
}

#[test]
fn authored_card_update_uses_the_closed_typed_patch_without_causal_coordinates() {
    let cid = arkret_sdk::StreamCommitId::from_digest([7; 32]);
    let operation = build_card_detail_update_operation(
        TEST_REALM_ID,
        "ak:did_core:web:alice.example",
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        json!({"metadata.title": {"$op": "set", "value": "new"}}),
        Some(cid.clone()),
        None,
    )
    .unwrap();

    assert_eq!(
        operation.payload()["strand_id"],
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ"
    );
    assert_eq!(operation.payload()["expected_commit_id"], json!(cid));
    assert_eq!(
        operation.payload()["patch"]["metadata.title"]["value"],
        "new"
    );
}

#[test]
fn overlay_local_card_update_records_clears_due_from_fields_replacement() {
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.due = "2026-06-11".to_owned();
    let columns = vec![KanbanColumn {
        id: "ak:space:list-a".to_owned(),
        title: "A".to_owned(),
        rank: "U".to_owned(),
        cards: vec![card],
        state: SpaceContainerLifecycleState::Active,
    }];
    let queued = RawOperationRecord {
        operation_id: "op-clear-due".to_owned(),
        realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
        received_at: arkret_canonical::Timestamp::now(),
        payload: json!({
            "kind": "ak.strand.update",
            "operation_id": "op-clear-due",
            "write_state": "queued",
            "body": {
                "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
                "patch": {
                    "metadata.fields": {
                        "$op": "set",
                        "value": { "labels": [] }
                    },
                },
            },
        }),
    };
    let overlaid = overlay_local_card_update_records(columns, &[queued], None);
    assert!(overlaid[0].cards[0].due.is_empty());
}

#[test]
fn card_synthesis_track_entries_preserve_append_history() {
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.synthesis = "second synthesis".to_owned();
    card.created_by = "ak:did_core:web:acme.example:users:alice".to_owned();
    card.created_at = "2026-05-22T09:00:00.000Z".to_owned();
    card.updated_at = "2026-05-22T11:00:00.000Z".to_owned();
    let received_at = |value: &str| value.parse::<arkret_canonical::Timestamp>().unwrap();
    let raw_operations = vec![
        RawOperationRecord {
            operation_id: "op-1".to_owned(),
            realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
            received_at: received_at("2026-05-22T10:00:00.000Z"),
            payload: json!({
                "kind": "ak.strand.update",
                "operation_id": "op-1",
                "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:acme.example:users:alice","station_id":"ak:did_core:web:principal.example"}},
                "created_at": "2026-05-22T10:00:00.000Z",
                "write_state": "queued",
                "body": {
                    "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
                    "patch": {
                        "tracks.synthesis.content": content_patch_value("first synthesis")
                    }
                }
            }),
        },
        RawOperationRecord {
            operation_id: "op-2".to_owned(),
            realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
            received_at: received_at("2026-05-22T11:00:00.000Z"),
            payload: json!({
                "kind": "ak.strand.update",
                "operation_id": "op-2",
                "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:acme.example:users:bob","station_id":"ak:did_core:web:principal.example"}},
                "created_at": "2026-05-22T11:00:00.000Z",
                "write_state": "queued",
                "body": {
                    "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
                    "patch": {
                        "tracks.synthesis.content": content_patch_value("second synthesis")
                    }
                }
            }),
        },
    ];

    let entries = card_synthesis_track_entries(&card, &raw_operations, &LocalStateStore::default());
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].body, "second synthesis");
    assert_eq!(entries[0].author_label, "ak:did_core:web:...sers:bob");
    assert_eq!(entries[0].timestamp_label, "2026-05-22 11:00");
    assert!(entries[0].edited);
    assert_eq!(entries[0].revisions.len(), 2);
    assert_eq!(entries[0].revisions[0].body, "first synthesis");
    assert_eq!(
        entries[0].revisions[0].author_label,
        "ak:did_core:web:...rs:alice"
    );
    assert_eq!(entries[0].revisions[1].body, "second synthesis");
}

#[test]
fn card_synthesis_track_entries_replay_full_set_events_without_reattributing_history() {
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.synthesis = join_synthesis_entry_bodies(vec![
        "alice synthesis".to_owned(),
        "bob synthesis".to_owned(),
    ]);
    card.created_by = "ak:did_core:web:acme.example:users:alice".to_owned();
    card.created_at = "2026-05-22T09:00:00.000Z".to_owned();
    card.updated_by = "ak:did_core:web:acme.example:users:bob".to_owned();
    card.updated_at = "2026-05-22T11:00:00.000Z".to_owned();
    let received_at = |value: &str| value.parse::<arkret_canonical::Timestamp>().unwrap();
    let raw_operations = vec![
        RawOperationRecord {
            operation_id: "op-1".to_owned(),
            realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
            received_at: received_at("2026-05-22T10:00:00.000Z"),
            payload: json!({
                "kind": "ak.strand.update",
                "operation_id": "op-1",
                "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:acme.example:users:alice","station_id":"ak:did_core:web:principal.example"}},
                "created_at": "2026-05-22T10:00:00.000Z",
                "write_state": "synced",
                "body": {
                    "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
                    "patch": {
                        "tracks.synthesis.content": content_patch_value("alice synthesis")
                    }
                }
            }),
        },
        RawOperationRecord {
            operation_id: "op-2".to_owned(),
            realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
            received_at: received_at("2026-05-22T11:00:00.000Z"),
            payload: json!({
                "kind": "ak.strand.update",
                "operation_id": "op-2",
                "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:acme.example:users:bob","station_id":"ak:did_core:web:principal.example"}},
                "created_at": "2026-05-22T11:00:00.000Z",
                "write_state": "synced",
                "body": {
                    "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
                    "patch": {
                        "tracks.synthesis.content": content_patch_value("alice synthesis\n\n---\n\nbob synthesis")
                    }
                }
            }),
        },
    ];

    let entries = card_synthesis_track_entries(&card, &raw_operations, &LocalStateStore::default());

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].body, "alice synthesis");
    assert_eq!(entries[0].author_label, "ak:did_core:web:...rs:alice");
    assert_eq!(entries[1].body, "bob synthesis");
    assert_eq!(entries[1].author_label, "ak:did_core:web:...sers:bob");
}

#[test]
fn local_event_sourced_ops_recover_authors_without_per_tab_backfill() {
    // Option B, event-sourced: the synthesis track is projected straight from
    // the LOCAL `raw_operations` log. The per-realm events engine folds the
    // full realm history into that log via `kanban_operations_from_events`
    // (the same ingest funnel `realm_events_engine` uses), each
    // `ak.strand.update` carrying its authoritative per-event `actor_id`. So
    // multi-author attribution is recovered from local state with NO per-tab
    // realm backfill.
    let strand_id = "ak:strand:AV624IkuHj3HmxAYE6uyYmBa4Est3gGGdnOsjn71z5L2";
    let mut card = test_card(strand_id, "U");
    card.synthesis = join_synthesis_entry_bodies(vec![
        "alice synthesis".to_owned(),
        "bob synthesis".to_owned(),
    ]);
    card.created_by = "ak:did_core:web:acme.example:users:alice".to_owned();
    card.created_at = "2026-05-22T09:00:00.000Z".to_owned();
    card.updated_by = "ak:did_core:web:acme.example:users:bob".to_owned();
    card.updated_at = "2026-05-22T11:00:00.000Z".to_owned();

    // Canonical realm events as `account.subscribe` / `events/subscribe`
    // deliver them, folded through the SAME funnel the engine ingests with.
    let history_events = vec![
        json!({
            "event_kind": "ak.strand.update",
            "event_id": "ak:event:AZUYAeUiTiKHqTOGKrrTfa2xZPZj09T6IRYuDuCNc9ZQ",
            "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:acme.example:users:alice","station_id":"ak:did_core:web:principal.example"}},
            "created_at": "2026-05-22T10:00:00.000Z",
            "realm_id": TEST_REALM_ID,
            "payload": {
                "strand_id": strand_id,
                "expected_synthesis_commit_id": null,
                "patch": { "tracks.synthesis.content": content_patch_value("alice synthesis") }
            }
        }),
        json!({
            "event_kind": "ak.strand.update",
            "event_id": "ak:event:AYiSAxDIS8PlP8d9iucotDVTdZ9-CahOJVw2Km3R38HU",
            "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:acme.example:users:bob","station_id":"ak:did_core:web:principal.example"}},
            "created_at": "2026-05-22T11:00:00.000Z",
            "realm_id": TEST_REALM_ID,
            "payload": {
                "strand_id": strand_id,
                "expected_synthesis_commit_id": arkret_sdk::StreamCommitId::from_digest([9; 32]),
                "patch": {
                    "tracks.synthesis.content": content_patch_value("alice synthesis\n\n---\n\nbob synthesis")
                }
            }
        }),
    ];
    let history_events =
        crate::state::projection::kanban_ops::sdk_events_from_values(&history_events);
    let local_ops = kanban_operations_from_events(&history_events);
    assert_eq!(
        local_ops.len(),
        2,
        "both strand.update events folded locally"
    );

    let entries = card_synthesis_track_entries(&card, &local_ops, &LocalStateStore::default());

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].body, "alice synthesis");
    assert_eq!(entries[0].author_label, "ak:did_core:web:...rs:alice");
    assert_eq!(entries[1].body, "bob synthesis");
    assert_eq!(entries[1].author_label, "ak:did_core:web:...sers:bob");

    // Without event history the projection is one Markdown document: a thematic
    // break cannot establish entry identity or author attribution.
    let fallback = card_synthesis_track_entries(&card, &[], &LocalStateStore::default());
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0].body, card.synthesis);
    assert!(
        fallback
            .iter()
            .all(|entry| entry.author_label == "Unknown author"),
        "without local ops a multi-author card falls back to Unknown author"
    );
}

#[test]
fn engine_ingest_dedupes_resent_strand_update_by_canonical_event_id() {
    // The engine re-folds overlapping history on every resubscribe. The store's
    // `upsert_raw_operation` keys accepted events by canonical Event id, and `synthesis_entries`
    // group/replay by entry id, so a re-delivered update must not double the
    // track. This is the event-sourced replacement for the old
    // history-merge dedup guarantee.
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.synthesis = "alice synthesis".to_owned();
    card.created_by = "ak:did_core:web:acme.example:users:alice".to_owned();
    card.created_at = "2026-05-22T09:00:00.000Z".to_owned();
    card.updated_by = "ak:did_core:web:acme.example:users:alice".to_owned();
    card.updated_at = "2026-05-22T10:00:00.000Z".to_owned();

    let event = json!({
        "kind": "ak.strand.update",
        "event_id": "ak:event:AZUYAeUiTiKHqTOGKrrTfa2xZPZj09T6IRYuDuCNc9ZQ",
        "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:acme.example:users:alice","station_id":"ak:did_core:web:principal.example"}},
        "created_at": "2026-05-22T10:00:00.000Z",
        "realm_id": "ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0",
        "payload": {
            "strand_id": "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
            "expected_synthesis_commit_id": null,
            "patch": { "tracks.synthesis.content": content_patch_value("alice synthesis") }
        }
    });

    let mut store = crate::state::isolated_store_for_tests("resent-strand-update");
    let events =
        crate::state::projection::kanban_ops::sdk_events_from_values(std::slice::from_ref(&event));
    // Fold the same event twice, as a resubscribe would.
    crate::sync_engine::ingest_kanban_projection_events(
        &mut store,
        "ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0",
        &events,
    );
    crate::sync_engine::ingest_kanban_projection_events(
        &mut store,
        "ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0",
        &events,
    );

    let raw_ops = store.load().raw_operations;
    assert_eq!(
        raw_ops.len(),
        1,
        "resent update deduped by canonical Event id"
    );

    let entries = card_synthesis_track_entries(&card, &raw_ops, &store);
    assert_eq!(entries.len(), 1, "no duplicate synthesis entry");
    assert_eq!(entries[0].body, "alice synthesis");
    assert_eq!(entries[0].author_label, "ak:did_core:web:...rs:alice");
}

#[test]
fn projection_synthesis_revision_uses_card_author_only_when_single_author() {
    // Single-author card (created_by == updated_by): the projection fallback
    // may confidently attribute the entry to that author.
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.synthesis = "bob synthesis".to_owned();
    card.created_by = "ak:did_core:web:acme.example:users:bob".to_owned();
    card.created_at = "2026-05-22T09:00:00.000Z".to_owned();
    card.updated_by = "ak:did_core:web:acme.example:users:bob".to_owned();
    card.updated_at = "2026-05-22T11:00:00.000Z".to_owned();

    let entries = card_synthesis_track_entries(&card, &[], &LocalStateStore::default());

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].body, "bob synthesis");
    assert_eq!(
        entries[0].actor_id,
        "ak:did_core:web:acme.example:users:bob"
    );
    assert_eq!(entries[0].author_label, "ak:did_core:web:...sers:bob");
    assert_eq!(entries[0].timestamp_label, "2026-05-22 11:00");
}

#[test]
fn projection_synthesis_revision_leaves_multi_author_card_unattributed() {
    // Multi-author card with no per-entry provenance (no raw ops, no fetched
    // history): the projection fallback must NOT guess `updated_by` for every
    // entry, which was the cross-member misattribution bug. It leaves the entry
    // unattributed ("Unknown author") instead, which option B then fills in by
    // fetching the strand event history on card open.
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.synthesis = "bob synthesis".to_owned();
    card.created_by = "ak:did_core:web:acme.example:users:alice".to_owned();
    card.created_at = "2026-05-22T09:00:00.000Z".to_owned();
    card.updated_by = "ak:did_core:web:acme.example:users:bob".to_owned();
    card.updated_at = "2026-05-22T11:00:00.000Z".to_owned();

    let entries = card_synthesis_track_entries(&card, &[], &LocalStateStore::default());

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].body, "bob synthesis");
    assert_eq!(entries[0].actor_id, "");
    assert_eq!(entries[0].author_label, "Unknown author");
}

#[test]
fn card_synthesis_author_prefers_cached_member_primary_handle() {
    let actor = "ak:did_core:web:auth.local.host:users:01kth8q1w1f9c9pt3a0zfvf6gb";
    let subject = "ak:did_core:web:auth.local.host:principals:alice";
    let digest = "sha256:abababababababababababababababababababababababababababababababab";
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.synthesis = "wqefqqwf".to_owned();
    card.created_by = actor.to_owned();

    let projection = json!({
        "realm_id": TEST_REALM_ID,
        "member_roster_entries": [{
            "actor_id": {"kind": "account", "account_id": {
                "principal_id": actor,
                "station_id": "ak:did_core:web:principal.example"
            }},
            "membership": "join",
            "subject_account_id": {
                "principal_id": subject,
                "station_id": "ak:did_core:web:principal.example"
            },
            "member_display_state_digest": digest
        }]
    });
    let rows = realm_member_roster(Some(&projection));
    let mut store = isolated_store_for_tests("synthesis-primary-handle");
    let subject_account = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(subject).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
    );
    store.save_member_handle_lookup(
        &subject_account,
        Some(TEST_REALM_ID.to_owned()),
        Some(digest.to_owned()),
        Some("abbc:auth.local.host".to_owned()),
        1,
        None,
        None,
    );
    let context = CardAuthorDisplayContext {
        realm_id: TEST_REALM_ID,
        member_rows: &rows,
    };

    let entries =
        card_synthesis_track_entries_with_author_context(&card, &[], &store, Some(context));

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].author_label, "abbc:auth.local.host");
    assert_ne!(
        entries[0].author_label,
        "01kth8q1w1f9c9pt3a0zfvf6gb:auth.local.host"
    );
}

/// The roster row must disclose `subject_account_id` for the cached Directory
/// handle to apply: `client-sync.md` §8.1 forbids using the Realm `actor_id`
/// as a handle-query subject, so the cache is addressed by the disclosed
/// account only.
#[test]
fn late_join_synthesis_author_resolves_handle_from_disclosed_subject_account() {
    let actor = "ak:did_core:webvh:zQmHistoricalAuthor";
    let mut card = test_card(
        "ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
        "U",
    );
    card.synthesis = "historical synthesis".to_owned();
    card.created_by = actor.to_owned();

    let digest = "sha256:abababababababababababababababababababababababababababababababab";
    let projection = json!({
        "realm_id": TEST_REALM_ID,
        "member_roster_entries": [{
            "actor_id": {"kind": "account", "account_id": {
                "principal_id": actor,
                "station_id": "ak:did_core:web:principal.example"
            }},
            "membership": "join",
            "subject_account_id": {
                "principal_id": actor,
                "station_id": "ak:did_core:web:principal.example"
            },
            "member_display_state_digest": digest
        }]
    });
    let rows = realm_member_roster(Some(&projection));
    let mut store = isolated_store_for_tests("late-join-synthesis-author");
    let subject_account = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new(actor).unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
    );
    store.save_member_handle_lookup(
        &subject_account,
        Some(TEST_REALM_ID.to_owned()),
        Some(digest.to_owned()),
        Some("alice:local.host".to_owned()),
        1,
        None,
        None,
    );
    let context = CardAuthorDisplayContext {
        realm_id: TEST_REALM_ID,
        member_rows: &rows,
    };

    let entries =
        card_synthesis_track_entries_with_author_context(&card, &[], &store, Some(context));

    assert_eq!(entries[0].author_label, "alice:local.host");
}

#[test]
fn synthesis_author_uses_the_same_persisted_self_handle_as_member_surfaces() {
    let actor = "ak:did_core:web:current-account.example";
    let did = "did:web:current-account.example";
    let mut card = test_card(
        "ak:strand:AF3DijehNxWqPlABWhHV2X7qV7ZeRCJQ7el0rZYaSQXs",
        "U",
    );
    card.synthesis = "shared identity resolution".to_owned();
    card.created_by = actor.to_owned();

    let projection = json!({
        "realm_id": TEST_REALM_ID,
        "member_roster_entries": [{
            "actor_id": {"kind": "account", "account_id": {
                "principal_id": actor,
                "station_id": "ak:did_core:web:principal.example"
            }},
            "membership": "join"
        }]
    });
    let rows = realm_member_roster(Some(&projection));
    let mut store = isolated_store_for_tests("synthesis-current-account-handle");
    store.switch_test_account(did);
    store.set_primary_handle_for_principal_id(actor, "alice:local.host");
    let context = CardAuthorDisplayContext {
        realm_id: TEST_REALM_ID,
        member_rows: &rows,
    };

    let entries =
        card_synthesis_track_entries_with_author_context(&card, &[], &store, Some(context));

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].author_label, "alice:local.host");
}

#[test]
fn synthesis_new_entry_keeps_projected_markdown_intact_without_entry_history() {
    let mut card = test_card(
        "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        "U",
    );
    card.synthesis = join_synthesis_entry_bodies(vec![
        "first active synthesis".to_owned(),
        "second active synthesis".to_owned(),
    ]);

    let entries = card_synthesis_track_entries(&card, &[], &LocalStateStore::default());
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].body, card.synthesis);

    let updated = synthesis_body_after_entry_edit(&entries, None, "third active synthesis");
    assert_eq!(
        updated,
        "first active synthesis\n\n---\n\nsecond active synthesis\n\n---\n\nthird active synthesis"
    );
}

#[test]
fn strand_participant_ids_filters_by_target_strand_and_pulls_unique_actors() {
    let ops = vec![
        RawOperationRecord {
            operation_id: "op-a".to_owned(),
            realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
            received_at: arkret_canonical::Timestamp::now(),
            payload: json!({
                "kind": "ak.strand.update",
                "body": {
                    "strand_id": "ak:strand:AOh8dxjVYDgM4sgWMvKYvKA-rHBR4-IIEc7fiwGJ7P1w",
                    "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:principal.example"}},
                },
            }),
        },
        // Same strand, different actor — both should appear.
        RawOperationRecord {
            operation_id: "op-b".to_owned(),
            realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
            received_at: arkret_canonical::Timestamp::now(),
            payload: json!({
                "kind": "ak.message.create",
                "body": {
                    "strand_id": "ak:strand:AOh8dxjVYDgM4sgWMvKYvKA-rHBR4-IIEc7fiwGJ7P1w",
                    // Canonical actor key only; forbidden `sender`
                    // fields are hard-rejected.
                    "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:bob.example","station_id":"ak:did_core:web:principal.example"}},
                },
            }),
        },
        // Different strand — must be excluded so we don't bleed
        // unrelated realm actors into the per-card participant list.
        RawOperationRecord {
            operation_id: "op-c".to_owned(),
            realm_id: Some("ak:realm:AhqX99K03QXK2MTH4KkLKdcUAjZEYYcxENCdxK3f6nN0".to_owned()),
            received_at: arkret_canonical::Timestamp::now(),
            payload: json!({
                "kind": "ak.strand.update",
                "body": {
                    "strand_id": "ak:strand:A4EpRDvQloG8EYOGEPnGhe1SLpxBiLQbOvlptwBvvPkA",
                    "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:carol.example","station_id":"ak:did_core:web:principal.example"}},
                },
            }),
        },
    ];
    let actor_ids = strand_participant_ids(
        &ops,
        "ak:strand:AOh8dxjVYDgM4sgWMvKYvKA-rHBR4-IIEc7fiwGJ7P1w",
    );
    assert_eq!(
        actor_ids,
        vec![
            crate::mls_api_helpers::local_account_actor_id("ak:did_core:web:alice.example")
                .unwrap()
                .to_string(),
            crate::mls_api_helpers::local_account_actor_id("ak:did_core:web:bob.example")
                .unwrap()
                .to_string(),
        ]
    );
    assert!(strand_participant_ids(&ops, "").is_empty());
    for kind in ["ak.strand.update", "ak.strand.tracks.update"] {
        for keep_new_field in [false, true] {
            let mut retired = ops[0].clone();
            retired.payload["kind"] = json!(kind);
            let body = retired.payload["body"].as_object_mut().unwrap();
            let strand_id = body["strand_id"].clone();
            if !keep_new_field {
                body.remove("strand_id");
            }
            body.insert("target_ref".to_owned(), strand_id);
            assert!(
                strand_participant_ids(
                    &[retired],
                    "ak:strand:AOh8dxjVYDgM4sgWMvKYvKA-rHBR4-IIEc7fiwGJ7P1w"
                )
                .is_empty()
            );
        }
    }
}

/// Canonical Synthesis round-trip: the editor emits a ContentBlock at the
/// nested track path, never at the Strand Description path.
#[test]
fn card_detail_update_patch_emits_a_canonical_content_block() {
    let strand_id = "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs";
    let mut current = test_card(strand_id, "U");
    current.title = "Keep".to_owned();
    current.synthesis = "old synthesis".to_owned();
    let mut draft = card_detail_draft_from_card(&current);
    draft.synthesis = "new synthesis".to_owned();

    let patch = card_detail_update_patch(&current, &draft).unwrap();
    assert!(patch.get("body").is_none(), "top-level body is forbidden");
    assert!(patch.get("synthesis").is_none());
    assert_eq!(patch[KANBAN_SYNTHESIS_CONTENT_PATH]["$op"], "set");
    assert_eq!(
        patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"]["kind"],
        "ak.content.text"
    );
    assert_eq!(
        patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"]["format"],
        "markdown"
    );
    assert_eq!(
        patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"]["body"],
        "new synthesis"
    );

    // The emitted value decodes as the SDK ContentBlock (the spec type), and
    // the projection read renders exactly the text that went in.
    let block: arkret_sdk::ContentBlock =
        serde_json::from_value(patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"].clone())
            .expect("canonical ContentBlock");
    assert_eq!(block.body, "new synthesis");
    let strand = strand_projection_with_synthesis_content(
        strand_id,
        patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"].clone(),
    );
    assert_eq!(
        card_from_strand_projection(&strand, None).synthesis,
        "new synthesis"
    );
}

#[test]
fn description_and_synthesis_emit_and_project_distinct_paths() {
    let strand_id = "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs";
    let mut current = test_card(strand_id, "U");
    current.description_body = "old description".to_owned();
    current.synthesis = "old synthesis".to_owned();
    let mut draft = card_detail_draft_from_card(&current);
    draft.description_body = "new description".to_owned();
    draft.synthesis = "new synthesis".to_owned();

    let patch = card_detail_update_patch(&current, &draft).unwrap();
    assert_eq!(
        patch[KANBAN_CONTENT_PATH]["value"]["body"],
        "new description"
    );
    assert_eq!(
        patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"]["body"],
        "new synthesis"
    );
    assert_ne!(KANBAN_CONTENT_PATH, KANBAN_SYNTHESIS_CONTENT_PATH);

    let mut strand = strand_projection_with_synthesis_content(
        strand_id,
        patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"].clone(),
    );
    strand.content = Some(
        serde_json::from_value(patch[KANBAN_CONTENT_PATH]["value"].clone())
            .expect("Description ContentBlock"),
    );
    let card = card_from_strand_projection(&strand, None);
    assert_eq!(card.description_body, "new description");
    assert_eq!(card.synthesis, "new synthesis");
}

/// Clearing the text writes an EMPTY ContentBlock, never `$op: unset`:
/// `event-and-patch.md` §4.2.4 forbids unsetting redactable content fields.
#[test]
fn clearing_card_content_writes_an_empty_block_instead_of_unset() {
    let mut current = test_card(
        "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs",
        "U",
    );
    current.title = "Keep".to_owned();
    current.synthesis = "old synthesis".to_owned();
    let mut draft = card_detail_draft_from_card(&current);
    draft.synthesis = String::new();

    let patch = card_detail_update_patch(&current, &draft).unwrap();
    assert_eq!(patch[KANBAN_SYNTHESIS_CONTENT_PATH]["$op"], "set");
    assert_eq!(patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"]["body"], "");
    assert!(patch.get(KANBAN_ENCRYPTED_SYNTHESIS_CONTENT_PATH).is_none());
}

/// Inline `ak.content.text` is bounded by the schema; the board has no Blob
/// upload path for `ak.content.long_text`, so it refuses rather than emitting
/// an invalid block.
#[test]
fn oversized_card_content_is_refused_instead_of_emitting_an_invalid_block() {
    let mut current = test_card(
        "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs",
        "U",
    );
    current.title = "Keep".to_owned();
    let mut draft = card_detail_draft_from_card(&current);
    draft.synthesis = "x".repeat(KANBAN_CONTENT_TEXT_MAX_CHARS + 1);

    let error = card_detail_update_patch(&current, &draft).unwrap_err();
    assert!(error.contains("ak.content.text"), "{error}");
}

/// Synthesis round-trips through the nested `tracks.synthesis.content` slot.
fn strand_projection_with_synthesis_content(
    strand_id: &str,
    content: serde_json::Value,
) -> crate::state::projection_views::StrandProjectionView {
    let content: arkret_sdk::ContentBlock =
        serde_json::from_value(content).expect("projection content is a canonical ContentBlock");
    crate::state::projection_views::StrandProjectionView {
        strand_id: strand_id.to_owned(),
        realm_id: TEST_REALM_ID.to_owned(),
        title: "Keep".to_owned(),
        summary: None,
        content: None,
        encrypted_content: None,
        tracks: BTreeMap::from([(
            arkret_sdk::STRAND_TRACK_NAME_SYNTHESIS.to_owned(),
            arkret_sdk::StrandTrack {
                content: Some(content),
                ..Default::default()
            },
        )]),
        board_space_id: None,
        list_space_id: None,
        rank: None,
        assigned_to_relations: Vec::new(),
        schema_refs: Vec::new(),
        rsvps: Vec::new(),
        schedule_revision_source: None,
        fields: Map::new(),
        created_by: None,
        created_at: None,
        updated_by: None,
        updated_at: None,
        state: arkret_sdk::ObjectState::Active,
    }
}

#[test]
fn card_detail_update_patch_unsets_empty_optional_fields() {
    let mut current = test_card(
        "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs",
        "U",
    );
    current.title = "Keep".to_owned();
    current.description = "old summary".to_owned();
    current.labels = vec!["old".to_owned()];
    current.assignee = "ak:did_core:web:bob.example".to_owned();
    current.due = "2026-05-19".to_owned();
    let draft = CardDetailDraft {
        title: "Keep".to_owned(),
        // The summary is carried over unchanged, so it must not appear in the
        // patch at all; clearing it is covered by its own test.
        description: "old summary".to_owned(),
        description_body: String::new(),
        synthesis: String::new(),
        labels: Vec::new(),
        assignee: String::new(),
        due: String::new(),
        calendar: CalendarCardFields::default(),
    };

    let patch = card_detail_update_patch(&current, &draft).unwrap();
    assert!(patch.get("metadata.summary").is_none());
    assert_eq!(
        patch["metadata.fields.labels"]["value"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(patch["metadata.fields.due_at"]["$op"], "unset");
    assert!(patch.get("metadata.fields.assignee").is_none());
}

/// `metadata.summary` is NOT a redactable content-carrier slot:
/// `redactable-field-registry.json` registers only `content` /
/// `encrypted_content`, and `event-and-patch.md` §4.2.4 names
/// `metadata.summary` among the ordinary optional members whose one
/// non-terminal clear path is `$op: unset`. `strand.schema.json` types it as
/// the `short_text` profile (`minLength: 1`), so there is no empty value to
/// `set` — unlike `content`, which clears as an empty ContentBlock.
#[test]
fn clearing_card_summary_emits_unset() {
    let mut current = test_card(
        "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs",
        "U",
    );
    current.title = "Keep".to_owned();
    current.description = "old summary".to_owned();
    let mut draft = card_detail_draft_from_card(&current);
    draft.description = String::new();
    // A second changed field proves the unset is not the patch's only entry by
    // accident.
    draft.labels = vec!["kept".to_owned()];

    let patch = card_detail_update_patch(&current, &draft).unwrap();
    assert_eq!(patch["metadata.summary"]["$op"], "unset");
    assert!(patch["metadata.summary"].get("value").is_none());

    // The SDK accepts the same op on the wire type, so this patch reaches a
    // compliant reducer.
    let wire: arkret_sdk::Patch =
        serde_json::from_value(patch.clone()).expect("patch decodes as ak.patch.v1");
    arkret_sdk::validate_patch_semantic_safety(&wire).expect("metadata.summary unset is accepted");

    // The registered slots are the ones that stay refused.
    for slot in arkret_wire::generated::REDACTABLE_FIELD_PATHS {
        let mut rejected = arkret_sdk::Patch::new();
        rejected
            .insert_op(*slot, arkret_sdk::PatchOp::unset())
            .unwrap();
        let rejection = arkret_sdk::validate_patch_semantic_safety(&rejected).unwrap_err();
        assert!(
            rejection
                .to_string()
                .contains("patch_unset_redactable_field"),
            "{slot}: {rejection}"
        );
    }
}

#[test]
fn summary_edits_only_the_current_cards_summary() {
    let current = test_card(
        "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs",
        "U",
    );
    let (draft, _) = card_detail_draft_for_edit_scope(
        &current,
        CardEditScope::Summary,
        &[],
        None,
        "stale title",
        "New summary",
        "stale body",
        "stale synthesis",
        "stale labels",
        "",
        "stale due",
    );
    assert_eq!(draft.title, current.title);
    assert_eq!(draft.description, "New summary");
    assert_eq!(draft.labels, current.labels);
    assert_eq!(draft.due, current.due);
    assert_eq!(draft.description_body, current.description_body);
}

#[test]
fn synthesis_edit_scope_preserves_metadata_fields() {
    let mut current = test_card(
        "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs",
        "U",
    );
    current.title = "Keep".to_owned();
    current.description = "old summary".to_owned();
    current.synthesis = "old synthesis".to_owned();
    current.labels = vec!["feature".to_owned()];
    current.due = "2026-05-19".to_owned();

    let (draft, synthesis_revision) = card_detail_draft_for_edit_scope(
        &current,
        CardEditScope::Synthesis,
        &[],
        None,
        "",
        "",
        "",
        "new synthesis",
        "",
        "",
        "",
    );

    assert_eq!(synthesis_revision.as_deref(), Some("new synthesis"));
    assert_eq!(draft.title, current.title);
    assert_eq!(draft.description, current.description);
    assert_eq!(draft.synthesis, "new synthesis");
    assert_eq!(draft.labels, current.labels);
    assert_eq!(draft.due, "2026-05-19");
    let patch = card_detail_update_patch(&current, &draft).unwrap();
    let object = patch.as_object().unwrap();
    assert_eq!(object.len(), 1);
    assert_eq!(patch[KANBAN_SYNTHESIS_CONTENT_PATH]["$op"], "set");
    assert_eq!(
        patch[KANBAN_SYNTHESIS_CONTENT_PATH]["value"]["body"],
        "new synthesis"
    );
    assert!(patch.get("metadata.fields.labels").is_none());
    assert!(patch.get("metadata.fields.due_at").is_none());
}

#[test]
fn apply_card_detail_draft_marks_card_queued() {
    let mut card = test_card(
        "ak:strand:ACO0mgcDtIZrNCmU08vIqkIuP8CD6VrARiuEFskkdlWs",
        "U",
    );
    let draft = CardDetailDraft {
        title: "New title".to_owned(),
        description: "New summary".to_owned(),
        description_body: "New description".to_owned(),
        synthesis: "Synthesis content".to_owned(),
        labels: vec!["ops".to_owned()],
        assignee: String::new(),
        due: "2026-05-20".to_owned(),
        calendar: CalendarCardFields::default(),
    };

    apply_card_detail_draft(&mut card, &draft);
    assert_eq!(card.title, "New title");
    assert_eq!(card.description, "New summary");
    assert_eq!(card.description_body, "New description");
    assert_eq!(card.synthesis, "Synthesis content");
    assert_eq!(card.labels, vec!["ops".to_owned()]);
    assert_eq!(card.assignee, "—");
    assert_eq!(card.due, "2026-05-20");
    assert_eq!(card.state, CardState::Queued);
}

#[test]
fn seed_columns_reflect_three_lifecycle_states_for_demo_drift_check() {
    // Seed must include at least one Synced, one Queued (= optimistic
    // queued write) and one Conflict so the kanban demo exercises the
    // full WriteState rendering path. If a refactor changes seeds, fix
    // this test along with the matching screenshot fixtures.
    let cols = seed_columns();
    let mut states: Vec<&'static str> = cols
        .iter()
        .flat_map(|c| c.cards.iter().map(|card| card.state.data_state()))
        .collect();
    states.sort();
    states.dedup();
    assert!(states.contains(&"synced"), "seed missing Synced demo card");
    assert!(states.contains(&"queued"), "seed missing Queued demo card");
    assert!(
        states.contains(&"conflict"),
        "seed missing Conflict demo card"
    );
}

#[test]
fn seed_strand_ids_are_valid_object_patch_targets() {
    for strand_id in [
        DEMO_STRAND_LEGAL_REVIEW_ID,
        DEMO_STRAND_ONBOARDING_COPY_ID,
        DEMO_STRAND_SECURITY_SIGNOFF_ID,
    ] {
        // SDK RealmId is strictly a full event-derived `ak:realm:<event-token>`; the realm arg can
        // no longer be the demo Space id.
        let event = crate::operation::ak_ops::strand_update_patch(
            "ak:realm:AY61QviMxoJ0ALEn5U39bA7Qbi1BxHCrOq4950m2JRjM",
            "ak:did_core:web:acme.example:users:alice",
            strand_id,
            json!({"content": content_patch_value("demo description")}),
            arkret_sdk::StreamCommitId::from_digest([8; 32]),
        )
        .expect("builds")
        .build("inkson");
        assert_eq!(event.kind().as_str(), "ak.strand.update");
        assert_eq!(event.local_target_ref(), Some(strand_id));
    }
}

#[test]
fn card_current_keeps_value_and_revision_together_across_remote_replacement() {
    let id = "ak:strand:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ";
    let source = |byte, title: &str| {
        let revision = arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([byte; 32]),
            stream_position: u64::from(byte),
        };
        let entry = arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Strand {
                strand_id: arkret_sdk::StrandId::new(id.to_owned()).unwrap(),
            },
            revision: revision.clone(),
            value: json!({
                "id":id,"schema":"ak.schema.strand.v1","realm_id":TEST_REALM_ID,
                "metadata":{"title":title},"tracks":{"synthesis":{"enabled":true,"primary":true}},
                "created_by":{"kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example",
                    "station_id":"ak:did_core:web:station.example"}},
                "created_at":"2026-09-11T00:00:00.000Z"
            }),
        };
        (revision, entry)
    };
    let (event_a, a) = source(1, "A");
    let (event_b, b) = source(2, "B");
    let mut columns = vec![KanbanColumn {
        id: "list".into(),
        title: "List".into(),
        rank: "U".into(),
        cards: vec![test_card(id, "U")],
        state: SpaceContainerLifecycleState::Active,
    }];
    install_current_card_sources(&mut columns, std::slice::from_ref(&a), &[], &[], None, "");
    let editor_snapshot = columns[0].cards[0].clone();
    install_current_card_sources(&mut columns, std::slice::from_ref(&b), &[], &[], None, "");
    assert_eq!(editor_snapshot.title, "A");
    assert_eq!(editor_snapshot.authoring_basis.unwrap(), event_a);
    assert_eq!(columns[0].cards[0].title, "B");
    assert_eq!(
        columns[0].cards[0].authoring_basis.as_ref().unwrap(),
        &event_b
    );
}

#[test]
fn card_current_demand_pages_all_cards_and_reserves_the_open_detail() {
    let cards = (1u8..=65)
        .map(|byte| {
            let id = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [byte; 32])
                .to_string()
                .replace("ak:event:", "ak:strand:");
            test_card(&id, "U")
        })
        .collect::<Vec<_>>();
    let columns = vec![KanbanColumn {
        id: "list".into(),
        title: "List".into(),
        rank: "U".into(),
        cards: cards.clone(),
        state: SpaceContainerLifecycleState::Active,
    }];
    let mut covered = BTreeSet::new();
    for page in 0..3 {
        let (ids, pages) = card_current_page(&columns, page, None);
        assert_eq!(pages, 3);
        assert!(ids.len() <= 31);
        covered.extend(ids);
    }
    assert_eq!(covered.len(), 65);
    let (ids, _) = card_current_page(&columns, 0, Some(&cards[64]));
    assert_eq!(ids.len(), 32);
    assert!(ids.iter().any(|id| id.as_str() == cards[64].id));
    assert_eq!(card_current_page(&columns, usize::MAX, None).0.len(), 3);
}
