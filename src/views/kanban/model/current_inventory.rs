use super::*;

pub(crate) fn kanban_operation_is_pending(record: &RawOperationRecord) -> bool {
    matches!(
        record.payload.get("write_state").and_then(Value::as_str),
        None | Some(
            "queued" | "submitting" | "forwarding" | "submitted" | "pending" | "pending_commit"
        )
    )
}

pub(crate) fn kanban_pending_operations(
    operations: &[RawOperationRecord],
) -> Vec<RawOperationRecord> {
    operations
        .iter()
        .filter(|record| kanban_operation_is_pending(record))
        .cloned()
        .collect()
}

/// A successful receipt can precede publication of its exact Space cell.
/// Keep only that causally newer rank overlay alongside pending writes;
/// historical creates and already-covered updates cannot enter this path.
pub(crate) fn kanban_container_display_operations(
    operations: &[RawOperationRecord],
    entries: &[arkret_wire::CurrentState],
) -> Vec<RawOperationRecord> {
    operations
        .iter()
        .filter(|record| {
            kanban_operation_is_pending(record)
                || space_rank_receipt_ahead_of_current(record, entries)
        })
        .cloned()
        .collect()
}

pub(crate) fn overlay_local_card_assignment_records_at_current(
    columns: Vec<KanbanColumn>,
    operations: &[RawOperationRecord],
    complete_current: bool,
) -> Vec<KanbanColumn> {
    if complete_current {
        overlay_local_card_assignment_records(columns, &kanban_pending_operations(operations))
    } else {
        overlay_local_card_assignment_records(columns, operations)
    }
}

/// Display inventory selected by a complete, admitted current cut. These rows
/// carry no authoring authority; commands still need their exact current basis.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct KanbanCurrentInventory {
    pub realm_stream_position: Option<u64>,
    /// Only explicitly cleared slots on the selected board, never a missing position.
    pub cleared_cards: Vec<(String, String)>,
    pub since_join_floor: Option<u64>,
    pub pre_join_titles: std::rc::Rc<BTreeSet<String>>,
    pub containers: Vec<crate::state::projection_views::SpaceContainerProjectionView>,
    pub strands: Vec<crate::state::projection_views::StrandProjectionView>,
}

pub(crate) fn kanban_inventory_from_current(
    view: &crate::current_projection::RealmCurrentView,
    preferred_board: Option<&arkret_sdk::SpaceId>,
) -> anyhow::Result<Option<KanbanCurrentInventory>> {
    use arkret_wire::{CurrentSelector, CurrentState, StreamRef};

    use crate::state::projection_views::{AssignedToRelationProjectionView, StrandProjectionView};

    if !view.ready() {
        return Ok(None);
    }
    let realm = arkret_sdk::RealmId::new(view.realm_id.clone())?;
    let containers = space_container_views_from_current(&view.entries, realm.as_str());
    let boards = board_space_options_from_projection(&containers);
    let preferred = preferred_board
        .filter(|id| boards.iter().any(|board| &board.id == *id))
        .cloned()
        .or_else(|| boards.first().map(|board| board.id.clone()));
    let mut strands = BTreeMap::<arkret_sdk::StrandId, StrandProjectionView>::new();
    let mut cleared = BTreeSet::new();
    let mut positions = BTreeMap::<
        arkret_sdk::StrandId,
        Vec<(
            arkret_sdk::SpaceId,
            arkret_models_collaboration::objects::strand::StrandPositionCurrent,
        )>,
    >::new();
    let mut assignments = BTreeMap::<String, Vec<AssignedToRelationProjectionView>>::new();
    for row in &view.entries {
        let CurrentState::Value {
            selector,
            source_stream_ref,
            value,
            ..
        } = row;
        anyhow::ensure!(
            source_stream_ref.realm_id() == Some(&realm),
            "Kanban current row belongs to another Realm"
        );
        match selector {
            CurrentSelector::Strand { strand_id } => {
                let strand: arkret_sdk::Strand = serde_json::from_value(value.clone())?;
                anyhow::ensure!(
                    strand.id.as_ref() == Some(strand_id) && strand.realm_id == realm,
                    "Kanban current Strand differs from its selector"
                );
                let scope_matches = matches!(source_stream_ref, StreamRef::Realm { .. });
                anyhow::ensure!(
                    scope_matches,
                    "Kanban current Strand differs from its source scope"
                );
                let metadata = strand.metadata.unwrap_or_default();
                let projected = StrandProjectionView {
                    strand_id: strand_id.to_string(),
                    realm_id: realm.to_string(),
                    title: metadata.title.unwrap_or_default(),
                    summary: metadata.summary,
                    content: strand.content,
                    encrypted_content: strand.encrypted_content,
                    tracks: strand.tracks,
                    fields: metadata.fields.into_iter().collect(),
                    schema_refs: strand.schema_refs.unwrap_or_default(),
                    board_space_id: None,
                    list_space_id: None,
                    rank: None,
                    assigned_actor_ids: Vec::new(),
                    assigned_to_relations: Vec::new(),
                    schedule_revision_source: None,
                    rsvps: Vec::new(),
                    state: strand.state.unwrap_or(arkret_sdk::ObjectState::Active),
                    created_by: Some(strand.created_by.signing_principal_id().to_string()),
                    created_at: Some(arkret_sdk::canonical::format_timestamp_canonical(
                        strand.created_at,
                    )),
                    updated_by: strand
                        .updated_by
                        .map(|actor| actor.signing_principal_id().to_string()),
                    updated_at: strand
                        .updated_at
                        .map(arkret_sdk::canonical::format_timestamp_canonical),
                };
                anyhow::ensure!(
                    strands.insert(strand_id.clone(), projected).is_none(),
                    "duplicate current Strand"
                );
            }
            CurrentSelector::StrandPosition {
                board_space_id,
                strand_id,
            } => {
                anyhow::ensure!(
                    matches!(source_stream_ref, StreamRef::Realm { .. }),
                    "Kanban position must be selected by its Realm"
                );
                let position: Option<
                    arkret_models_collaboration::objects::strand::StrandPositionCurrent,
                > = serde_json::from_value(value.clone())?;
                if let Some(position) = position {
                    positions
                        .entry(strand_id.clone())
                        .or_default()
                        .push((board_space_id.clone(), position));
                } else if Some(board_space_id) == preferred.as_ref() {
                    cleared.insert(strand_id.clone());
                }
            }
            CurrentSelector::Relation {
                primary_conflict_domain,
            } => {
                let relation: arkret_wire::relation::Relation =
                    serde_json::from_value(value.clone())?;
                relation.validate_current_for_domain(&realm, primary_conflict_domain)?;
                if relation.relation_kind != arkret_sdk::RelationKind::AssignedTo
                    || relation.state != Some(arkret_sdk::RelationState::Active)
                {
                    continue;
                }
                let Some(strand) = relation.from_ref.as_object_ref() else {
                    continue;
                };
                let Some(actor) = relation.to_ref.as_actor_id() else {
                    continue;
                };
                let id = relation
                    .id
                    .ok_or_else(|| anyhow::anyhow!("current assignment has no accepted id"))?;
                assignments.entry(strand.to_owned()).or_default().push(
                    AssignedToRelationProjectionView {
                        relation_id: id.to_string(),
                        actor_id: actor.clone(),
                    },
                );
            }
            _ => {}
        }
    }
    for (id, strand) in &mut strands {
        if let Some(candidates) = positions.get_mut(id) {
            candidates.sort_by(|left, right| left.0.cmp(&right.0));
            let position = candidates
                .iter()
                .find(|(board, _)| Some(board) == preferred.as_ref())
                .or_else(|| candidates.first());
            if let Some((board, position)) = position {
                strand.board_space_id = Some(board.to_string());
                strand.list_space_id = Some(position.list_space_id.to_string());
                strand.rank = Some(position.rank.clone());
            }
        }
        strand.assigned_to_relations = assignments.remove(id.as_str()).unwrap_or_default();
        strand
            .assigned_to_relations
            .sort_by(|left, right| left.relation_id.cmp(&right.relation_id));
        for relation in &strand.assigned_to_relations {
            if !strand.assigned_actor_ids.contains(&relation.actor_id) {
                strand.assigned_actor_ids.push(relation.actor_id.clone());
            }
        }
    }
    Ok(Some(KanbanCurrentInventory {
        realm_stream_position: view.realm_stream_position,
        cleared_cards: cleared
            .into_iter()
            .filter_map(|id| {
                let row = strands.get(&id)?;
                (row.state == arkret_wire::ObjectState::Active)
                    .then(|| (id.to_string(), row.title.clone()))
            })
            .collect(),
        since_join_floor: view.since_join_floor,
        pre_join_titles: std::rc::Rc::new(pre_join_encrypted_titles(view)),
        containers,
        strands: strands.into_values().collect(),
    }))
}

/// Apply once to the presented columns, including their counts and page selection.
pub(crate) fn hide_unreadable_pre_join_cards(
    columns: &mut [KanbanColumn],
    unreadable: &BTreeSet<String>,
    pre_join_titles: &BTreeSet<String>,
    since_join_floor: Option<u64>,
) -> BTreeSet<String> {
    let mut hidden = BTreeSet::new();
    let Some(floor) = since_join_floor else {
        return hidden;
    };
    for column in columns {
        column.cards.retain(|card| {
            let Some(revision) = &card.authoring_basis else {
                return true;
            };
            let content_pending = revision.stream_position >= floor
                && (card.description_locked
                    || card.synthesis_locked
                    || card.calendar.location_locked);
            let visible = content_pending
                || !card.state.is_settled()
                || !unreadable.contains(&card.id)
                || !pre_join_titles.contains(&card.id)
                || (!card.title.is_empty() && card.title != card.id)
                || !card.description.trim().is_empty()
                || !card.description_body.trim().is_empty()
                || !card.synthesis.trim().is_empty();
            if !visible {
                hidden.insert(card.id.clone());
            }
            visible
        });
    }
    hidden
}

/// A pre-floor object revision bounds its metadata write. A later Strand
/// revision may still carry an older title after a move or another edit.
fn pre_join_encrypted_titles(
    view: &crate::current_projection::RealmCurrentView,
) -> BTreeSet<String> {
    use arkret_wire::{CurrentSelector, CurrentState, StreamRef};
    let Some(floor) = view.since_join_floor.filter(|_| view.complete_cut) else {
        return BTreeSet::new();
    };
    let sources = view
        .entries
        .iter()
        .filter_map(|entry| {
            let CurrentState::Value {
                selector: CurrentSelector::CalendarScheduleSource { strand_id },
                source_stream_ref,
                revision,
                value,
            } = entry
            else {
                return None;
            };
            Some((strand_id, (source_stream_ref, revision, value)))
        })
        .collect::<BTreeMap<_, _>>();
    view.entries
        .iter()
        .filter_map(|entry| {
            let CurrentState::Value {
                selector,
                source_stream_ref,
                revision,
                value,
            } = entry;
            let StreamRef::Realm { realm_id } = source_stream_ref else {
                return None;
            };
            if realm_id.as_str() != view.realm_id {
                return None;
            }
            let envelope = value.get("encrypted_metadata")?.as_object()?;
            let id = match selector {
                CurrentSelector::Space { space_id } => space_id.as_str(),
                CurrentSelector::Strand { strand_id } => strand_id.as_str(),
                _ => return None,
            };
            if revision.stream_position < floor {
                return Some(id.to_owned());
            }
            let CurrentSelector::Strand { strand_id } = selector else {
                return None;
            };
            let &(stream, source_revision, source) = sources.get(strand_id)?;
            if stream != source_stream_ref || source_revision != revision {
                return None;
            }
            let source: arkret_wire::CalendarScheduleSourceValue =
                serde_json::from_value(source.clone()).ok()?;
            source
                .validate_for_current(realm_id, stream, revision)
                .ok()?;
            let context = source.metadata_context?;
            if context.source.stream_position >= floor {
                return None;
            }
            let cipher: arkret_sdk::EncryptedEnvelope =
                serde_json::from_value(Value::Object(envelope.clone())).ok()?;
            (cipher.payload_digest().ok()? == context.payload_digest).then(|| id.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState};

    use super::*;

    const REALM: &str = "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6";

    fn event(index: u32) -> arkret_sdk::EventId {
        let mut digest = [0; 32];
        digest[..4].copy_from_slice(&index.to_be_bytes());
        arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, digest)
    }
    fn actor() -> arkret_sdk::ActorId {
        crate::test_support::account_actor("ak:did_core:web:alice.example")
    }

    #[test]
    fn confirmed_space_rank_survives_current_lag_without_replaying_history() {
        let (mut current, board, ..) = view(0);
        let mut accepted = operation(
            40_001,
            "ak.space.update",
            json!({
                "space_id":board,"patch":{"rank":{"$op":"set","value":"A"}}
            }),
        );
        accepted.payload["write_state"] = json!("accepted");
        accepted.payload["card_display_commit"] = json!({
            "stream_ref":{"kind":"realm","realm_id":REALM},
            "revision":{"stream_position":11,"commit_id":arkret_sdk::StreamCommitId::from_digest([11;32])}
        });
        let history = operation(
            40_002,
            "ak.space.create",
            json!({"object":{
                "kind":"board","realm_id":REALM,"title":"Historical Board"
            }}),
        );
        let operations = vec![accepted.clone(), history];
        let retained = kanban_container_display_operations(&operations, &current.entries);
        assert_eq!(retained.len(), 1);
        let inventory = kanban_inventory_from_current(&current, Some(&board))
            .unwrap()
            .unwrap();
        let displayed = space_container_views_from_projection_and_ops(
            &inventory.containers,
            &retained,
            REALM,
            &current.entries,
        );
        assert_eq!(
            displayed
                .iter()
                .find(|row| row.space_id == board.as_str())
                .unwrap()
                .rank
                .as_deref(),
            Some("A")
        );
        for entry in &mut current.entries {
            let CurrentState::Value {
                selector,
                revision,
                value,
                ..
            } = entry;
            if matches!(selector, CurrentSelector::Space { space_id } if *space_id == board) {
                revision.stream_position = 12;
                value["rank"] = json!("B");
            }
        }
        assert!(
            kanban_container_display_operations(&operations, &current.entries).is_empty(),
            "a newer authoritative Space value must replace the receipt overlay"
        );
        accepted
            .payload
            .as_object_mut()
            .unwrap()
            .remove("card_display_commit");
        assert!(
            kanban_container_display_operations(&[accepted], &[]).is_empty(),
            "a local accepted label alone is not a verified receipt watermark"
        );
    }
    fn row(selector: CurrentSelector, value: impl serde::Serialize) -> CurrentState {
        CurrentState::Value {
            selector,
            source_stream_ref: arkret_sdk::StreamRef::Realm {
                realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
            },
            revision: CurrentRevision {
                commit_id: arkret_sdk::StreamCommitId::from_digest([9; 32]),
                stream_position: 9,
            },
            value: serde_json::to_value(value).unwrap(),
        }
    }
    fn space(
        id: &arkret_sdk::SpaceId,
        kind: &str,
        parent: Option<&arkret_sdk::SpaceId>,
    ) -> Vec<CurrentState> {
        let value = arkret_sdk::Space::new(
            id.clone(),
            arkret_sdk::RealmId::new(REALM).unwrap(),
            kind,
            kind,
            actor(),
        );
        vec![
            row(
                CurrentSelector::Space {
                    space_id: id.clone(),
                },
                value,
            ),
            row(
                CurrentSelector::SpaceParent {
                    space_id: id.clone(),
                },
                json!({"parent_space_id": parent}),
            ),
        ]
    }
    fn view(
        count: u32,
    ) -> (
        crate::current_projection::RealmCurrentView,
        arkret_sdk::SpaceId,
        arkret_sdk::SpaceId,
        arkret_sdk::SpaceId,
    ) {
        let board = arkret_sdk::SpaceId::from_event_id(&event(10_000));
        let first = arkret_sdk::SpaceId::from_event_id(&event(10_001));
        let second = arkret_sdk::SpaceId::from_event_id(&event(10_002));
        let mut entries = vec![
            row(
                CurrentSelector::RealmProfile,
                arkret_models_collaboration::events_payloads::realm::RealmProfile::new("Realm")
                    .unwrap(),
            ),
            row(
                CurrentSelector::RealmPolicyBundle,
                arkret_models_collaboration::events_payloads::realm::RealmPolicyBundlePayload::new(
                    1,
                ),
            ),
        ];
        entries.extend(space(&board, "board", None));
        entries.extend(space(&first, "list", Some(&board)));
        entries.extend(space(&second, "list", Some(&board)));
        for index in 0..count {
            let id = arkret_sdk::StrandId::from_event_id(&event(index));
            entries.push(row(
                CurrentSelector::Strand {
                    strand_id: id.clone(),
                },
                arkret_sdk::Strand::new(
                    id.clone(),
                    arkret_sdk::RealmId::new(REALM).unwrap(),
                    format!("Card {index}"),
                    actor(),
                ),
            ));
            entries.push(row(
                CurrentSelector::StrandPosition {
                    board_space_id: board.clone(),
                    strand_id: id,
                },
                arkret_models_collaboration::objects::strand::StrandPositionCurrent {
                    list_space_id: first.clone(),
                    rank: format!("U{index:06}"),
                },
            ));
        }
        (
            crate::current_projection::RealmCurrentView::new(REALM, entries, true).unwrap(),
            board,
            first,
            second,
        )
    }

    #[test]
    fn classifies_only_encrypted_titles_proven_older_than_the_join_floor() {
        let (mut view, _, list, _) = view(1);
        let strand = arkret_sdk::StrandId::from_event_id(&event(0));
        let cipher = crate::views::kanban::tests::test_encrypted_content_envelope(REALM, "YWJj");
        for CurrentState::Value {
            selector, value, ..
        } in &mut view.entries
        {
            let is_list =
                matches!(selector, CurrentSelector::Space { space_id } if space_id == &list);
            if is_list || matches!(selector, CurrentSelector::Strand { .. }) {
                value
                    .as_object_mut()
                    .unwrap()
                    .remove(if is_list { "title" } else { "metadata" });
                value["encrypted_metadata"] = json!(cipher);
            }
        }
        assert!(pre_join_encrypted_titles(&view).is_empty());
        view.since_join_floor = Some(10);
        assert_eq!(
            pre_join_encrypted_titles(&view),
            BTreeSet::from([list.to_string(), strand.to_string()])
        );
        view.complete_cut = false;
        assert!(pre_join_encrypted_titles(&view).is_empty());
        view.complete_cut = true;
        view.since_join_floor = Some(9);
        assert!(pre_join_encrypted_titles(&view).is_empty());

        // The Strand row changed at the floor, but this same encrypted
        // metadata still comes from an authenticated earlier source.
        let mut paired = row(
            CurrentSelector::CalendarScheduleSource {
                strand_id: strand.clone(),
            },
            Value::Null,
        );
        let CurrentState::Value {
            source_stream_ref,
            revision,
            value,
            ..
        } = &mut paired;
        let source = arkret_wire::CommittedEventRef {
            event_id: event(4),
            commit_id: arkret_sdk::StreamCommitId::from_digest([4; 32]),
            stream_ref: source_stream_ref.clone(),
            stream_position: 4,
        };
        *value = json!(arkret_wire::CalendarScheduleSourceValue {
            effective_scope: source_stream_ref.scope_ref(),
            source: Some(source.clone()),
            strand_revision: revision.clone(),
            metadata_context: Some(arkret_wire::CalendarMetadataContext {
                source,
                event_kind: arkret_sdk::EventKind::StrandUpdate,
                signer_id: actor(),
                payload_digest: cipher.payload_digest().unwrap(),
            }),
        });
        view.entries.push(paired);
        assert_eq!(
            pre_join_encrypted_titles(&view),
            BTreeSet::from([strand.to_string()])
        );
        let CurrentState::Value { revision, .. } = view.entries.last_mut().unwrap();
        revision.stream_position += 1;
        assert!(pre_join_encrypted_titles(&view).is_empty());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn joined_reader_keeps_post_join_ciphertext_and_full_history_keeps_both_cards() {
        let (mut view, board, list, _) = view(2);
        let older = arkret_sdk::StrandId::from_event_id(&event(0));
        let later = arkret_sdk::StrandId::from_event_id(&event(1));
        let envelope = crate::views::kanban::tests::test_encrypted_content_envelope(REALM, "YWJj");
        for CurrentState::Value {
            selector,
            revision,
            value,
            ..
        } in &mut view.entries
        {
            if let CurrentSelector::Strand { strand_id } = selector {
                value.as_object_mut().unwrap().remove("metadata");
                value["encrypted_metadata"] = json!(envelope);
                if strand_id == &later {
                    revision.stream_position = 10;
                }
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let store = LocalStateStore::with_path(directory.path().join("bob.json"));
        let bob = crate::test_support::authority("did:web:bob.example");
        let ctx = MlsDecryptCtx {
            state_store: &store,
            realm_id: REALM,
            identity: Some((&bob, "ak:device:01904100-0000-7000-8000-0000000000b2")),
        };
        for (floor, expected) in [
            (Some(10), vec![later.to_string()]),
            (None, vec![older.to_string(), later.to_string()]),
        ] {
            view.since_join_floor = floor;
            let inventory = kanban_inventory_from_current(&view, Some(&board))
                .unwrap()
                .unwrap();
            let (mut columns, ..) = project_board_with_current_inventory_for_actor(
                &[],
                &[],
                &[],
                board.as_str(),
                REALM,
                Some(&ctx),
                "",
                &view.entries,
                Some(&inventory),
            );
            let missing = install_current_card_sources(
                &mut columns,
                &view.entries,
                &inventory.strands,
                &[],
                Some(&ctx),
                "",
            );
            hide_unreadable_pre_join_cards(
                &mut columns,
                &missing,
                &inventory.pre_join_titles,
                floor,
            );
            let column = columns.iter().find(|c| c.id == list.as_str()).unwrap();
            assert_eq!(
                column
                    .cards
                    .iter()
                    .map(|card| card.id.clone())
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn only_confirmed_unreadable_cards_leave_counts_and_page_demand() {
        let ids: Vec<_> = (0..6)
            .map(|i| arkret_sdk::StrandId::from_event_id(&event(i)))
            .collect();
        let mut columns = seed_columns();
        columns.truncate(1);
        columns[0].cards = ids
            .iter()
            .map(|id| {
                let mut card = crate::views::kanban::tests::test_card(id.as_str(), "U");
                card.title = card.id.clone();
                card.state = CardState::Synced;
                card.authoring_basis = Some(CurrentRevision {
                    commit_id: arkret_sdk::StreamCommitId::from_digest([9; 32]),
                    stream_position: 5,
                });
                card
            })
            .collect();
        let cards = &mut columns[0].cards;
        cards[1].state = CardState::Submitted;
        cards[2].title = "Recovered".into();
        cards[3].description_body = "Readable body".into();
        cards[4].synthesis_locked = true;
        cards[4].authoring_basis.as_mut().unwrap().stream_position = 10;
        let unreadable = ids.iter().map(ToString::to_string).collect();
        let pre_join = ids[..5].iter().map(ToString::to_string).collect();
        hide_unreadable_pre_join_cards(&mut columns, &unreadable, &pre_join, None);
        assert_eq!(columns[0].cards.len(), 6);
        let hidden = hide_unreadable_pre_join_cards(&mut columns, &unreadable, &pre_join, Some(10));
        assert_eq!(hidden, BTreeSet::from([ids[0].to_string()]));
        assert_eq!(columns[0].cards.len(), 5);
        let (page, _) = card_current_page(&columns, 0, None);
        assert_eq!(
            page.into_iter().collect::<BTreeSet<_>>(),
            ids[1..].iter().cloned().collect()
        );
    }

    #[test]
    fn complete_current_renders_501_cards_without_any_create_history() {
        let (view, board, first, _) = view(501);
        let inventory = kanban_inventory_from_current(&view, Some(&board))
            .unwrap()
            .unwrap();
        assert_eq!(inventory.strands.len(), 501);
        let (columns, ..) = project_board_with_current_inventory_for_actor(
            &[],
            &[],
            &[],
            board.as_str(),
            REALM,
            None,
            "",
            &view.entries,
            Some(&inventory),
        );
        let column = columns
            .iter()
            .find(|column| column.id == first.as_str())
            .unwrap();
        assert_eq!(column.cards.len(), 501);
        assert!(column.cards.iter().any(|card| card.title == "Card 500"));
        let mut incomplete = view;
        incomplete.complete_cut = false;
        assert!(
            kanban_inventory_from_current(&incomplete, Some(&board))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn current_only_move_archive_and_null_placement_do_not_need_history() {
        let (mut view, board, first, second) = view(2);
        let id = arkret_sdk::StrandId::from_event_id(&event(1));
        for entry in &mut view.entries {
            let CurrentState::Value {
                selector, value, ..
            } = entry;
            match selector {
                CurrentSelector::Strand { strand_id } if strand_id == &id => {
                    value["state"] = json!("archived")
                }
                CurrentSelector::StrandPosition { strand_id, .. } if strand_id == &id => {
                    value["list_space_id"] = json!(second)
                }
                _ => {}
            }
        }
        let stale = RawOperationRecord {
            operation_id: event(20_000).to_string(),
            realm_id: Some(REALM.into()),
            received_at: "2026-10-22T00:00:00.000Z".parse().unwrap(),
            payload: json!({"kind":"ak.strand.move","write_state":"synced","body":{
                "strand_id":id,"board_space_id":board,"target_space_id":first,"rank":"U"}}),
        };
        let inventory = kanban_inventory_from_current(&view, Some(&board))
            .unwrap()
            .unwrap();
        let (columns, ..) = project_board_with_current_inventory_for_actor(
            &[stale],
            &[],
            &[],
            board.as_str(),
            REALM,
            None,
            "",
            &view.entries,
            Some(&inventory),
        );
        let moved = &columns
            .iter()
            .find(|column| column.id == second.as_str())
            .unwrap()
            .cards[0];
        assert_eq!(moved.id, id.as_str());
        assert_eq!(moved.lifecycle, StrandLifecycleState::Archived);
        for entry in &mut view.entries {
            let CurrentState::Value {
                selector, value, ..
            } = entry;
            if matches!(selector, CurrentSelector::StrandPosition { strand_id, .. } if strand_id == &id)
            {
                *value = Value::Null;
            } else if matches!(selector, CurrentSelector::Strand { strand_id } if strand_id == &id)
            {
                value["state"] = json!("active");
            }
        }
        let inventory = kanban_inventory_from_current(&view, Some(&board))
            .unwrap()
            .unwrap();
        assert_eq!(inventory.cleared_cards.len(), 1);
        assert_eq!(inventory.cleared_cards[0].0, id.as_str());
        assert!(
            inventory
                .strands
                .iter()
                .find(|row| row.strand_id == id.as_str())
                .unwrap()
                .list_space_id
                .is_none()
        );
    }

    #[test]
    fn a_mismatched_current_object_is_rejected_instead_of_replaced_by_history() {
        let (mut view, board, ..) = view(1);
        for entry in &mut view.entries {
            let CurrentState::Value {
                selector, value, ..
            } = entry;
            if matches!(selector, CurrentSelector::Strand { .. }) {
                value["id"] = json!(arkret_sdk::StrandId::from_event_id(&event(999)));
            }
        }
        assert!(kanban_inventory_from_current(&view, Some(&board)).is_err());
    }

    fn operation(index: u32, kind: &str, body: Value) -> RawOperationRecord {
        RawOperationRecord {
            operation_id: event(index).to_string(),
            realm_id: Some(REALM.into()),
            received_at: "2026-10-22T00:00:00.000Z".parse().unwrap(),
            payload: json!({"kind":kind,"write_state":"synced","event_id":event(index),"actor_id":actor(),"body":body}),
        }
    }

    #[test]
    fn added_list_stays_visible_until_current_covers_its_create() {
        let (mut current, board, ..) = view(0);
        current.realm_stream_position = Some(9);
        let list = arkret_sdk::SpaceId::from_event_id(&event(30_001));
        let mut create = operation(
            30_001,
            "ak.space.create",
            json!({"object": {
                "kind":"list", "title":"Planning", "parent_space_id":board, "rank":"z"
            }}),
        );
        let holder = "holder-list-operation";
        create.operation_id = holder.into();
        create.payload["local_target_ref"] = json!(holder);
        create.payload["write_state"] = json!("queued");
        let shown = |view: &crate::current_projection::RealmCurrentView,
                     record: &RawOperationRecord| {
            let inventory = kanban_inventory_from_current(view, Some(&board))
                .unwrap()
                .unwrap();
            let (columns, ..) = project_board_with_current_inventory_for_actor(
                std::slice::from_ref(record),
                &[],
                &[],
                board.as_str(),
                REALM,
                None,
                "",
                &view.entries,
                Some(&inventory),
            );
            columns
                .into_iter()
                .filter(|column| column.id == holder || column.id == list.as_str())
                .map(|column| (column.id, column.title))
                .collect::<Vec<_>>()
        };

        assert_eq!(
            shown(&current, &create),
            [(holder.into(), "Planning".into())]
        );
        let queued = create.clone();
        create.payload["write_state"] = json!("accepted");
        let stream = json!({"kind":"realm","realm_id":REALM});
        create.payload["card_display_commit"] = json!({
            "stream_ref":stream, "revision":{"stream_position":11,
            "commit_id":arkret_sdk::StreamCommitId::from_digest([11;32])}
        });
        assert_eq!(
            shown(&current, &create),
            [(list.to_string(), "Planning".into())]
        );
        let mut synced = create.clone();
        synced.payload["write_state"] = json!("synced");
        synced.payload["local_target_ref"] = json!(list);
        synced.payload["local_temporary_target_ref"] = json!(holder);
        assert_eq!(shown(&current, &synced), shown(&current, &create));

        let mut rejected = create.clone();
        rejected.payload["write_state"] = json!("rejected");
        assert!(shown(&current, &rejected).is_empty());
        let mut remote = synced.clone();
        remote.operation_id = event(30_001).to_string();
        remote
            .payload
            .as_object_mut()
            .unwrap()
            .remove("local_temporary_target_ref");
        assert!(shown(&current, &remote).is_empty());

        current.realm_stream_position = Some(11);
        assert!(
            shown(&current, &create).is_empty(),
            "a covering cut can prove absence"
        );
        current.entries.extend(space(&list, "list", Some(&board)));
        for record in [queued, create, synced] {
            assert_eq!(
                shown(&current, &record),
                [(list.to_string(), "list".into())]
            );
        }
    }

    #[test]
    fn history_cannot_reintroduce_a_strand_absent_from_complete_current() {
        let (view, board, first, _) = view(1);
        let ghost = arkret_sdk::StrandId::from_event_id(&event(999));
        let object =
            arkret_sdk::StrandCreateObject::new(arkret_sdk::RealmId::new(REALM).unwrap(), actor())
                .with_metadata_title("Old hidden card");
        let create = operation(999, "ak.strand.create", json!({"object":object}));
        let placement = operation(
            1000,
            "ak.strand.move",
            json!({"strand_id":ghost,
            "board_space_id":board,"target_space_id":first,"rank":"V"}),
        );
        let operations = vec![create, placement];
        assert_eq!(
            strand_views_from_projection_and_ops(&[], &operations).len(),
            1,
            "the old journal really contains a renderable historical Strand"
        );
        let inventory = kanban_inventory_from_current(&view, Some(&board))
            .unwrap()
            .unwrap();
        let (columns, ..) = project_board_with_current_inventory_for_actor(
            &operations,
            &[],
            &[],
            board.as_str(),
            REALM,
            None,
            "",
            &view.entries,
            Some(&inventory),
        );
        assert_eq!(
            columns
                .iter()
                .map(|column| column.cards.len())
                .sum::<usize>(),
            1
        );
        assert!(
            columns
                .iter()
                .flat_map(|column| &column.cards)
                .all(|card| card.id != ghost.as_str())
        );
    }

    #[test]
    fn current_assignments_preserve_station_identity_and_exclude_tombstones_and_old_events() {
        let (mut view, board, ..) = view(1);
        let strand = arkret_sdk::StrandId::from_event_id(&event(0));
        let assignee = |station: &str| {
            crate::test_support::authority_at_station("ak:did_core:web:assignee.example", station)
        };
        let actors = [
            "ak:did_core:web:station-a.example",
            "ak:did_core:web:station-b.example",
            "ak:did_core:web:station-c.example",
        ]
        .map(|station| arkret_sdk::ActorId::account(assignee(station)));
        for (index, target) in actors.iter().enumerate() {
            let relation = arkret_wire::relation::Relation {
                schema: arkret_wire::relation::Relation::SCHEMA.into(),
                id: Some(arkret_sdk::RelationId::from_event_id(&event(
                    20_000 + index as u32,
                ))),
                realm_id: arkret_sdk::RealmId::new(REALM).unwrap(),
                effective_scope: None,
                relation_kind: arkret_sdk::RelationKind::AssignedTo,
                from_ref: strand.to_string().into(),
                to_ref: target.clone().into(),
                rank: None,
                fields: BTreeMap::new(),
                state: Some(if index == 2 {
                    arkret_sdk::RelationState::Tombstoned
                } else {
                    arkret_sdk::RelationState::Active
                }),
                state_changed_at: (index == 2).then(|| "2026-10-22T00:00:00.000Z".parse().unwrap()),
                created_by: actor(),
                created_at: "2026-10-22T00:00:00.000Z".parse().unwrap(),
                updated_by: None,
                updated_at: None,
            };
            let domain = crate::operation::ak_ops::relation_actor_domain(
                "assigned_to",
                strand.as_str(),
                target,
            )
            .unwrap();
            view.entries.push(row(
                CurrentSelector::Relation {
                    primary_conflict_domain: domain,
                },
                relation,
            ));
        }
        let mut stale = operation(
            30_000,
            "ak.relation.create",
            json!({
            "relation_kind":"assigned_to", "from_ref":strand,"to_ref":actors[2]}),
        );
        stale.payload["assignment_relation_id"] =
            json!(arkret_sdk::RelationId::from_event_id(&event(30_000)));
        let inventory = kanban_inventory_from_current(&view, Some(&board))
            .unwrap()
            .unwrap();
        assert_eq!(inventory.strands[0].assigned_actor_ids.len(), 2);
        assert!(
            actors[..2]
                .iter()
                .all(|actor| inventory.strands[0].assigned_actor_ids.contains(actor))
        );
        let (columns, ..) = project_board_with_current_inventory_for_actor(
            &[stale],
            &[],
            &[],
            board.as_str(),
            REALM,
            None,
            "",
            &view.entries,
            Some(&inventory),
        );
        let relations = &columns
            .iter()
            .flat_map(|column| &column.cards)
            .next()
            .unwrap()
            .assigned_to_relations;
        assert_eq!(relations.len(), 2);
        assert!(
            relations
                .iter()
                .all(|relation| relation.actor_id != actors[2])
        );
    }
}
