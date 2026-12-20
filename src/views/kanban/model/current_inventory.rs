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
    use arkret_wire::{CurrentSelector, CurrentState};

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
            selector, value, ..
        } = row;
        match selector {
            CurrentSelector::Strand { strand_id } => {
                let strand: arkret_sdk::Strand = serde_json::from_value(value.clone())?;
                anyhow::ensure!(
                    strand.id.as_ref() == Some(strand_id) && strand.realm_id == realm,
                    "Kanban current Strand differs from its selector"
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
                    created_by: Some(crate::models::actor_presentation_id(&strand.created_by)),
                    created_at: Some(arkret_sdk::canonical::format_timestamp_canonical(
                        strand.created_at,
                    )),
                    updated_by: strand
                        .updated_by
                        .map(|actor| crate::models::actor_presentation_id(&actor)),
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
                let relation = arkret_wire::relation::Relation::from_materialized_current_value(
                    value,
                    &realm,
                    primary_conflict_domain,
                )?;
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
    let Ok(realm_id) = arkret_sdk::RealmId::new(&view.realm_id) else {
        return BTreeSet::new();
    };
    let stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let sources = view
        .entries
        .iter()
        .filter_map(|entry| {
            let CurrentState::Value {
                selector: CurrentSelector::CalendarScheduleSource { strand_id },
                revision,
                value,
            } = entry
            else {
                return None;
            };
            Some((strand_id, (revision, value)))
        })
        .collect::<BTreeMap<_, _>>();
    view.entries
        .iter()
        .filter_map(|entry| {
            let CurrentState::Value {
                selector,
                revision,
                value,
            } = entry;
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
            let &(source_revision, source) = sources.get(strand_id)?;
            if source_revision != revision {
                return None;
            }
            let source: arkret_wire::CalendarScheduleSourceValue =
                serde_json::from_value(source.clone()).ok()?;
            source
                .validate_for_current(&realm_id, &stream, revision)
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
mod tests;
