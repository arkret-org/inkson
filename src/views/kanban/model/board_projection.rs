//! Kanban presentation and pending local-operation overlays.
//!
//! Complete object content and its authority-signed revision come from the
//! Realm snapshot's current state for each Strand. The projection rows
//! and the folded Event stream supply placement, lifecycle and audit context;
//! they are never a substitute for that current result. The production caller
//! installs current before applying pending UI overlays.

use arkret_wire::event_kind_str;

use super::*;

/// Stable presentation order for local annotations; this is not causal order.
/// then `operation_id` for determinism. Returns borrows so callers fold without
/// cloning the whole set.
fn ordered_operations(ops: &[RawOperationRecord]) -> Vec<&RawOperationRecord> {
    let mut ordered: Vec<&RawOperationRecord> = ops.iter().collect();
    ordered.sort_by(|left, right| {
        left.received_at
            .cmp(&right.received_at)
            .then_with(|| left.operation_id.cmp(&right.operation_id))
    });
    ordered
}

fn op_kind(record: &RawOperationRecord) -> Option<String> {
    json_path_string(Some(&record.payload), &["kind"])
        .or_else(|| json_path_string(Some(&record.payload), &["wire_kind"]))
}

fn op_body(record: &RawOperationRecord) -> Option<&Value> {
    record
        .payload
        .get("body")
        .or_else(|| record.payload.get("payload"))
}

fn accepted_schedule_source(record: &RawOperationRecord) -> Option<String> {
    if let Some(write_state) = record.payload.get("write_state").and_then(Value::as_str)
        && !matches!(write_state, "accepted" | "synced")
    {
        return None;
    }
    let event_id = record
        .payload
        .get("event_id")
        .and_then(Value::as_str)
        .or_else(|| {
            record
                .operation_id
                .starts_with("ak:event:")
                .then_some(record.operation_id.as_str())
        })?;
    arkret_sdk::EventId::new(event_id.to_owned())
        .ok()
        .map(|event_id| event_id.event_digest().to_string())
}

fn patch_touches_calendar_schedule(patch: &Value) -> bool {
    patch.as_object().is_some_and(|entries| {
        entries.keys().any(|path| {
            path == "metadata"
                || path == "metadata.fields"
                || path == "metadata.fields.calendar"
                || path.starts_with("metadata.fields.calendar.")
        })
    })
}

/// Strand identity selected by the operation's canonical target carrier.
fn op_strand_target_id(record: &RawOperationRecord) -> Option<String> {
    let body = op_body(record);
    if matches!(
        op_kind(record).as_deref(),
        Some(
            event_kind_str::STRAND_UPDATE
                | event_kind_str::STRAND_TRACKS_UPDATE
                | event_kind_str::STRAND_ARCHIVE
                | event_kind_str::STRAND_RESTORE
        )
    ) {
        if body.is_some_and(|body| body.get("target_ref").is_some())
            || record.payload.get("target_ref").is_some()
        {
            return None;
        }
        return json_path_string(body, &["strand_id"])
            .or_else(|| json_path_string(Some(&record.payload), &["strand_id"]));
    }
    json_path_string(body, &["strand_id"])
        .or_else(|| json_path_string(body, &["target_ref"]))
        .or_else(|| json_path_string(body, &["object", "id"]))
        .or_else(|| json_path_string(Some(&record.payload), &["strand_id"]))
        .or_else(|| json_path_string(Some(&record.payload), &["target_ref"]))
}

/// Space (container) id a space update / archive / restore op targets.
fn op_space_target_id(record: &RawOperationRecord) -> Option<String> {
    let body = op_body(record);
    json_path_string(body, &["space_id"])
        .or_else(|| json_path_string(body, &["target_ref"]))
        .or_else(|| json_path_string(body, &["object", "id"]))
        .or_else(|| json_path_string(Some(&record.payload), &["space_id"]))
        .or_else(|| json_path_string(Some(&record.payload), &["target_ref"]))
}

/// Read a `ak.patch.v1` entry as a string, tolerating both the canonical
/// `{"$op":"set","value":...}` form and a plain scalar shorthand. Returns
/// `Some(None)` for an explicit `unset`, `Some(Some(v))` for a set, and
/// `None` when the key is absent.
fn patch_entry_string(patch: &Value, keys: &[&str]) -> Option<Option<String>> {
    let entry = keys.iter().find_map(|key| patch.get(*key))?;
    match entry.get("$op").and_then(Value::as_str) {
        Some("set") => Some(
            entry
                .get("value")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        ),
        Some("unset") => Some(None),
        Some(_) => None,
        // Plain shorthand: the entry is the scalar value itself.
        None => entry.as_str().map(|value| Some(value.to_owned())),
    }
}

/// Fold a `ak.space.update` patch op (structural metadata: `rank`, `title`)
/// into the running container view.
fn apply_space_update_to_view(
    view: &mut crate::state::projection_views::SpaceContainerProjectionView,
    record: &RawOperationRecord,
) {
    let Some(patch) = op_body(record).and_then(|body| body.get("patch")) else {
        return;
    };
    if let Some(rank) = patch_entry_string(patch, &["rank", "metadata.rank"]) {
        view.rank = rank;
    }
    if let Some(Some(title)) = patch_entry_string(patch, &["title", "metadata.title"]) {
        view.title = title;
    }
}

/// Build the base [`StrandProjectionView`] from a `ak.strand.create` op.
fn strand_view_from_create_op(
    record: &RawOperationRecord,
) -> Option<crate::state::projection_views::StrandProjectionView> {
    let body = op_body(record)?;
    let object = body.get("object").unwrap_or(body);
    let metadata = object.get("metadata");
    // Canonical location only: `strand.schema.json` forbids a top-level
    // `fields` object, so a payload that carries one is a schema violation, not
    // an alternative spelling to fall back on.
    let object_fields = metadata.and_then(|metadata| metadata.get("fields"));

    // A create payload carries no `object.id`: the Strand is
    // `retype(event_id)` of the ACCEPTED create, or — while the write is in
    // flight — the record's holder-local handle. Both come off the record via
    // `raw_operation_create_target_id`; a payload member claiming to name the
    // object would be an id the receiver never derives.
    let strand_id = raw_operation_create_target_id(&record.payload)?;

    // Same rule for `title` / `summary`: both are forbidden as Strand top-level
    // fields; `metadata.*` (or `encrypted_metadata`) is the only wire home.
    let metadata_str = |keys: &[&str]| -> Option<String> {
        for key in keys {
            if let Some(value) =
                metadata.and_then(|metadata| json_path_string(Some(metadata), &[key]))
            {
                return Some(value);
            }
        }
        None
    };

    let title = metadata_str(&["title"]).unwrap_or_else(|| strand_id.clone());
    let summary = metadata_str(&["summary"]);

    let fields = object_fields
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let has_calendar_schedule = fields.contains_key("calendar");
    // Both slots decode to their authoritative SDK type here. A create payload
    // that carries something else on them violates `strand.schema.json`, and
    // dropping it is the fail-closed read: the card renders with no synthesis
    // instead of forwarding an unvalidated value to the decrypt / display path.
    let content = object
        .get(KANBAN_CONTENT_PATH)
        .and_then(|value| serde_json::from_value::<arkret_sdk::ContentBlock>(value.clone()).ok());
    let encrypted_content = object.get(KANBAN_ENCRYPTED_CONTENT_PATH).and_then(|value| {
        serde_json::from_value::<arkret_sdk::EncryptedEnvelope>(value.clone()).ok()
    });
    let tracks = object
        .get("tracks")
        .and_then(|value| {
            serde_json::from_value::<std::collections::BTreeMap<String, arkret_sdk::StrandTrack>>(
                value.clone(),
            )
            .ok()
        })
        .unwrap_or_default();

    let created_by = json_path_string(Some(&record.payload), &["actor_id"])
        .or_else(|| json_path_string(Some(object), &["created_by"]));
    let created_at = json_path_string(Some(&record.payload), &["created_at"])
        .or_else(|| json_path_string(Some(object), &["created_at"]));
    let realm_id = record
        .realm_id
        .clone()
        .or_else(|| json_path_string(Some(object), &["realm_id"]))
        .unwrap_or_default();

    let placement = body
        .get("initial_placement")
        .map(|p| serde_json::from_value::<arkret_sdk::InitialPlacement>(p.clone()))
        .transpose()
        .ok()?;
    Some(crate::state::projection_views::StrandProjectionView {
        strand_id,
        realm_id,
        title,
        summary,
        content,
        encrypted_content,
        tracks,
        board_space_id: placement.as_ref().map(|p| p.board_space_id.to_string()),
        list_space_id: placement.as_ref().map(|p| p.target_space_id.to_string()),
        rank: placement.map(|p| p.rank),
        assigned_to_relations: Vec::new(),
        fields,
        // The accepted Event establishes the schedule source. A queued draft
        // has no authoritative basis and must keep RSVP authoring closed.
        schema_refs: Vec::new(),
        rsvps: Vec::new(),
        schedule_revision_source: has_calendar_schedule
            .then(|| accepted_schedule_source(record))
            .flatten(),
        state: arkret_sdk::ObjectState::Active,
        created_by,
        created_at,
        updated_by: None,
        updated_at: None,
    })
}

/// Fold a `ak.strand.move` op (cross-list move; `target_space_id` is the new
/// List Space) into the running view.
fn apply_move_to_view(
    view: &mut crate::state::projection_views::StrandProjectionView,
    record: &RawOperationRecord,
) {
    let body = op_body(record);
    if body
        .and_then(|v| v.get("target_space_id"))
        .is_some_and(serde_json::Value::is_null)
    {
        if json_path_string(body, &["board_space_id"]) == view.board_space_id {
            view.list_space_id = None;
            view.rank = None;
            view.board_space_id = None;
        }
        return;
    }
    if let Some(target) = json_path_string(body, &["target_space_id"]) {
        view.list_space_id = Some(target);
    }
    if let Some(board) = json_path_string(body, &["board_space_id"]) {
        view.board_space_id = Some(board);
    }
    if let Some(rank) = json_path_string(body, &["rank"]) {
        view.rank = Some(rank);
    }
}

/// Fold a `ak.strand.reorder` op (same List Space; only `rank` changes) into the
/// running view.
fn apply_reorder_to_view(
    view: &mut crate::state::projection_views::StrandProjectionView,
    record: &RawOperationRecord,
) {
    let body = op_body(record);
    if let Some(rank) = json_path_string(body, &["rank"]) {
        view.rank = Some(rank);
    }
    if let Some(board) = json_path_string(body, &["board_space_id"]) {
        view.board_space_id = Some(board);
    }
    // `space_id` is the (unchanged) List Space; carry it if the create op never
    // recorded a list (e.g. a reorder observed before the create on this peer).
    if view.list_space_id.is_none()
        && let Some(space_id) = json_path_string(body, &["space_id"])
    {
        view.list_space_id = Some(space_id);
    }
}

fn operation_actor_principal_id(record: &RawOperationRecord) -> Option<String> {
    let actor = record.payload.get("actor_id")?;
    if let Ok(actor) = serde_json::from_value::<arkret_sdk::ActorId>(actor.clone()) {
        return actor
            .signing_principal_id()
            .map(|id| id.as_str().to_owned());
    }
    let actor = actor.as_str()?.trim();
    if let Ok(actor) = serde_json::from_str::<arkret_sdk::ActorId>(actor) {
        return actor
            .signing_principal_id()
            .map(|id| id.as_str().to_owned());
    }
    arkret_sdk::DidCoreId::new(actor.to_owned())
        .ok()
        .map(|actor| actor.as_str().to_owned())
}

/// Fold an accepted `ak.rsvp.set` into the Strand's local RSVP projection.
///
/// The Realm snapshot carries no RSVP selector, so the Strand's own accepted
/// Event stream is the client-side source. A typed target is updated in Commit
/// order (`authz/event-auth-state-resolution.md` section 6), so the responder's
/// most recently folded write is the current one; earlier writes stay as replay
/// evidence and never become a second displayed answer.
fn apply_rsvp_set_to_view(
    view: &mut crate::state::projection_views::StrandProjectionView,
    record: &RawOperationRecord,
) {
    let Some(body) = op_body(record) else {
        return;
    };
    if body.get("event_strand_id").and_then(Value::as_str) != Some(view.strand_id.as_str()) {
        return;
    }
    let occurrence = match body.get("occurrence") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        _ => return,
    };
    let Some(actor_id) = operation_actor_principal_id(record) else {
        return;
    };
    let Some(entry) = body.get("entry").cloned() else {
        return;
    };
    if serde_json::from_value::<arkret_sdk::RsvpEntry>(entry.clone()).is_err() {
        return;
    }
    let source_event_id = record
        .payload
        .get("event_id")
        .and_then(Value::as_str)
        .unwrap_or(record.operation_id.as_str());
    let Ok(event_id) = arkret_sdk::EventId::new(source_event_id.to_owned()) else {
        // A queued holder-local operation has no content-derived Event id yet.
        // The accepted Event replaces it through the ordinary sync funnel.
        return;
    };
    let source_event_digest = event_id.event_digest().to_string();
    let cell = if let Some(cell) = view
        .rsvps
        .iter_mut()
        .find(|cell| cell.occurrence == occurrence && cell.actor_id == actor_id)
    {
        cell
    } else {
        view.rsvps
            .push(crate::state::projection_views::RsvpCellProjectionView {
                occurrence,
                actor_id,
                winner: None,
                retained_writes: Vec::new(),
            });
        let Some(cell) = view.rsvps.last_mut() else {
            return;
        };
        cell
    };
    if cell
        .retained_writes
        .iter()
        .any(|write| write.source_event_id == event_id.as_str())
    {
        return;
    }
    cell.retained_writes
        .push(crate::state::projection_views::RsvpRetainedWrite {
            source_event_id: event_id.to_string(),
            source_event_digest: source_event_digest.clone(),
            entry: entry.clone(),
        });
    cell.winner = Some(crate::state::projection_views::RsvpWinnerProjectionView {
        source_event_id: event_id.to_string(),
        source_event_digest,
        entry,
    });
}

/// Reduce the operation stream into the current set of strands. Folds CREATE
/// (base view) + MOVE / REORDER (placement) + ARCHIVE / RESTORE (lifecycle) in
/// causal order; content updates and assignments are layered later at the card
/// level. Archived strands are retained so maintenance views can restore them;
/// the board renderer hides non-active cards from the active columns.
pub(crate) fn strand_views_from_ops(
    ops: &[RawOperationRecord],
) -> Vec<crate::state::projection_views::StrandProjectionView> {
    strand_views_from_projection_and_ops(&[], ops)
}

/// Merge the server's current-object Strand baseline with the visible Event
/// stream. The baseline supplies current rows whose create Event predates a
/// `since_join` membership floor; subsequent/local Events still fold on top.
pub(crate) fn strand_views_from_projection_and_ops(
    projected: &[crate::state::projection_views::StrandProjectionView],
    ops: &[RawOperationRecord],
) -> Vec<crate::state::projection_views::StrandProjectionView> {
    let aliases = event_derived_target_aliases(ops);
    strand_views_with_aliases(projected, ops, &aliases)
}

fn strand_views_with_aliases(
    projected: &[crate::state::projection_views::StrandProjectionView],
    ops: &[RawOperationRecord],
    aliases: &BTreeMap<String, String>,
) -> Vec<crate::state::projection_views::StrandProjectionView> {
    // Preserve first-seen (create) order for stable output; placement/sort is
    // applied by `columns_from_lifecycle_projection`.
    let mut order = projected
        .iter()
        .map(|view| view.strand_id.clone())
        .collect::<Vec<_>>();
    let mut by_id = projected
        .iter()
        .cloned()
        .map(|view| (view.strand_id.clone(), view))
        .collect::<std::collections::BTreeMap<_, _>>();

    for record in ordered_operations(ops) {
        if !raw_operation_allows_overlay(&record.payload) {
            continue;
        }
        let Some(kind) = op_kind(record) else {
            continue;
        };
        match kind.as_str() {
            event_kind_str::STRAND_CREATE => {
                // A stamped local create already has its final Strand ID but
                // has no accepted current row yet. Keep it in the local card
                // overlay. Folding its encrypted body here would claim the ID
                // first and suppress the holder's pending title and state.
                if kanban_operation_is_pending(record)
                    && record
                        .payload
                        .get("local_target_ref")
                        .and_then(Value::as_str)
                        == Some(record.operation_id.as_str())
                    && local_card_create_from_raw_operation(record).is_some()
                {
                    continue;
                }
                if let Some(mut view) = strand_view_from_create_op(record) {
                    view.strand_id = resolve_event_derived_target_alias(aliases, &view.strand_id);
                    view.board_space_id = view
                        .board_space_id
                        .as_deref()
                        .map(|id| resolve_event_derived_target_alias(aliases, id));
                    view.list_space_id = view
                        .list_space_id
                        .as_deref()
                        .map(|id| resolve_event_derived_target_alias(aliases, id));
                    if let Some(current) = by_id.get_mut(&view.strand_id) {
                        // The endpoint row is the authoritative current
                        // structural/metadata view. It intentionally omits
                        // private content, tracks and open profile fields, so
                        // enrich only those omitted slots from a visible create
                        // Event without replacing the newer baseline title,
                        // position or lifecycle.
                        if current.content.is_none() {
                            current.content = view.content;
                        }
                        if current.encrypted_content.is_none() {
                            current.encrypted_content = view.encrypted_content;
                        }
                        if current.tracks.is_empty() {
                            current.tracks = view.tracks;
                        }
                        if current.fields.is_empty() {
                            current.fields = view.fields;
                        }
                        if current.schedule_revision_source.is_none() {
                            current.schedule_revision_source = view.schedule_revision_source;
                        }
                        continue;
                    } else {
                        order.push(view.strand_id.clone());
                    }
                    by_id.insert(view.strand_id.clone(), view);
                }
            }
            event_kind_str::SPACE_REBALANCE_RANKS => {
                let Some(payload)=op_body(record).and_then(|body|serde_json::from_value::<arkret_models_collaboration::events_payloads::space::SpaceRebalanceRanksPayload>(body.clone()).ok()) else {continue};
                let positions = by_id
                    .values()
                    .filter(|row| {
                        row.board_space_id.as_deref() == Some(payload.board_space_id.as_str())
                            && row.list_space_id.as_deref() == Some(payload.list_space_id.as_str())
                    })
                    .map(|row| {
                        Some((
                            arkret_wire::StrandId::new(row.strand_id.clone()).ok()?,
                            row.rank.clone()?,
                        ))
                    })
                    .collect::<Option<Vec<_>>>();
                if let Some(positions) = positions
                    && let Ok(ranks) = arkret_event_draft::apply_rank_rebalance(&payload, positions)
                {
                    for (id, rank) in ranks {
                        if let Some(view) = by_id.get_mut(id.as_str()) {
                            view.rank = Some(rank);
                        }
                    }
                }
            }
            event_kind_str::STRAND_MOVE => {
                if let Some(id) = op_strand_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                {
                    apply_move_to_view(view, record);
                    view.board_space_id = view
                        .board_space_id
                        .as_deref()
                        .map(|id| resolve_event_derived_target_alias(aliases, id));
                    view.list_space_id = view
                        .list_space_id
                        .as_deref()
                        .map(|id| resolve_event_derived_target_alias(aliases, id));
                }
            }
            event_kind_str::STRAND_REORDER => {
                if let Some(id) = op_strand_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                {
                    apply_reorder_to_view(view, record);
                    view.board_space_id = view
                        .board_space_id
                        .as_deref()
                        .map(|id| resolve_event_derived_target_alias(aliases, id));
                    view.list_space_id = view
                        .list_space_id
                        .as_deref()
                        .map(|id| resolve_event_derived_target_alias(aliases, id));
                }
            }
            event_kind_str::STRAND_ARCHIVE => {
                if let Some(id) = op_strand_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                {
                    view.state = arkret_sdk::ObjectState::Archived;
                }
            }
            event_kind_str::STRAND_RESTORE => {
                if let Some(id) = op_strand_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                {
                    view.state = arkret_sdk::ObjectState::Active;
                }
            }
            event_kind_str::STRAND_UPDATE => {
                if let Some(id) = op_strand_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                    && op_body(record)
                        .and_then(|body| body.get("patch"))
                        .is_some_and(patch_touches_calendar_schedule)
                    && let Some(source) = accepted_schedule_source(record)
                {
                    view.schedule_revision_source = Some(source);
                }
            }
            event_kind_str::RSVP_SET => {
                if let Some(id) = op_body(record)
                    .and_then(|body| json_path_string(Some(body), &["event_strand_id"]))
                    .map(|id| resolve_event_derived_target_alias(aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                {
                    apply_rsvp_set_to_view(view, record);
                }
            }
            _ => {}
        }
    }

    order
        .into_iter()
        .filter_map(|id| by_id.remove(&id))
        .collect()
}

/// Reduce the operation stream into the current set of space containers
/// (boards + lists). Reuses [`local_space_create_from_raw_operation`] so the
/// extraction matches the optimistic-overlay path exactly.
#[cfg(test)]
pub(crate) fn space_container_views_from_ops(
    ops: &[RawOperationRecord],
    realm_id: &str,
) -> Vec<crate::state::projection_views::SpaceContainerProjectionView> {
    space_container_views_from_projection_and_ops(&[], ops, realm_id, &[])
}

/// Merge the current Space projection baseline with visible/local Events.
/// A current Board/List remains renderable even when its create Event is
/// outside the caller's `since_join` history window.
pub(crate) fn space_container_views_from_projection_and_ops(
    projected: &[crate::state::projection_views::SpaceContainerProjectionView],
    ops: &[RawOperationRecord],
    realm_id: &str,
    current_entries: &[arkret_wire::CurrentState],
) -> Vec<crate::state::projection_views::SpaceContainerProjectionView> {
    let mut terminal_ids = terminal_space_ids_from_current(current_entries, realm_id);
    let aliases = event_derived_target_aliases(ops);
    let mut order = projected
        .iter()
        .filter(|view| trim_realm_id(&view.realm_id) == trim_realm_id(realm_id))
        .map(|view| view.space_id.clone())
        .collect::<Vec<_>>();
    let mut by_id = projected
        .iter()
        .filter(|view| trim_realm_id(&view.realm_id) == trim_realm_id(realm_id))
        .cloned()
        .map(|view| (view.space_id.clone(), view))
        .collect::<std::collections::BTreeMap<_, _>>();
    let current = space_container_views_from_current(current_entries, realm_id);
    let current_ids = current
        .iter()
        .map(|view| view.space_id.clone())
        .collect::<BTreeSet<_>>();
    for view in current {
        if !by_id.contains_key(&view.space_id) {
            order.push(view.space_id.clone());
        }
        by_id.insert(view.space_id.clone(), view);
    }
    for record in ordered_operations(ops) {
        if !raw_operation_allows_overlay(&record.payload) {
            continue;
        }
        // CREATE establishes the container; UPDATE / ARCHIVE / RESTORE fold
        // structural metadata + lifecycle on top, mirroring coland's
        // `apply_space_*`. A space op observed before its create is ignored
        // (no container to patch yet).
        if let Some(mut local) = local_space_create_from_raw_operation(record) {
            if !local_space_create_matches_realm(&local, realm_id) {
                continue;
            }
            let Some(local_realm_id) = local.realm_id.take() else {
                continue;
            };
            // A refreshed inventory can arrive before the submit callback.
            // The signed list create then already has a matching current row.
            if local.kind == "list"
                && kanban_operation_is_pending(record)
                && raw_operation_authored_create_target_id(&record.payload)
                    .is_some_and(|id| current_ids.contains(&id) || terminal_ids.contains(&id))
            {
                continue;
            }
            local.id = resolve_event_derived_target_alias(&aliases, &local.id);
            if terminal_ids.contains(&local.id) {
                continue;
            }
            local.parent_space_id = local
                .parent_space_id
                .as_deref()
                .map(|id| resolve_event_derived_target_alias(&aliases, id));
            if by_id.contains_key(&local.id) {
                // The endpoint row is already the current materialized Space.
                // Keep it and continue folding later update/lifecycle Events;
                // replacing it with the historical create would regress title
                // or state when a full-history member opens the Board.
                continue;
            } else {
                order.push(local.id.clone());
            }
            by_id.insert(
                local.id.clone(),
                crate::state::projection_views::SpaceContainerProjectionView {
                    space_id: local.id,
                    realm_id: local_realm_id,
                    kind: local.kind,
                    title: local.title,
                    state: arkret_sdk::SpaceState::Active,
                    rank: local.rank,
                    parent_space_id: local.parent_space_id,
                },
            );
            continue;
        }
        let Some(kind) = op_kind(record) else {
            continue;
        };
        if op_space_target_id(record).is_some_and(|id| current_ids.contains(&id))
            && !matches!(
                record.payload.get("write_state").and_then(Value::as_str),
                Some("queued" | "submitting" | "submitted")
            )
        {
            // Retain only the confirmed rank while its Space cell still lags.
            if kind == event_kind_str::SPACE_UPDATE
                && matches!(
                    record.payload.get("write_state").and_then(Value::as_str),
                    Some("synced" | "accepted" | "effective")
                )
                && let Some(id) = op_space_target_id(record)
                && let Some(view) = by_id.get_mut(&id)
                && view.state == arkret_sdk::SpaceState::Active
                && let Some(Some(rank)) = op_body(record)
                    .and_then(|b| b.get("patch"))
                    .and_then(|p| patch_entry_string(p, &["rank"]))
                && display_commit_ahead_of_current(
                    record,
                    current_entries,
                    |selector| matches!(selector,arkret_wire::CurrentSelector::Space{space_id} if space_id.as_str()==id),
                )
            {
                view.rank = Some(rank);
            }
            // Current has already selected the accepted metadata/lifecycle.
            // Only a pending local edit may overlay that value.
            continue;
        }
        match kind.as_str() {
            event_kind_str::SPACE_UPDATE => {
                if let Some(id) = op_space_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(&aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                    && view.state != arkret_sdk::SpaceState::Tombstoned
                {
                    apply_space_update_to_view(view, record);
                }
            }
            event_kind_str::SPACE_PARENT => {
                if let Some(id) = op_space_target_id(record)
                    && let Some(view) = by_id.get_mut(&id)
                    && view.state != arkret_sdk::SpaceState::Tombstoned
                    && let Some(parent) =
                        op_body(record).and_then(|body| body.get("parent_space_id"))
                {
                    view.parent_space_id = parent.as_str().map(str::to_owned);
                }
            }
            event_kind_str::SPACE_TOMBSTONE => {
                if let Some(id) = op_space_target_id(record) {
                    terminal_ids.insert(id);
                }
            }
            event_kind_str::SPACE_ARCHIVE => {
                if let Some(id) = op_space_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(&aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                    && view.state != arkret_sdk::SpaceState::Tombstoned
                {
                    view.state = arkret_sdk::SpaceState::Archived;
                }
            }
            event_kind_str::SPACE_RESTORE => {
                if let Some(id) = op_space_target_id(record)
                    .map(|id| resolve_event_derived_target_alias(&aliases, &id))
                    && let Some(view) = by_id.get_mut(&id)
                    && view.state != arkret_sdk::SpaceState::Tombstoned
                {
                    view.state = arkret_sdk::SpaceState::Active;
                }
            }
            _ => {}
        }
    }
    order
        .into_iter()
        .filter(|id| !terminal_ids.contains(id))
        .filter_map(|id| by_id.remove(&id))
        .collect()
}

/// The single event-sourced board projection. Folds the realm operation stream
/// (remote backfill / subscribe events + local optimistic ops, already
/// deduped by `upsert_raw_operation`) into columns, then layers content updates
/// and assignments via the existing decryption-aware overlays.
#[cfg(test)]
pub(crate) fn project_board(
    ops: &[RawOperationRecord],
    preferred_board_id: &str,
    realm_id: &str,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
) -> (Vec<KanbanColumn>, Vec<BoardSpaceOption>, Option<String>) {
    project_board_with_projection(ops, &[], &[], preferred_board_id, realm_id, decrypt_ctx)
}

/// Default-actor form of [`project_board_with_projection_for_actor`].
/// Only the projection tests need it: production always knows the signed-in
/// actor, because the board marks the viewer's own RSVP winner.
#[cfg(test)]
pub(crate) fn project_board_with_projection(
    ops: &[RawOperationRecord],
    projected_containers: &[crate::state::projection_views::SpaceContainerProjectionView],
    projected_strands: &[crate::state::projection_views::StrandProjectionView],
    preferred_board_id: &str,
    realm_id: &str,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
) -> (Vec<KanbanColumn>, Vec<BoardSpaceOption>, Option<String>) {
    project_board_with_projection_for_actor(
        ops,
        projected_containers,
        projected_strands,
        preferred_board_id,
        realm_id,
        decrypt_ctx,
        "",
        &[],
    )
}

#[cfg(test)]
pub(crate) fn project_board_with_projection_for_actor(
    ops: &[RawOperationRecord],
    projected_containers: &[crate::state::projection_views::SpaceContainerProjectionView],
    projected_strands: &[crate::state::projection_views::StrandProjectionView],
    preferred_board_id: &str,
    realm_id: &str,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    self_actor_id: &str,
    current_entries: &[arkret_wire::CurrentState],
) -> (Vec<KanbanColumn>, Vec<BoardSpaceOption>, Option<String>) {
    project_board_with_current_inventory_for_actor(
        ops,
        projected_containers,
        projected_strands,
        preferred_board_id,
        realm_id,
        decrypt_ctx,
        self_actor_id,
        current_entries,
        None,
    )
}

/// A position receipt can precede publication of the corresponding current cell.
fn position_ahead_of_current(
    record: &RawOperationRecord,
    entries: &[arkret_wire::CurrentState],
) -> bool {
    if !matches!(
        record.payload.get("write_state").and_then(Value::as_str),
        Some("accepted" | "effective" | "synced")
    ) {
        return false;
    }
    let (Some(strand), Some(board)) = (match op_kind(record).as_deref() {
        Some(event_kind_str::STRAND_CREATE) => (
            raw_operation_create_target_id(&record.payload),
            json_path_string(op_body(record), &["initial_placement", "board_space_id"]),
        ),
        Some(event_kind_str::STRAND_MOVE | event_kind_str::STRAND_REORDER) => (
            op_strand_target_id(record),
            json_path_string(op_body(record), &["board_space_id"]),
        ),
        _ => return false,
    }) else {
        return false;
    };
    display_commit_ahead_of_current(record, entries, |selector| {
        matches!(selector,
        arkret_wire::CurrentSelector::StrandPosition {board_space_id,strand_id} if board_space_id.as_str()==board && strand_id.as_str()==strand)
    })
}

/// Bridge the local create receipt to the first current cut covering it.
/// A later cut may omit the list, so a historical create alone cannot restore it.
fn local_list_receipt_ahead_of_cut(
    record: &RawOperationRecord,
    realm_id: &str,
    cut_position: Option<u64>,
) -> bool {
    let Some(cut_position) = cut_position else {
        return false;
    };
    let payload = &record.payload;
    let holder = payload
        .get("local_temporary_target_ref")
        .or_else(|| payload.get("local_target_ref"))
        .and_then(Value::as_str);
    let Some(marker) = payload.get("card_display_commit") else {
        return false;
    };
    holder == Some(record.operation_id.as_str())
        && record.realm_id.as_deref() == Some(realm_id)
        && raw_operation_kind_matches(payload, event_kind_str::SPACE_CREATE)
        && op_body(record)
            .and_then(|body| body.pointer("/object/kind"))
            .and_then(Value::as_str)
            == Some("list")
        && raw_operation_accepted_create_target_id(payload).is_some()
        && marker.pointer("/stream_ref/kind").and_then(Value::as_str) == Some("realm")
        && marker
            .pointer("/stream_ref/realm_id")
            .and_then(Value::as_str)
            == Some(realm_id)
        && marker
            .pointer("/revision/stream_position")
            .and_then(Value::as_u64)
            .is_some_and(|position| position > cut_position)
}

pub(crate) fn space_rank_receipt_ahead_of_current(
    record: &RawOperationRecord,
    entries: &[arkret_wire::CurrentState],
) -> bool {
    op_kind(record).as_deref() == Some(event_kind_str::SPACE_UPDATE)
        && matches!(
            record.payload.get("write_state").and_then(Value::as_str),
            Some("accepted" | "synced" | "effective")
        )
        && op_body(record)
            .and_then(|body| body.get("patch"))
            .and_then(|patch| patch_entry_string(patch, &["rank"]))
            .is_some_and(|rank| rank.is_some())
        && op_space_target_id(record).is_some_and(|id| {
            display_commit_ahead_of_current(record, entries, |selector| {
                matches!(selector,
                arkret_wire::CurrentSelector::Space { space_id } if space_id.as_str() == id)
            })
        })
}

fn display_commit_ahead_of_current(
    record: &RawOperationRecord,
    entries: &[arkret_wire::CurrentState],
    matches_cell: impl Fn(&arkret_wire::CurrentSelector) -> bool,
) -> bool {
    let Some(marker) = record.payload.get("card_display_commit") else {
        return false;
    };
    let (Some(_stream), Some(position)) = (
        marker
            .get("stream_ref")
            .and_then(|v| serde_json::from_value::<arkret_wire::StreamRef>(v.clone()).ok()),
        marker
            .pointer("/revision/stream_position")
            .and_then(Value::as_u64),
    ) else {
        return false;
    };
    !entries.iter().any(|entry| {
        let arkret_wire::CurrentState::Value {
            selector, revision, ..
        } = entry;
        matches_cell(selector) && revision.stream_position >= position
    })
}

pub(crate) fn project_board_with_current_inventory_for_actor(
    ops: &[RawOperationRecord],
    projected_containers: &[crate::state::projection_views::SpaceContainerProjectionView],
    projected_strands: &[crate::state::projection_views::StrandProjectionView],
    preferred_board_id: &str,
    realm_id: &str,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    self_actor_id: &str,
    current_entries: &[arkret_wire::CurrentState],
    inventory: Option<&KanbanCurrentInventory>,
) -> (Vec<KanbanColumn>, Vec<BoardSpaceOption>, Option<String>) {
    let complete_current = inventory.is_some();
    let (projected_containers, projected_strands) = inventory
        .map(|current| (current.containers.as_slice(), current.strands.as_slice()))
        .unwrap_or((projected_containers, projected_strands));
    let aliases = event_derived_target_aliases(ops);
    let preferred_board_id = resolve_event_derived_target_alias(&aliases, preferred_board_id);
    let mut containers = space_container_views_from_projection_and_ops(
        projected_containers,
        ops,
        realm_id,
        current_entries,
    );
    if let Some(inventory) = inventory {
        let mut visible = projected_containers
            .iter()
            .map(|view| view.space_id.clone())
            .collect::<BTreeSet<_>>();
        visible.extend(
            ops.iter()
                .filter(|record| {
                    kanban_operation_is_pending(record)
                        || local_list_receipt_ahead_of_cut(
                            record,
                            realm_id,
                            inventory.realm_stream_position,
                        )
                })
                .filter_map(local_space_create_from_raw_operation)
                .map(|local| resolve_event_derived_target_alias(&aliases, &local.id)),
        );
        containers.retain(|view| visible.contains(&view.space_id));
    }
    if let Some(ctx) = decrypt_ctx
        && let Some((account, device)) = ctx.identity
        && let Ok(device) = arkret_sdk::DeviceId::new(device.to_owned())
    {
        for view in &mut containers {
            if let Some(title) = crate::views::metadata::current_title(
                ctx.state_store,
                realm_id,
                &view.space_id,
                account,
                &device,
            ) {
                view.title = title;
            }
        }
    }
    let pending: Cow<'_, [RawOperationRecord]> = if complete_current {
        Cow::Owned(kanban_pending_operations(ops))
    } else {
        Cow::Borrowed(ops)
    };
    // RSVP history retains its authenticated source Event identity. Current
    // object inventory never comes from replaying historical creates/moves.
    let structural: Cow<'_, [RawOperationRecord]> = if complete_current {
        Cow::Owned(
            ops.iter()
                .filter(|record| {
                    kanban_operation_is_pending(record)
                        || position_ahead_of_current(record, current_entries)
                        || raw_operation_kind_matches(&record.payload, event_kind_str::RSVP_SET)
                })
                .cloned()
                .collect(),
        )
    } else {
        Cow::Borrowed(ops)
    };
    let mut strands = strand_views_with_aliases(projected_strands, &structural, &aliases);
    // A current-only lifecycle change must render without a projection-list
    // fetch or a historical Event. Local pending writes are overlaid below.
    for view in &mut strands {
        if let Ok(id) = arkret_sdk::StrandId::new(view.strand_id.clone())
            && let Some(current) = current_strand_value(current_entries, &id)
            && current.realm_id.as_str() == realm_id
        {
            view.state = current.state.unwrap_or(arkret_sdk::ObjectState::Active);
        }
    }
    let indexes = strands
        .iter()
        .enumerate()
        .map(|(index, view)| (view.strand_id.clone(), index))
        .collect::<BTreeMap<_, _>>();
    for record in ordered_operations(ops) {
        if !matches!(
            record.payload.get("write_state").and_then(Value::as_str),
            Some(
                "queued" | "submitting" | "forwarding" | "submitted" | "pending" | "pending_commit"
            )
        ) {
            continue;
        }
        let Some(index) = op_strand_target_id(record)
            .map(|id| resolve_event_derived_target_alias(&aliases, &id))
            .and_then(|id| indexes.get(&id))
        else {
            continue;
        };
        let view = &mut strands[*index];
        match op_kind(record).as_deref() {
            Some(event_kind_str::STRAND_ARCHIVE) => view.state = arkret_sdk::ObjectState::Archived,
            Some(event_kind_str::STRAND_RESTORE) => view.state = arkret_sdk::ObjectState::Active,
            _ => {}
        }
    }
    let (columns, board_options, board_id) = columns_from_lifecycle_projection_for_actor(
        &containers,
        &strands,
        &preferred_board_id,
        decrypt_ctx,
        self_actor_id,
    );
    // Render a local draft only until the accepted creation is projected.
    let columns = overlay_local_card_create_records(
        columns,
        &pending,
        board_id.as_deref().unwrap_or_default(),
    );
    let columns = overlay_local_card_update_records(columns, &pending, decrypt_ctx);
    let columns = overlay_local_card_assignment_records(columns, &pending);
    (columns, board_options, board_id)
}

/// Readiness of the Station's current state for one Strand.
///
/// The snapshot carries the whole Strand object under
/// `CurrentSelector::Strand`, signed at an exact `StreamCommit` revision, so
/// this is what an authoring surface consults before it writes: it must never
/// author against a Strand it has not observed, and it never re-derives the
/// value from Event order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StrandCurrentBasis {
    /// The Realm snapshot has not delivered this Strand's current result yet.
    Missing,
    /// Delivered, at this authority-signed revision.
    Revision(arkret_wire::CurrentRevision),
    /// Delivered more than once, or not as a decodable value.
    Unavailable,
}

pub(crate) fn strand_current_basis(
    entries: &[arkret_wire::CurrentState],
    strand_id: &arkret_sdk::StrandId,
) -> StrandCurrentBasis {
    let selector = arkret_wire::CurrentSelector::Strand {
        strand_id: strand_id.clone(),
    };
    let mut matching = entries.iter().filter(|entry| {
        let arkret_wire::CurrentState::Value {
            selector: found, ..
        } = entry;
        *found == selector
    });
    let Some(arkret_wire::CurrentState::Value { revision, .. }) = matching.next() else {
        return StrandCurrentBasis::Missing;
    };
    if matching.next().is_some() {
        return StrandCurrentBasis::Unavailable;
    }
    StrandCurrentBasis::Revision(revision.clone())
}

/// A local archive can already be visible while its Strand cell still says
/// active. Only the complete installed view may supply a lifecycle preimage.
pub(crate) fn lifecycle_current_view(
    store: &LocalStateStore,
    realm: &str,
) -> Option<crate::current_projection::RealmCurrentView> {
    if store.current_reset_required() || store.persist_error().is_some() {
        return None;
    }
    store.current_product_view_stamp(realm)?;
    let view = store.current_product_view()?;
    (view.realm_id == realm && view.ready()).then_some(view)
}

/// Pin the source state and CAS to the same displayed Strand. A newer
/// receipt may wake the view but cannot substitute for this object row.
pub(crate) fn strand_lifecycle_commit(
    view: &crate::current_projection::RealmCurrentView,
    card: &KanbanCard,
    target: StrandLifecycleState,
) -> Option<arkret_sdk::StreamCommitId> {
    let source = match target {
        StrandLifecycleState::Active => StrandLifecycleState::Archived,
        StrandLifecycleState::Archived => StrandLifecycleState::Active,
        _ => return None,
    };
    if !view.complete_cut || card.lifecycle != source {
        return None;
    }
    let id = arkret_sdk::StrandId::new(card.id.clone()).ok()?;
    let StrandCurrentBasis::Revision(revision) = strand_current_basis(&view.entries, &id) else {
        return None;
    };
    if card.authoring_basis.as_ref() != Some(&revision) {
        return None;
    }
    let strand = current_strand_value(&view.entries, &id)?;
    (strand.id.as_ref() == Some(&id)
        && strand.realm_id.as_str() == view.realm_id
        && strand_lifecycle_from_projection(strand.state.as_ref()?) == source)
        .then_some(revision.commit_id)
}

fn clear_unavailable_card_content(card: &mut KanbanCard) {
    card.authoring_basis = None;
    card.title = "Card content unavailable".to_owned();
    card.description.clear();
    card.description_body.clear();
    card.synthesis.clear();
    card.labels.clear();
    card.due.clear();
    card.calendar = CalendarCardFields::default();
    card.calendar_schedule_basis_refs.clear();
    card.calendar_rsvp = CalendarRsvpDisplay::default();
    card.locked_strand = None;
    card.state = CardState::Quarantined;
}

/// The Strand ids whose current state the board should demand, bounded
/// to the protocol's per-request target budget.
pub(crate) fn card_current_page(
    columns: &[KanbanColumn],
    page: usize,
    selected: Option<&KanbanCard>,
) -> (Vec<arkret_sdk::StrandId>, usize) {
    // Reserve one of the protocol's 32 targets for an open detail outside the page.
    const PAGE_SIZE: usize = 31;
    let mut seen = BTreeSet::new();
    let ids = columns
        .iter()
        .flat_map(|column| &column.cards)
        .filter_map(|card| arkret_sdk::StrandId::new(card.id.clone()).ok())
        .filter(|id| seen.insert(id.clone()))
        .collect::<Vec<_>>();
    let pages = ids.len().div_ceil(PAGE_SIZE).max(1);
    let mut requested = ids
        .into_iter()
        .skip(page.min(pages - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .collect::<Vec<_>>();
    if let Some(id) = selected.and_then(|card| arkret_sdk::StrandId::new(card.id.clone()).ok())
        && !requested.contains(&id)
    {
        requested.push(id);
    }
    requested.sort();
    (requested, pages)
}

/// Install object content and its authority-signed revision for each card.
///
/// The Realm snapshot's `CurrentSelector::Strand` result is the complete Strand
/// object the governance Station selected, signed at an exact `StreamCommit`
/// revision. Placement, lifecycle and assignment stay on the projection rows
/// this card was folded from; they are not re-derived here.
pub(crate) fn install_current_card_sources(
    columns: &mut [KanbanColumn],
    entries: &[arkret_wire::CurrentState],
    projected: &[crate::state::projection_views::StrandProjectionView],
    operations: &[RawOperationRecord],
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    actor: &str,
) -> BTreeSet<String> {
    let mut unreadable = BTreeSet::new();
    for column in columns {
        for card in &mut column.cards {
            let Ok(strand_id) = arkret_sdk::StrandId::new(card.id.clone()) else {
                continue;
            };
            let basis = strand_current_basis(entries, &strand_id);
            let revision = match basis {
                StrandCurrentBasis::Missing => {
                    card.authoring_basis = None;
                    if card.state == CardState::Synced {
                        clear_unavailable_card_content(card);
                    }
                    continue;
                }
                StrandCurrentBasis::Unavailable => {
                    clear_unavailable_card_content(card);
                    continue;
                }
                StrandCurrentBasis::Revision(revision) => revision,
            };
            let Some(strand) = current_strand_value(entries, &strand_id) else {
                card.authoring_basis = None;
                card.state = CardState::Quarantined;
                continue;
            };
            let mut view = projected
                .iter()
                .find(|row| row.strand_id == card.id)
                .cloned()
                .or_else(|| {
                    serde_json::from_value(serde_json::json!({
                        "strand_id": card.id, "realm_id": strand.realm_id, "state": "active"
                    }))
                    .ok()
                });
            let Some(mut view) = view.take() else {
                card.authoring_basis = None;
                card.state = CardState::Quarantined;
                continue;
            };
            let metadata_read = decrypt_ctx.and_then(|ctx| {
                let (account, device) = ctx.identity?;
                let device = arkret_sdk::DeviceId::new(device.to_owned()).ok()?;
                let envelope = strand.encrypted_metadata.as_ref()?;
                let secure = crate::secure_key_store::default_secure_key_store("inkson");
                Some(crate::identity::metadata::read_metadata_with_secure_store(
                    ctx.state_store,
                    ctx.realm_id,
                    &card.id,
                    envelope,
                    account,
                    &device,
                    secure.as_ref(),
                ))
            });
            let missing_original = matches!(
                metadata_read,
                Some(Err(
                    crate::identity::metadata::MetadataUnavailable::MissingOriginal
                ))
            );
            let opened_metadata = metadata_read
                .and_then(Result::ok)
                .and_then(|value| serde_json::from_value::<arkret_sdk::StrandMetadata>(value).ok());
            let readable = opened_metadata.is_some() || strand.encrypted_metadata.is_none();
            let metadata = opened_metadata
                .or(strand.metadata.clone())
                .unwrap_or_default();
            if readable {
                let mut checked = strand.clone();
                checked.encrypted_metadata = None;
                checked.metadata = Some(metadata.clone());
                if checked.validate_profile_activation().is_err()
                    || arkret_models_collaboration::objects::productivity::validate_calendar_event_metadata_fields(&metadata.fields).is_err()
                {
                    clear_unavailable_card_content(card);
                    continue;
                }
            }
            view.title = metadata.title.unwrap_or_default();
            view.summary = metadata.summary;
            view.fields = metadata.fields.into_iter().collect();
            let synthesis_basis = strand.synthesis_revision.clone();
            view.content = strand.content;
            view.encrypted_content = strand.encrypted_content;
            view.tracks = strand.tracks;
            view.schema_refs = strand.schema_refs.unwrap_or_default();
            // Strand current replaces object content, not the independently
            // folded accepted RSVP cells. The endpoint baseline omits them.
            view.rsvps = card.calendar_rsvp_cells.clone();
            view.schedule_revision_source = decrypt_ctx.and_then(|ctx| {
                let _ = ctx;
                let stream = arkret_wire::StreamRef::Realm {
                    realm_id: strand.realm_id.clone(),
                };
                let mut sources = entries.iter().filter_map(|entry| {
                    let arkret_sdk::CurrentState::Value { selector, revision: paired_revision, value } = entry;
                    matches!(selector, arkret_sdk::CurrentSelector::CalendarScheduleSource { strand_id: id } if id == &strand_id)
                        .then_some((paired_revision, value))
                });
                let (paired_revision, value) = sources.next()?;
                if sources.next().is_some() || paired_revision != &revision { return None; }
                let source: arkret_wire::CalendarScheduleSourceValue = serde_json::from_value(value.clone()).ok()?;
                source.validate_for_current(&strand.realm_id, &stream, &revision).ok()?;
                source.source.map(|source| source.event_id.event_digest().to_string())
            });
            let mut complete = card_from_strand_projection_for_actor(&view, decrypt_ctx, actor);
            // Current supplies the selected value and revision. Decryption still
            // requires the original authenticated Event carrying that exact
            // value; replaying whole historical patches here would replace newer
            // current fields with stale content.
            if let Some(ctx) = decrypt_ctx {
                for (field, text, locked) in [
                    (
                        strand_projection_description_content(&view),
                        &mut complete.description_body,
                        &mut complete.description_locked,
                    ),
                    (
                        strand_projection_synthesis_content(&view),
                        &mut complete.synthesis,
                        &mut complete.synthesis_locked,
                    ),
                ] {
                    if let Some((value, path)) = field
                        && value_is_mls_envelope(&value)
                        && let Some(plaintext) = operations.iter().rev().find_map(|record| {
                            private_strand_event_field_text(
                                ctx,
                                record.payload.get("event")?,
                                &card.id,
                                path,
                                &value,
                            )
                        })
                    {
                        *text = plaintext;
                        *locked = false;
                    }
                }
                if complete.calendar.location_locked
                    && let Some(calendar) = operations.iter().rev().find_map(|record| {
                        let event = record.payload.get("event")?;
                        let calendar = calendar_fields_from_metadata_and_event(
                            &view.fields,
                            Some(ctx),
                            &card.id,
                            Some(event),
                        );
                        (!calendar.location_locked).then_some(calendar)
                    })
                {
                    complete.calendar = calendar;
                }
            }
            complete.rank = card.rank.clone();
            complete.state = card.state;
            complete.lifecycle = card.lifecycle;
            complete.assignee = card.assignee.clone();
            complete.assigned_to_relations = card.assigned_to_relations.clone();
            complete.authoring_basis = Some(revision);
            complete.synthesis_basis = synthesis_basis;
            if missing_original {
                unreadable.insert(card.id.clone());
            }
            *card = complete;
        }
    }
    unreadable
}

/// Decode the Strand object the Station selected as current for `strand_id`.
fn current_strand_value(
    entries: &[arkret_wire::CurrentState],
    strand_id: &arkret_sdk::StrandId,
) -> Option<arkret_sdk::Strand> {
    crate::current_projection::current_strand(entries, strand_id)
}

#[cfg(test)]
mod tests;
