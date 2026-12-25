use serde::Deserialize;

use super::*;

/// Read a placement slot (`board_space_id` / `list_space_id` / `rank`) off a
/// Strand projection row.
///
/// Placement is derived truth for the `ak.component.strand.position.v1` cell,
/// so it reaches the client on the row's own top-level columns — from the
/// server projection, or from a locally folded `ak.strand.move` /
/// `ak.strand.reorder`. Unlike [`strand_projection_field_string`] this NEVER
/// falls back to the open `metadata.fields` map: `strand.schema.json` forbids
/// these three names there exactly so a second placement source cannot exist,
/// and honouring one on read would let a non-conforming producer place cards
/// through a carrier the schema rejects.
pub(crate) fn strand_projection_placement_string(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn strand_projection_field_string(
    strand: &crate::state::projection_views::StrandProjectionView,
    top_level: Option<&str>,
    field_names: &[&str],
) -> Option<String> {
    top_level
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            field_names.iter().find_map(|field_name| {
                strand
                    .fields
                    .get(*field_name)
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .map(ToOwned::to_owned)
            })
        })
}

pub(crate) fn strand_projection_labels(
    strand: &crate::state::projection_views::StrandProjectionView,
) -> Vec<String> {
    match strand.fields.get("labels") {
        Some(Value::Array(labels)) => labels
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn strand_projection_assignee(
    strand: &crate::state::projection_views::StrandProjectionView,
) -> Option<String> {
    let mut actors = Vec::new();
    for relation in &strand.assigned_to_relations {
        if !actors.contains(&relation.actor_id) {
            actors.push(relation.actor_id.clone());
        }
    }
    if actors.is_empty() {
        return None;
    }
    Some(
        actors
            .iter()
            .map(crate::models::actor_presentation_id)
            .collect::<Vec<_>>()
            .join(", "),
    )
}

pub(crate) fn strand_projection_assigned_to_relations(
    strand: &crate::state::projection_views::StrandProjectionView,
) -> Vec<CardAssignedToRelation> {
    strand
        .assigned_to_relations
        .iter()
        .filter_map(|relation| {
            let relation_id = relation.relation_id.trim();
            let actor_id = &relation.actor_id;
            (!relation_id.is_empty()).then(|| CardAssignedToRelation {
                relation_id: relation_id.to_owned(),
                actor_id: actor_id.to_owned(),
            })
        })
        .collect()
}

/// Whether this Strand row's own content arrived encrypted.
///
/// The row carries its Description and Synthesis content in exactly one of the
/// mutually exclusive plaintext / `encrypted_*` slots, so which slot the
/// projection filled is the complete answer. `None` means no content slot has
/// arrived yet, which is not evidence of plaintext: callers that could leak a
/// private field fail closed on it.
pub(crate) fn strand_projection_security_state(
    strand: &crate::state::projection_views::StrandProjectionView,
) -> Option<bool> {
    let path = strand_projection_description_content(strand)
        .or_else(|| strand_projection_synthesis_content(strand))
        .map(|(_, path)| path)?;
    Some(matches!(
        path,
        KANBAN_ENCRYPTED_CONTENT_PATH | KANBAN_ENCRYPTED_SYNTHESIS_CONTENT_PATH
    ))
}

pub(crate) fn strand_body_display_text(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if let Ok(block) = arkret_sdk::ContentBlock::deserialize(value)
        && block.kind == arkret_sdk::ContentBlockKind::Text
    {
        return block.body;
    }
    let mut lines = Vec::new();
    collect_content_text(value, &mut lines);
    lines
        .into_iter()
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn collect_content_text(value: &Value, lines: &mut Vec<String>) {
    match value {
        Value::String(text) => lines.push(text.clone()),
        Value::Array(items) => {
            for item in items {
                collect_content_text(item, lines);
            }
        }
        Value::Object(object) => {
            for key in [
                "body",
                "text",
                "markdown",
                "plain_text",
                "content",
                "parts",
                "caption",
                "alt",
            ] {
                if let Some(child) = object.get(key) {
                    collect_content_text(child, lines);
                }
            }
        }
        _ => {}
    }
}

/// Default-actor form of [`card_from_strand_projection_for_actor`].
/// Test-only, for the same reason.
#[cfg(test)]
pub(crate) fn card_from_strand_projection(
    strand: &crate::state::projection_views::StrandProjectionView,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
) -> KanbanCard {
    card_from_strand_projection_for_actor(strand, decrypt_ctx, "")
}

/// Same as [`card_from_strand_projection`], with the signed-in actor so the
/// card can mark which RSVP winner is the viewer's own answer.
pub(crate) fn card_from_strand_projection_for_actor(
    strand: &crate::state::projection_views::StrandProjectionView,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    self_actor_id: &str,
) -> KanbanCard {
    let opened_title = decrypt_ctx.and_then(|ctx| {
        let (account, device) = ctx.identity?;
        let device = arkret_sdk::DeviceId::new(device.to_owned()).ok()?;
        crate::views::metadata::current_title(
            ctx.state_store,
            ctx.realm_id,
            &strand.strand_id,
            account,
            &device,
        )
    });
    let title = if let Some(title) = opened_title {
        title
    } else if strand.title.trim().is_empty() {
        strand.strand_id.clone()
    } else {
        strand.title.clone()
    };
    let summary = strand_projection_field_string(
        strand,
        strand.summary.as_deref(),
        &["summary", "description"],
    )
    .unwrap_or_default();
    let discussion_visibility =
        strand_projection_field_string(strand, None, &["discussion_visibility", "visibility"]);
    let locked_strand = if discussion_visibility.as_deref() == Some("locked") {
        Some(LockedStrand {
            strand_id_hash: strand_projection_field_string(strand, None, &["discussion_ref_hash"])
                .unwrap_or_else(|| format!("sha256:{}", strand.strand_id)),
            reason: strand_projection_field_string(strand, None, &["locked_reason"])
                .unwrap_or_else(|| {
                    "Locked discussion: title and members are not disclosed.".to_owned()
                }),
        })
    } else {
        None
    };
    let external_visibility = if locked_strand.is_some() {
        "Locked discussion (lazy_link)".to_owned()
    } else {
        "Board only".to_owned()
    };
    let history_access = strand_projection_field_string(strand, None, &["history_access"])
        .unwrap_or_else(|| {
            if locked_strand.is_some() {
                "lazy_link (cross-Space)".to_owned()
            } else {
                "Managed by board".to_owned()
            }
        });
    // X10.2: bind the content value + its canonical path once so the display
    // text and the locked decision can never read different sources.
    let strand_description_field = strand_projection_description_content(strand);
    let strand_description_value = strand_description_field.as_ref().map(|(value, _)| value);
    let strand_description_path = strand_description_field
        .as_ref()
        .map(|(_, path)| *path)
        .unwrap_or(KANBAN_CONTENT_PATH);
    let strand_synthesis_field = strand_projection_synthesis_content(strand);
    let strand_synthesis_value = strand_synthesis_field.as_ref().map(|(value, _)| value);
    let strand_synthesis_path = strand_synthesis_field
        .as_ref()
        .map(|(_, path)| *path)
        .unwrap_or(KANBAN_SYNTHESIS_CONTENT_PATH);
    KanbanCard {
        synthesis_basis: None,
        id: strand.strand_id.clone(),
        rank: strand_projection_placement_string(strand.rank.as_deref()).unwrap_or_default(),
        title: title.clone(),
        description: summary,
        description_body: private_strand_field_text(
            decrypt_ctx,
            &strand.strand_id,
            strand_description_path,
            strand_description_value,
        ),
        synthesis: private_strand_field_text(
            decrypt_ctx,
            &strand.strand_id,
            strand_synthesis_path,
            strand_synthesis_value,
        ),
        synthesis_locked: private_strand_field_locked(
            decrypt_ctx,
            &strand.strand_id,
            strand_synthesis_path,
            strand_synthesis_value,
        ),
        description_locked: private_strand_field_locked(
            decrypt_ctx,
            &strand.strand_id,
            strand_description_path,
            strand_description_value,
        ),
        created_by: strand
            .created_by
            .clone()
            .or_else(|| strand_projection_field_string(strand, None, &["created_by", "actor_id"]))
            .unwrap_or_default(),
        created_at: strand
            .created_at
            .clone()
            .or_else(|| strand_projection_field_string(strand, None, &["created_at", "timestamp"]))
            .unwrap_or_default(),
        updated_by: strand
            .updated_by
            .clone()
            .or_else(|| strand_projection_field_string(strand, None, &["updated_by"]))
            .unwrap_or_default(),
        updated_at: strand
            .updated_at
            .clone()
            .or_else(|| strand_projection_field_string(strand, None, &["updated_at", "edited_at"]))
            .unwrap_or_default(),
        labels: strand_projection_labels(strand),
        assignee: strand_projection_assignee(strand).unwrap_or_else(|| "—".to_owned()),
        assigned_to_relations: strand_projection_assigned_to_relations(strand),
        due: strand_projection_field_string(strand, None, &["due_at", "due", "due_date"])
            .unwrap_or_default(),
        // Fold the projected RSVP winner for the card's base occurrence. The
        // self actor is filled in by the view layer, which knows the session.
        calendar_rsvp: calendar_rsvp_display_with_decrypt(
            &strand.rsvps,
            &strand
                .schedule_revision_source
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            None,
            self_actor_id,
            decrypt_ctx,
            &strand.strand_id,
        ),
        calendar_rsvp_cells: strand.rsvps.clone(),
        authoring_basis: None,
        calendar_schedule_basis_refs: strand.schedule_revision_source.iter().cloned().collect(),
        calendar: calendar_fields_from_metadata(&strand.fields, decrypt_ctx, &strand.strand_id),
        primary_strand_id: strand.strand_id.clone(),
        locked_strand,
        external_visibility,
        history_access,
        security_encrypted: strand_projection_security_state(strand),
        state: CardState::Synced,
        lifecycle: strand_lifecycle_from_projection(&strand.state),
    }
}
