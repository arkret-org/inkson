//! Strand lifecycle / tracks / watch / position builders.

use arkret_wire::event_kind_str;
use serde_json::{Value, json};

use super::{
    TypedOperationBuilder, patch_from_value, strand_id_value, strand_move_payload,
    strand_object_patch_payload, strand_reorder_payload, strand_tracks_update_payload,
};

/// Build a `ak.strand.tracks.update` operation. Spec:
/// `arkret/spec/v1/zh/models/strand-and-message.md §3` (post dc01ad7).
///
/// This is the single unified track-mutation event that replaces
/// `ak.strand.track.{enable,disable,update,set_primary}`.
/// `patch` is a `ak.patch.v1` JSON Patch object against the `Strand.tracks`
/// map (keys are track names like `synthesis` / `discussion`). For
/// example, enabling the `discussion` track is:
///
/// ```json
/// { "tracks.discussion.enabled": { "$op": "set", "value": true } }
/// ```
///
/// Disabling, renaming, or marking a track primary all flow through the
/// same patch shape. Callers that only know a track name should compose
/// the patch via the helpers below (`strand_tracks_update_enable`,
/// `strand_tracks_update_disable`, `strand_tracks_update_set_primary`).
pub fn strand_tracks_update(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    patch: serde_json::Value,
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    let patch = patch_from_value(strand_id, patch)?;
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandTracksUpdate>(
            realm_id,
            actor,
            strand_tracks_update_payload(strand_id, patch, expected_commit_id)?,
        )
        .target_ref(strand_id),
    )
}

/// Closed v1 business stage vocabulary (`strand-and-message.md` §3.2).
pub const STANDARD_STRAND_STAGES: &[&str] = &[
    "draft",
    "proposed",
    "planned",
    "in_progress",
    "blocked",
    "done",
    "cancelled",
    "superseded",
];

/// Closed v1 standard track names (`track-name-registry.json`).
pub const STANDARD_STRAND_TRACKS: &[&str] = &["discussion", "synthesis"];

/// Check whether `stage` is one of the 8 closed v1 Strand stages.
pub fn is_valid_strand_stage(stage: &str) -> bool {
    STANDARD_STRAND_STAGES.contains(&stage)
}

/// Bind stage writes to the accepted Strand revision, including initialization.

pub fn strand_stage_set(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    stage: &str,
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    anyhow::ensure!(
        is_valid_strand_stage(stage),
        "unknown Strand stage: {stage}"
    );
    let payload = arkret_sdk::StrandStageSetPayload {
        strand_id: strand_id_value(strand_id)?,
        stage: stage.to_owned(),
        expected_commit_id,
    };
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandStageSet>(
            realm_id, actor, payload,
        )
        .target_ref(strand_id),
    )
}

/// Enable one standard track (`discussion` or `synthesis`) on a Strand (`G-21`).
pub fn strand_tracks_update_enable(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    track: &str,
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    anyhow::ensure!(
        STANDARD_STRAND_TRACKS.contains(&track),
        "unknown Strand track: {track}"
    );
    let key = format!("tracks.{track}.enabled");
    let patch = json!({ key: { "$op": "set", "value": true } });
    strand_tracks_update(realm_id, actor, strand_id, patch, expected_commit_id)
}

/// Disable one standard track on a Strand (`G-21`), rejecting illegal
/// combinations that would leave zero enabled tracks.
pub fn strand_tracks_update_disable(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    track: &str,
    currently_enabled_tracks: &[&str],
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    anyhow::ensure!(
        STANDARD_STRAND_TRACKS.contains(&track),
        "unknown Strand track: {track}"
    );
    let other = if track == "discussion" {
        "synthesis"
    } else {
        "discussion"
    };
    anyhow::ensure!(
        currently_enabled_tracks.contains(&other),
        "cannot disable the only remaining enabled track on a Strand"
    );
    let patch = json!({
        (format!("tracks.{track}.enabled")): { "$op": "set", "value": false },
        (format!("tracks.{track}.primary")): { "$op": "set", "value": false },
        (format!("tracks.{other}.primary")): { "$op": "set", "value": true }
    });
    strand_tracks_update(realm_id, actor, strand_id, patch, expected_commit_id)
}

/// Switch primary atomically while both tracks are active.
pub fn strand_tracks_update_set_primary(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    track: &str,
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    anyhow::ensure!(
        STANDARD_STRAND_TRACKS.contains(&track),
        "unknown Strand track: {track}"
    );
    let patch = json!({
        "tracks.discussion.primary": { "$op": "set", "value": track == "discussion" },
        "tracks.synthesis.primary": { "$op": "set", "value": track == "synthesis" }
    });
    strand_tracks_update(realm_id, actor, strand_id, patch, expected_commit_id)
}

/// Build a `ak.strand.archive` operation. Spec: `strand-and-message.md §3`
/// and `common-fields.md §5.1`; payload shape is
/// `strand_state_transition_payload` from
/// `artifacts/schemas/event-payload.schema.json`, requiring `strand_id` and
/// `expected_commit_id`. SDK reducer rejects with `strand_not_active` when
/// source state is not `active`.
pub fn strand_archive(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    let payload = arkret_sdk::StrandStateTransitionPayload {
        strand_id: strand_id_value(strand_id)?,
        expected_commit_id,
        reason: None,
    };
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandArchive>(
            realm_id, actor, payload,
        )
        .target_ref(strand_id),
    )
}

/// Build a `ak.strand.restore` operation. Reverses [`strand_archive`]
/// (`archived -> active`). SDK reducer rejects with `strand_not_archived`
/// when source state is not `archived`. Payload shape uses
/// `strand_state_transition_payload`.
pub fn strand_restore(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    let payload = arkret_sdk::StrandStateTransitionPayload {
        strand_id: strand_id_value(strand_id)?,
        expected_commit_id,
        reason: None,
    };
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandRestore>(
            realm_id, actor, payload,
        )
        .target_ref(strand_id),
    )
}

/// Build a `ak.strand.update` delta operation using the canonical
/// `ak.patch.v1` payload shape. Non-create Strand updates should carry
/// only changed fields; callers are responsible for composing patch paths
/// that are valid for the Strand schema/profile.
pub fn strand_update_patch(
    realm_id: &str,
    actor: &str,
    strand_id: &str,
    patch: serde_json::Value,
    expected_commit_id: arkret_sdk::StreamCommitId,
) -> anyhow::Result<TypedOperationBuilder> {
    let patch = patch_from_value(strand_id, patch)?;
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandUpdate>(
            realm_id,
            actor,
            strand_object_patch_payload(strand_id, patch, expected_commit_id)?,
        )
        .target_ref(strand_id),
    )
}

/// Strand position update. The payload retains the optional observed position;
/// the complete observed value is an explicit CAS guard, while omission
/// requests no concurrency guard. The Station determines accepted order.
pub fn strand_position_update(
    realm_id: &str,
    actor: &str,
    kind: &str,
    board_space_id: &str,
    strand_id: &str,
    expected_position: Value,
    effect_position: Value,
) -> anyhow::Result<TypedOperationBuilder> {
    let expected: Option<arkret_sdk::StrandPositionCurrent> =
        serde_json::from_value(expected_position)
            .map_err(|error| anyhow::anyhow!("invalid complete expected position: {error}"))?;
    if kind == event_kind_str::STRAND_MOVE && effect_position.is_null() {
        let current = expected.ok_or_else(|| {
            anyhow::anyhow!("requires complete effect_position or an observed position to clear")
        })?;
        let payload = arkret_sdk::StrandMovePayload::clear(
            super::space_id_value(board_space_id)?,
            strand_id_value(strand_id)?,
            current,
        );
        return Ok(
            TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandMove>(
                realm_id, actor, payload,
            )
            .target_ref(strand_id),
        );
    }
    let effect: arkret_sdk::StrandPositionCurrent = serde_json::from_value(effect_position)
        .map_err(|error| anyhow::anyhow!("requires complete effect_position: {error}"))?;
    let effect_space = effect.list_space_id.as_str();
    let effect_rank = effect.rank.as_str();
    let expected_space = expected
        .as_ref()
        .map(|position| position.list_space_id.as_str());
    let expected_pair = expected
        .as_ref()
        .map(|position| (position.list_space_id.as_str(), position.rank.as_str()));

    // Strong types: strand_reorder_payload / strand_move_payload
    // (additionalProperties:false). The reorder path stays within a
    // single List Space (effect_space == space_id); the move path treats
    // effect_space as the destination target_space_id and carries the
    // optional source hint and exact whole-value compare-and-set preimage.
    match kind {
        event_kind_str::STRAND_REORDER => {
            let payload = strand_reorder_payload(
                board_space_id,
                strand_id,
                effect_space,
                effect_rank,
                expected_pair,
            )?;
            Ok(
                TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandReorder>(
                    realm_id, actor, payload,
                )
                .target_ref(strand_id),
            )
        }
        _ => {
            let payload = strand_move_payload(
                board_space_id,
                strand_id,
                effect_space,
                effect_rank,
                expected_space,
                expected_pair,
            )?;
            Ok(
                TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandMove>(
                    realm_id, actor, payload,
                )
                .target_ref(strand_id),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    const STRAND: &str = "ak:strand:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1";
    const ACTOR: &str = "ak:did_core:web:alice.example";

    #[test]
    fn strand_stage_set_validates_closed_stages_and_revision() {
        let init = strand_stage_set(
            REALM,
            ACTOR,
            STRAND,
            "in_progress",
            arkret_sdk::StreamCommitId::from_digest([1; 32]),
        )
        .unwrap()
        .build_sdk_event("inkson")
        .unwrap();
        assert_eq!(init.kind(), &arkret_sdk::EventKind::StrandStageSet);

        let transition = strand_stage_set(
            REALM,
            ACTOR,
            STRAND,
            "blocked",
            arkret_sdk::StreamCommitId::from_digest([2; 32]),
        )
        .unwrap()
        .build_sdk_event("inkson")
        .unwrap();
        assert_eq!(transition.kind(), &arkret_sdk::EventKind::StrandStageSet);

        assert!(
            strand_stage_set(
                REALM,
                ACTOR,
                STRAND,
                "invalid",
                arkret_sdk::StreamCommitId::from_digest([3; 32])
            )
            .is_err()
        );
    }

    #[test]
    fn track_configuration_and_strand_content_have_distinct_patch_paths() {
        let cid = arkret_sdk::StreamCommitId::from_digest([9; 32]);
        let title = json!({"metadata.title": {"$op": "set", "value": "Title"}});
        let enabled = json!({"tracks.synthesis.enabled": {"$op": "set", "value": true}});
        assert!(strand_tracks_update(REALM, ACTOR, STRAND, title, cid.clone()).is_err());
        assert!(strand_update_patch(REALM, ACTOR, STRAND, enabled, cid).is_err());
    }

    #[test]
    fn strand_track_updates_reject_illegal_zero_track_combination() {
        let cid = arkret_sdk::StreamCommitId::from_digest([9; 32]);
        let enabled = strand_tracks_update_enable(REALM, ACTOR, STRAND, "synthesis", cid.clone())
            .unwrap()
            .build_sdk_event("inkson")
            .unwrap();
        assert_eq!(enabled.kind(), &arkret_sdk::EventKind::StrandTracksUpdate);

        // Disabling discussion when synthesis is also enabled is allowed.
        assert!(
            strand_tracks_update_disable(
                REALM,
                ACTOR,
                STRAND,
                "discussion",
                &["discussion", "synthesis"],
                cid.clone(),
            )
            .is_ok()
        );
        // Disabling the only remaining enabled track must fail closed.
        assert!(
            strand_tracks_update_disable(
                REALM,
                ACTOR,
                STRAND,
                "discussion",
                &["discussion"],
                cid.clone(),
            )
            .is_err()
        );
        // Unknown track name must fail closed.
        assert!(strand_tracks_update_set_primary(REALM, ACTOR, STRAND, "unknown", cid).is_err());
    }
}
