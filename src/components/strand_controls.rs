//! Shared compact controls for Strand business stage (`G-20`), dynamic track
//! toggling & primary-track selection (`G-21`), and first-class object
//! relations / board detach (`G-22`).

use std::collections::BTreeMap;
use std::rc::Rc;

use glory::prelude::*;

use crate::operation::ak_ops::{COLLABORATION_RELATION_KINDS, STANDARD_STRAND_STAGES};
use crate::presentation::{InksonContext, View, widgets};
use crate::state::LocalStateStore;
use crate::transport::auth::with_event_submitter;
use crate::views::helpers::short_protocol_id;

/// One displayed object-to-object relation attached to a Strand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrandRelationRow {
    pub kind: String,
    pub target_ref: String,
    pub label: String,
    pub incoming_blocker: bool,
}

/// Authoritative Strand workflow snapshot read from the current verified cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrandWorkflowSnapshot {
    pub stage: Option<String>,
    pub discussion_enabled: bool,
    pub synthesis_enabled: bool,
    pub primary_track: String,
    pub relations: Vec<StrandRelationRow>,
}

impl Default for StrandWorkflowSnapshot {
    fn default() -> Self {
        Self {
            stage: None,
            discussion_enabled: true,
            synthesis_enabled: true,
            primary_track: "discussion".to_owned(),
            relations: Vec::new(),
        }
    }
}

/// Read the authoritative stage, enabled tracks, primary track, and object
/// relations for `strand_id` in `realm_id` from [`LocalStateStore`].
pub fn read_strand_workflow_snapshot(
    store: &LocalStateStore,
    realm_id: &str,
    strand_id: &str,
) -> StrandWorkflowSnapshot {
    let Some(view) = store.current_product_view() else {
        return StrandWorkflowSnapshot::default();
    };
    if view.realm_id != realm_id {
        return StrandWorkflowSnapshot::default();
    }

    let mut titles: BTreeMap<String, String> = BTreeMap::new();
    let mut snapshot = StrandWorkflowSnapshot::default();
    let mut raw_relations: Vec<arkret_sdk::Relation> = Vec::new();

    for entry in &view.entries {
        match entry {
            arkret_sdk::CurrentState::Value {
                selector: arkret_sdk::CurrentSelector::Strand { strand_id: sid },
                value,
                ..
            } => {
                if let Ok(strand) = serde_json::from_value::<arkret_sdk::Strand>(value.clone()) {
                    if let Some(title) = strand
                        .metadata
                        .as_ref()
                        .and_then(|m| serde_json::to_value(m).ok())
                        .and_then(|v| {
                            v.get("title")
                                .and_then(serde_json::Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                        })
                    {
                        titles.insert(sid.to_string(), title);
                    }
                    if sid.as_str() == strand_id {
                        snapshot.stage = strand
                            .stage
                            .as_ref()
                            .and_then(|s| serde_json::to_value(s).ok())
                            .and_then(|v| v.as_str().map(str::to_owned));
                        let enabled = |name: &str| {
                            strand
                                .tracks
                                .get(name)
                                .is_some_and(|track| track.enabled != Some(false))
                        };
                        snapshot.discussion_enabled = enabled("discussion");
                        snapshot.synthesis_enabled = enabled("synthesis");
                        snapshot.primary_track =
                            arkret_models_collaboration::objects::profiles::resolve_primary_track(
                                &strand.tracks,
                                None,
                            )
                            .ok()
                            .flatten()
                            .map(|(name, _)| name.clone())
                            .unwrap_or_default();
                    }
                }
            }
            arkret_sdk::CurrentState::Value {
                selector:
                    arkret_sdk::CurrentSelector::Relation {
                        primary_conflict_domain,
                    },
                value,
                ..
            } => {
                if let Ok(realm) = arkret_sdk::RealmId::new(realm_id)
                    && let Ok(rel) = arkret_sdk::Relation::from_materialized_current_value(
                        value,
                        &realm,
                        primary_conflict_domain,
                    )
                    && rel.state != Some(arkret_sdk::RelationState::Tombstoned)
                {
                    raw_relations.push(rel);
                }
            }
            _ => {}
        }
    }

    for rel in raw_relations {
        let Some(kind) = serde_json::to_value(&rel.relation_kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
        else {
            continue;
        };
        if rel.from_ref.as_object_ref() == Some(strand_id)
            && COLLABORATION_RELATION_KINDS.contains(&kind.as_str())
            && let Some(target_ref) = rel.to_ref.as_object_ref()
        {
            let label = titles.get(target_ref).cloned().unwrap_or_default();
            snapshot.relations.push(StrandRelationRow {
                kind,
                target_ref: target_ref.to_owned(),
                label,
                incoming_blocker: false,
            });
        } else if rel.to_ref.as_object_ref() == Some(strand_id)
            && kind == "blocks"
            && let Some(blocker_ref) = rel.from_ref.as_object_ref()
        {
            let label = titles.get(blocker_ref).cloned().unwrap_or_default();
            snapshot.relations.push(StrandRelationRow {
                kind: "blocks".to_owned(),
                target_ref: blocker_ref.to_owned(),
                label,
                incoming_blocker: true,
            });
        }
    }

    snapshot
}

/// True when any relation marks this Strand as blocked by a predecessor.
pub fn has_blocking_dependency(relations: &[StrandRelationRow]) -> bool {
    relations
        .iter()
        .any(|row| row.incoming_blocker || row.kind == "depends_on")
}

/// Translation key for one of the 8 closed v1 Strand stages.
pub fn stage_label_key(stage: &str) -> &'static str {
    match stage {
        "draft" => "strand.stage.draft",
        "proposed" => "strand.stage.proposed",
        "planned" => "strand.stage.planned",
        "in_progress" => "strand.stage.in_progress",
        "blocked" => "strand.stage.blocked",
        "done" => "strand.stage.done",
        "cancelled" => "strand.stage.cancelled",
        "superseded" => "strand.stage.superseded",
        _ => "strand.stage.unset",
    }
}

/// Translation key for a first-class collaboration relation kind.
pub fn relation_kind_label_key(kind: &str) -> &'static str {
    match kind {
        "depends_on" => "strand.relation.depends_on",
        "blocks" => "strand.relation.blocks",
        "references" => "strand.relation.references",
        "derived_from" => "strand.relation.derived_from",
        _ => "strand.relation.references",
    }
}

/// Compact native/web `<select>` Strand `stage` control (`G-20`). Shows an
/// explicit unset option when no stage has been set — never fabricates a
/// default stage, and fits narrow 240px sidebars cleanly.
pub fn strand_stage_selector(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
    strand_id: String,
    current_stage: Option<String>,
) -> View {
    let selected = scope.cage(current_stage.clone().unwrap_or_default());
    let busy = scope.cage(false);
    let status = scope.cage(String::new());
    let weak = scope.downgrade();

    let mut options = Vec::with_capacity(STANDARD_STRAND_STAGES.len() + 1);
    options.push((String::new(), crate::i18n::tr("strand.stage.unset")));
    for &stage in STANDARD_STRAND_STAGES {
        options.push((stage.to_owned(), crate::i18n::tr(stage_label_key(stage))));
    }

    let select_ctx = context.clone();
    let picker = crate::views::settings::widgets::choice(
        scope,
        context,
        "strand-stage-select",
        "strand.stage.title",
        selected,
        options,
        scope.bond(move || !busy.get()),
        move |next| {
            if next.is_empty() || next == selected.get_untracked() {
                return;
            }
            let Some(owner) = weak.upgrade() else { return };
            let ctx = select_ctx.clone();
            let realm = realm_id.clone();
            let strand = strand_id.clone();
            let Some(revision) = ctx.state_store.read(|store| {
                let view = store.current_product_view()?;
                if view.realm_id != realm {
                    return None;
                }
                view.entries.iter().find_map(|row| match row {
                    arkret_sdk::CurrentState::Value {
                        selector: arkret_sdk::CurrentSelector::Strand { strand_id },
                        revision,
                        ..
                    } if strand_id.as_str() == strand => Some(revision.commit_id.clone()),
                    _ => None,
                })
            }) else {
                return;
            };
            let chosen = next.clone();
            let generation = ctx.session_generation.get_untracked();
            let account = ctx.active_account.get_untracked();
            busy.revise(|b| *b = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                let res = with_event_submitter(
                    &ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    |submitter| async move {
                        crate::transport::realm_write::set_strand_stage(
                            &submitter,
                            &realm,
                            &strand_actor(&actor),
                            &strand,
                            &chosen,
                            revision,
                        )
                        .await
                    },
                )
                .await;
                if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                    return;
                }
                match res {
                    Ok(_) => {
                        selected.revise(|v| *v = next.clone());
                        status.revise(String::clear);
                    }
                    Err(err) => status.revise(|s| *s = err.display()),
                }
                busy.revise(|b| *b = false);
            });
        },
    );

    widgets::stack(
        "strand-stage-control",
        vec![
            picker,
            widgets::reactive_distinct(status, |_, msg| {
                if msg.is_empty() {
                    widgets::empty()
                } else {
                    widgets::paragraph("muted", msg)
                }
            }),
        ],
    )
}

fn strand_actor(actor: &str) -> String {
    actor.to_owned()
}

/// Compact Strand track toggle & primary-track switcher (`G-21`).
pub fn strand_track_controls(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
    strand_id: String,
    discussion_enabled: bool,
    synthesis_enabled: bool,
    primary_track: String,
) -> View {
    let busy = scope.cage(false);
    let status = scope.cage(String::new());
    let weak = scope.downgrade();
    let enabled_tracks: Vec<&'static str> = [
        discussion_enabled.then_some("discussion"),
        synthesis_enabled.then_some("synthesis"),
    ]
    .into_iter()
    .flatten()
    .collect();

    let mut rows: Vec<View> = Vec::with_capacity(2);
    for (track, is_enabled, label_key) in [
        ("discussion", discussion_enabled, "strand.track.discussion"),
        ("synthesis", synthesis_enabled, "strand.track.synthesis"),
    ] {
        let can_toggle = !is_enabled || enabled_tracks.len() > 1;
        let ctx = context.clone();
        let realm = realm_id.clone();
        let strand = strand_id.clone();
        let current_tracks = enabled_tracks.clone();
        let weak_toggle = weak.clone();
        let mut row_items: Vec<View> = vec![Box::new(
            sapid::button()
                .unstyled()
                .class(if is_enabled {
                    "btn sm primary strand-track-toggle"
                } else {
                    "btn sm secondary strand-track-toggle"
                })
                .label(context.translated(scope, label_key))
                .enabled(scope.bond(move || !busy.get() && can_toggle))
                .on_press(move || {
                    let Some(owner) = weak_toggle.upgrade() else {
                        return;
                    };
                    let ctx = ctx.clone();
                    let realm = realm.clone();
                    let strand = strand.clone();
                    let tracks = current_tracks.clone();
                    let generation = ctx.session_generation.get_untracked();
                    let account = ctx.active_account.get_untracked();
                    busy.revise(|b| *b = true);
                    let weak = owner.downgrade();
                    let _ = owner.spawn(async move {
                        let actor =
                            crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                        let res = with_event_submitter(
                            &ctx.base_url.get_untracked(),
                            ctx.token.get_untracked(),
                            |submitter| async move {
                                crate::transport::realm_write::set_strand_track(
                                    &submitter,
                                    &realm,
                                    &actor,
                                    &strand,
                                    track,
                                    Some(!is_enabled),
                                    &tracks,
                                )
                                .await
                            },
                        )
                        .await;
                        if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                            return;
                        }
                        if let Err(err) = res {
                            status.revise(|s| *s = err.display());
                        } else {
                            status.revise(String::clear);
                        }
                        busy.revise(|b| *b = false);
                    });
                }),
        ) as View];

        if is_enabled && primary_track == track {
            row_items.push(widgets::paragraph(
                "badge",
                context.translated(scope, "strand.track.primary_badge"),
            ));
        } else if is_enabled {
            let ctx = context.clone();
            let realm = realm_id.clone();
            let strand = strand_id.clone();
            let weak_primary = weak.clone();
            row_items.push(Box::new(
                sapid::button()
                    .unstyled()
                    .class("btn sm ghost strand-track-primary")
                    .label(context.translated(scope, "strand.track.make_primary"))
                    .enabled(scope.bond(move || !busy.get()))
                    .on_press(move || {
                        let Some(owner) = weak_primary.upgrade() else {
                            return;
                        };
                        let ctx = ctx.clone();
                        let realm = realm.clone();
                        let strand = strand.clone();
                        let generation = ctx.session_generation.get_untracked();
                        let account = ctx.active_account.get_untracked();
                        busy.revise(|b| *b = true);
                        let weak = owner.downgrade();
                        let _ = owner.spawn(async move {
                            let actor =
                                crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                            let res = with_event_submitter(
                                &ctx.base_url.get_untracked(),
                                ctx.token.get_untracked(),
                                |submitter| async move {
                                    crate::transport::realm_write::set_strand_track(
                                        &submitter,
                                        &realm,
                                        &actor,
                                        &strand,
                                        track,
                                        None,
                                        &[],
                                    )
                                    .await
                                },
                            )
                            .await;
                            if weak.upgrade().is_none()
                                || !ctx.session_matches(generation, &account)
                            {
                                return;
                            }
                            if let Err(err) = res {
                                status.revise(|s| *s = err.display());
                            } else {
                                status.revise(String::clear);
                            }
                            busy.revise(|b| *b = false);
                        });
                    }),
            ) as View);
        }
        rows.push(widgets::line("strand-track-row", row_items));
    }

    rows.push(widgets::reactive_distinct(status, |_, msg| {
        if msg.is_empty() {
            widgets::empty()
        } else {
            widgets::paragraph("muted", msg)
        }
    }));

    widgets::stack("strand-track-controls", rows)
}

/// First-class object relations list, compact dropdown adder, and optional
/// `1042` board detach button (`G-22`).
pub fn strand_relations_section(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm_id: String,
    strand_id: String,
    relations: Vec<StrandRelationRow>,
    board_id: Option<String>,
) -> View {
    let selected_kind = scope.cage(COLLABORATION_RELATION_KINDS[0].to_owned());
    let target_input = scope.cage(String::new());
    let busy = scope.cage(false);
    let status = scope.cage(String::new());
    let weak = scope.downgrade();

    let mut rows: Vec<View> = Vec::new();
    if has_blocking_dependency(&relations) {
        rows.push(widgets::paragraph(
            "badge amber strand-blocked-indicator",
            context.translated(scope, "strand.relation.blocked_hint"),
        ));
    }
    for row in relations {
        let ctx = context.clone();
        let realm = realm_id.clone();
        let strand = strand_id.clone();
        let kind = row.kind.clone();
        let target = row.target_ref.clone();
        let incoming = row.incoming_blocker;
        let weak_rm = weak.clone();
        let display = if row.label.is_empty() {
            short_protocol_id(&row.target_ref)
        } else {
            row.label
        };
        rows.push(widgets::line(
            "strand-relation-row",
            vec![
                widgets::paragraph(
                    if incoming || row.kind == "depends_on" {
                        "badge amber"
                    } else {
                        "badge"
                    },
                    context.translated(
                        scope,
                        if incoming {
                            "strand.relation.blocked_by"
                        } else {
                            relation_kind_label_key(&row.kind)
                        },
                    ),
                ),
                widgets::paragraph("strand-relation-target mono", display),
                Box::new(
                    sapid::button()
                        .unstyled()
                        .class("btn ghost icon strand-relation-remove")
                        .name(context.translated(scope, "common.remove"))
                        .fill(crate::components::ui_icon("x"))
                        .enabled(scope.bond(move || !busy.get()))
                        .on_press(move || {
                            let Some(owner) = weak_rm.upgrade() else {
                                return;
                            };
                            let ctx = ctx.clone();
                            let realm = realm.clone();
                            let strand = strand.clone();
                            let kind = kind.clone();
                            let target = target.clone();
                            let (from_ref, to_ref) = if incoming {
                                (target, strand)
                            } else {
                                (strand, target)
                            };
                            let generation = ctx.session_generation.get_untracked();
                            let account = ctx.active_account.get_untracked();
                            busy.revise(|b| *b = true);
                            let weak = owner.downgrade();
                            let _ = owner.spawn(async move {
                                let actor = crate::app::principal_id_owned(
                                    ctx.principal_id.get_untracked(),
                                );
                                let res = with_event_submitter(
                                    &ctx.base_url.get_untracked(),
                                    ctx.token.get_untracked(),
                                    |submitter| async move {
                                        crate::transport::realm_write::remove_object_relation(
                                            &submitter, &realm, &actor, &kind, &from_ref, &to_ref,
                                        )
                                        .await
                                    },
                                )
                                .await;
                                if weak.upgrade().is_none()
                                    || !ctx.session_matches(generation, &account)
                                {
                                    return;
                                }
                                if let Err(err) = res {
                                    status.revise(|s| *s = err.display());
                                }
                                busy.revise(|b| *b = false);
                            });
                        }),
                ) as View,
            ],
        ));
    }

    let kind_options: Vec<(String, String)> = COLLABORATION_RELATION_KINDS
        .iter()
        .map(|&kind| {
            (
                kind.to_owned(),
                crate::i18n::tr(relation_kind_label_key(kind)),
            )
        })
        .collect();

    let kind_select = crate::views::settings::widgets::choice(
        scope,
        context.clone(),
        "strand-relation-kind-select",
        "strand.relation.kind_label",
        selected_kind,
        kind_options,
        scope.bond(move || !busy.get()),
        move |next| selected_kind.revise(|v| *v = next),
    );

    let add_ctx = context.clone();
    let add_realm = realm_id.clone();
    let add_strand = strand_id.clone();
    let weak_add = weak.clone();
    let add_row = widgets::line(
        "strand-relation-add",
        vec![
            Box::new(
                sapid::text_field()
                    .unstyled()
                    .placeholder("ak:strand:...")
                    .class("input mono strand-relation-target-input")
                    .name(context.translated(scope, "strand.relation.target_placeholder"))
                    .value(target_input)
                    .enabled(scope.bond(move || !busy.get()))
                    .on_value_change(move |v| target_input.revise(|cur| *cur = v)),
            ) as View,
            Box::new(
                sapid::button()
                    .unstyled()
                    .class("btn sm secondary strand-relation-add-button")
                    .label(context.translated(scope, "strand.relation.add"))
                    .enabled(
                        scope.bond(move || !busy.get() && !target_input.get().trim().is_empty()),
                    )
                    .on_press(move || {
                        let Some(owner) = weak_add.upgrade() else {
                            return;
                        };
                        let ctx = add_ctx.clone();
                        let realm = add_realm.clone();
                        let strand = add_strand.clone();
                        let kind = selected_kind.get_untracked();
                        let target = target_input.get_untracked().trim().to_owned();
                        let generation = ctx.session_generation.get_untracked();
                        let account = ctx.active_account.get_untracked();
                        busy.revise(|b| *b = true);
                        let weak = owner.downgrade();
                        let _ = owner.spawn(async move {
                            let actor =
                                crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                            let res = with_event_submitter(
                                &ctx.base_url.get_untracked(),
                                ctx.token.get_untracked(),
                                |submitter| async move {
                                    crate::transport::realm_write::create_object_relation(
                                        &submitter, &realm, &actor, &kind, &strand, &target,
                                    )
                                    .await
                                },
                            )
                            .await;
                            if weak.upgrade().is_none()
                                || !ctx.session_matches(generation, &account)
                            {
                                return;
                            }
                            match res {
                                Ok(_) => {
                                    target_input.revise(String::clear);
                                    status.revise(String::clear);
                                }
                                Err(err) => status.revise(|s| *s = err.display()),
                            }
                            busy.revise(|b| *b = false);
                        });
                    }),
            ) as View,
        ],
    );

    rows.push(kind_select);
    rows.push(add_row);

    if let Some(board) = board_id {
        let detach_ctx = context.clone();
        let detach_realm = realm_id;
        let detach_strand = strand_id;
        let weak_detach = weak;
        rows.push(Box::new(
            sapid::button()
                .unstyled()
                .class("btn sm secondary strand-board-detach-button")
                .label(context.translated(scope, "strand.relation.detach_board"))
                .enabled(scope.bond(move || !busy.get()))
                .on_press(move || {
                    let Some(owner) = weak_detach.upgrade() else {
                        return;
                    };
                    let ctx = detach_ctx.clone();
                    let realm = detach_realm.clone();
                    let strand = detach_strand.clone();
                    let board = board.clone();
                    let generation = ctx.session_generation.get_untracked();
                    let account = ctx.active_account.get_untracked();
                    busy.revise(|b| *b = true);
                    let weak = owner.downgrade();
                    let _ = owner.spawn(async move {
                        let actor =
                            crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                        let res = with_event_submitter(
                            &ctx.base_url.get_untracked(),
                            ctx.token.get_untracked(),
                            |submitter| async move {
                                crate::transport::realm_write::remove_object_relation(
                                    &submitter,
                                    &realm,
                                    &actor,
                                    "belongs_to",
                                    &strand,
                                    &board,
                                )
                                .await
                            },
                        )
                        .await;
                        if weak.upgrade().is_none() || !ctx.session_matches(generation, &account) {
                            return;
                        }
                        if let Err(err) = res {
                            status.revise(|s| *s = err.display());
                        }
                        busy.revise(|b| *b = false);
                    });
                }),
        ) as View);
    }

    rows.push(widgets::reactive_distinct(status, |_, msg| {
        if msg.is_empty() {
            widgets::empty()
        } else {
            widgets::paragraph("muted", msg)
        }
    }));

    widgets::stack("strand-relations-panel", rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocking_dependency_detects_depends_on_and_incoming_blocker() {
        assert!(!has_blocking_dependency(&[StrandRelationRow {
            kind: "references".to_owned(),
            target_ref: "ak:strand:1".to_owned(),
            label: String::new(),
            incoming_blocker: false,
        }]));
        assert!(has_blocking_dependency(&[StrandRelationRow {
            kind: "depends_on".to_owned(),
            target_ref: "ak:strand:2".to_owned(),
            label: String::new(),
            incoming_blocker: false,
        }]));
        assert!(has_blocking_dependency(&[StrandRelationRow {
            kind: "blocks".to_owned(),
            target_ref: "ak:strand:3".to_owned(),
            label: String::new(),
            incoming_blocker: true,
        }]));
    }
}
