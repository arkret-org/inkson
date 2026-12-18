//! Moderation decision workbench.
//!
//! Project decisions, lifts and review resolutions for the selected Realm.

use std::rc::Rc;

use arkret_wire::event_kind_str;
use glory::prelude::*;
use serde_json::Value;

use crate::i18n::tr_args;
use crate::presentation::widgets::*;
use crate::presentation::{InksonContext, View};
use crate::transport::auth::with_event_submitter;
use crate::views::helpers::short_protocol_id;

pub const DECISION_VERDICTS: &[&str] = &["hard_deny", "quarantine", "require_review"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingDecision {
    pub target_ref: String,
    pub decision_ref: String,
    pub decision: String,
    pub reason_code: String,
}

/// Index by decision Event, since independent decisions can share a target.
/// Suppress referenced Events even if a replay delivers their resolution first.
fn project_moderation_decisions(
    raw_ops: &[Value],
) -> (Vec<StandingDecision>, Vec<StandingDecision>) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut decisions = BTreeMap::new();
    let mut lifted = BTreeSet::new();
    let mut resolved = BTreeSet::new();
    let now = crate::clock::now_utc_millis();
    for row in raw_ops {
        let event = row.get("event").unwrap_or(row);
        let Some(body) = event.get("payload").or_else(|| event.get("body")) else {
            continue;
        };
        let Some(target) = body.get("target_ref").and_then(Value::as_str) else {
            continue;
        };
        let timestamp = |key: &str| {
            body.get(key)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<arkret_canonical::Timestamp>().ok())
        };
        if timestamp("effective_at").is_some_and(|t| t > now) {
            continue;
        }
        let verdict = match event.get("kind").and_then(Value::as_str) {
            Some(event_kind_str::MODERATION_DECISION_LIFT) => {
                if let Some(id) = body.get("decision_event_id").and_then(Value::as_str) {
                    lifted.insert((target, id));
                }
                continue;
            }
            Some(event_kind_str::MODERATION_REVIEW_RESOLVE) => {
                for id in body
                    .get("decision_event_ids")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    resolved.insert((target, id));
                }
                body.get("resolution")
            }
            Some(event_kind_str::MODERATION_DECISION) => body.get("decision"),
            _ => continue,
        };
        let Some(decision) = verdict.and_then(Value::as_str) else {
            continue;
        };
        let Some(id) = event.get("event_id").and_then(Value::as_str) else {
            continue;
        };
        if !DECISION_VERDICTS.contains(&decision)
            || timestamp("expires_at").is_some_and(|t| t <= now)
        {
            continue;
        }
        decisions.insert(
            (target, id),
            StandingDecision {
                target_ref: target.to_owned(),
                decision_ref: id.to_owned(),
                decision: decision.to_owned(),
                reason_code: body
                    .get("reason_code")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            },
        );
    }
    let mut standing = Vec::new();
    let mut pending = Vec::new();
    for (key, row) in decisions {
        if row.decision == "require_review" {
            if !resolved.contains(&key) {
                pending.push(row);
            }
        } else if !lifted.contains(&key) {
            standing.push(row);
        }
    }
    (standing, pending)
}

pub fn page(scope: &Scope, context: Rc<InksonContext>, route: crate::routes::Route) -> View {
    let realm = route
        .realm_id()
        .unwrap_or(&context.selected_realm_id.get())
        .to_owned();
    workbench(scope, context, realm)
}
pub fn workbench(scope: &Scope, context: Rc<InksonContext>, realm: String) -> View {
    let target = scope.cage(String::new());
    let verdict = scope.cage("quarantine".to_owned());
    let reason = scope.cage("policy_violation".to_owned());
    let status = scope.cage(String::new());
    let busy = scope.cage(false);
    let weak = scope.downgrade();
    let submit_context = context.clone();
    let submit_realm = realm.clone();
    let submit = crate::views::settings::widgets::action(
        scope,
        context.clone(),
        "moderation-submit",
        "moderation.decide_submit",
        "primary",
        scope.bond(move || !busy.get()),
        move || {
            let target = target.get().trim().to_owned();
            let verdict = verdict.get();
            let reason = reason.get().trim().to_owned();
            if target.is_empty() || reason.is_empty() {
                status.revise(|value| *value = "target_ref + reason_code are required".into());
                return;
            }
            let Some(owner) = weak.upgrade() else { return };
            let context = submit_context.clone();
            let realm = submit_realm.clone();
            let generation = context.session_generation.get();
            let account = context.active_account.get();
            busy.revise(|value| *value = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(context.principal_id.get());
                let result = with_event_submitter(
                    &context.base_url.get(),
                    context.token.get(),
                    |submitter| async move {
                        crate::transport::realm_write::moderation_decide(
                            &submitter, &realm, &actor, &target, &verdict, &reason,
                        )
                        .await
                    },
                )
                .await;
                if weak.upgrade().is_none() || !context.session_matches(generation, &account) {
                    return;
                }
                status.revise(|value| {
                    *value = match result {
                        Ok(response) => format!("decision sealed; event_id {}", response.event_id),
                        Err(error) => format!("decision failed: {}", error.display()),
                    }
                });
                busy.revise(|value| *value = false);
            });
        },
    );
    let active_tab = scope.cage("standing".to_owned());
    let queue = reactive(
        scope.bond({
            let context = context.clone();
            move || {
                (
                    context.state_revision.get(),
                    context.locale.get(),
                    active_tab.get(),
                )
            }
        }),
        {
            let context = context.clone();
            move |scope, (_, _, tab)| {
                let operations = context.state_store.read(|store| {
                    store
                        .load()
                        .raw_operations
                        .iter()
                        .filter(|record| record.realm_id.as_deref() == Some(realm.as_str()))
                        .map(|record| record.payload.clone())
                        .collect::<Vec<_>>()
                });
                let (standing, pending) = project_moderation_decisions(&operations);
                let pending_count = pending.len();
                let tab_bar = Box::new(view().class("actions moderation-tabs").fill(vec![
                        crate::views::settings::widgets::action(
                            scope,
                            context.clone(),
                            "moderation-tab-standing",
                            "moderation.standing_title",
                            if tab == "standing" {
                                "primary"
                            } else {
                                "secondary"
                            },
                            true,
                            move || active_tab.revise(|t| *t = "standing".to_owned()),
                        ),
                        Box::new(
                            sapid::button()
                                .unstyled()
                                .class(if tab == "pending" {
                                    "btn primary moderation-tab-pending"
                                } else {
                                    "btn secondary moderation-tab-pending"
                                })
                                .label(if pending_count > 0 {
                                    format!(
                                        "{} ({pending_count})",
                                        crate::i18n::tr("moderation.pending_tab")
                                    )
                                } else {
                                    crate::i18n::tr("moderation.pending_tab")
                                })
                                .on_press(move || active_tab.revise(|t| *t = "pending".to_owned())),
                        ) as View,
                    ])) as View;

                let mut rows = vec![tab_bar];
                if tab == "pending" {
                    for item in pending {
                        let target_allow = item.target_ref.clone();
                        let ref_allow = item.decision_ref.clone();
                        let realm_allow = realm.clone();
                        let ctx_allow = context.clone();
                        let weak_allow = scope.downgrade();

                        let target_reject = item.target_ref.clone();
                        let ref_reject = item.decision_ref.clone();
                        let realm_reject = realm.clone();
                        let ctx_reject = context.clone();
                        let weak_reject = scope.downgrade();
                        let reason_reject = item.reason_code.clone();

                        rows.push(Box::new(view().class("event moderation-pending-row").fill(vec![
                            paragraph("event-head mono", short_protocol_id(&item.target_ref)),
                            paragraph("badge amber", "require_review"),
                            paragraph("muted", item.reason_code),
                            Box::new(view().class("actions").fill(vec![
                                crate::views::settings::widgets::action(
                                    scope,
                                    context.clone(),
                                    "moderation-review-approve",
                                    "moderation.approve",
                                    "primary",
                                    scope.bond(move || !busy.get()),
                                    move || {
                                        let Some(owner) = weak_allow.upgrade() else { return };
                                        let target = target_allow.clone();
                                        let reference = ref_allow.clone();
                                        let realm = realm_allow.clone();
                                        let context = ctx_allow.clone();
                                        let generation = context.session_generation.get();
                                        let account = context.active_account.get();
                                        let weak = owner.downgrade();
                                        busy.revise(|value| *value = true);
                                        let _ = owner.spawn(async move {
                                            let actor = crate::app::principal_id_owned(
                                                context.principal_id.get(),
                                            );
                                            let result = with_event_submitter(
                                                &context.base_url.get(),
                                                context.token.get(),
                                                |submitter| async move {
                                                    crate::transport::realm_write::moderation_review_resolve(
                                                        &submitter,
                                                        &realm,
                                                        &actor,
                                                        &target,
                                                        &reference,
                                                        arkret_sdk::ModerationReviewResolution::Allow,
                                                        None,
                                                    )
                                                    .await
                                                },
                                            )
                                            .await;
                                            if weak.upgrade().is_none()
                                                || !context.session_matches(generation, &account)
                                            {
                                                return;
                                            }
                                            status.revise(|value| {
                                                *value = match result {
                                                    Ok(response) => format!(
                                                        "review approved; event_id {}",
                                                        response.event_id
                                                    ),
                                                    Err(error) => {
                                                        format!("resolve failed: {}", error.display())
                                                    }
                                                }
                                            });
                                            busy.revise(|value| *value = false);
                                        });
                                    },
                                ),
                                crate::views::settings::widgets::action(
                                    scope,
                                    context.clone(),
                                    "moderation-review-reject",
                                    "moderation.reject",
                                    "destructive",
                                    scope.bond(move || !busy.get()),
                                    move || {
                                        let Some(owner) = weak_reject.upgrade() else { return };
                                        let target = target_reject.clone();
                                        let reference = ref_reject.clone();
                                        let realm = realm_reject.clone();
                                        let context = ctx_reject.clone();
                                        let reason = reason_reject.clone();
                                        let generation = context.session_generation.get();
                                        let account = context.active_account.get();
                                        let weak = owner.downgrade();
                                        busy.revise(|value| *value = true);
                                        let _ = owner.spawn(async move {
                                            let actor = crate::app::principal_id_owned(
                                                context.principal_id.get(),
                                            );
                                            let result = with_event_submitter(
                                                &context.base_url.get(),
                                                context.token.get(),
                                                |submitter| async move {
                                                    crate::transport::realm_write::moderation_review_resolve(
                                                        &submitter,
                                                        &realm,
                                                        &actor,
                                                        &target,
                                                        &reference,
                                                        arkret_sdk::ModerationReviewResolution::HardDeny,
                                                        Some(&reason),
                                                    )
                                                    .await
                                                },
                                            )
                                            .await;
                                            if weak.upgrade().is_none()
                                                || !context.session_matches(generation, &account)
                                            {
                                                return;
                                            }
                                            status.revise(|value| {
                                                *value = match result {
                                                    Ok(response) => format!(
                                                        "review rejected; event_id {}",
                                                        response.event_id
                                                    ),
                                                    Err(error) => {
                                                        format!("resolve failed: {}", error.display())
                                                    }
                                                }
                                            });
                                            busy.revise(|value| *value = false);
                                        });
                                    },
                                ),
                            ])) as View,
                        ])) as View);
                    }
                    if rows.len() == 1 {
                        rows.push(paragraph(
                            "muted",
                            context.translated(scope, "moderation.pending_empty"),
                        ));
                    }
                } else {
                    for decision in standing {
                        let target = decision.target_ref.clone();
                        let reference = decision.decision_ref.clone();
                        let realm = realm.clone();
                        let context = context.clone();
                        let weak = scope.downgrade();
                        rows.push(Box::new(view().class("event").fill(vec![
                            paragraph("event-head mono", short_protocol_id(&reference)),
                            paragraph("badge", decision.decision),
                            paragraph(
                                "muted",
                                tr_args(
                                    "moderation.decision_row_summary",
                                    &[
                                        ("target", short_protocol_id(&target)),
                                        ("reason", decision.reason_code),
                                    ],
                                ),
                            ),
                            crate::views::settings::widgets::action(
                                scope,
                                context.clone(),
                                "moderation-lift",
                                "moderation.lift",
                                "secondary",
                                scope.bond(move || !busy.get()),
                                move || {
                                    let Some(owner) = weak.upgrade() else { return };
                                    let target = target.clone();
                                    let reference = reference.clone();
                                    let realm = realm.clone();
                                    let context = context.clone();
                                    let generation = context.session_generation.get();
                                    let account = context.active_account.get();
                                    let weak = owner.downgrade();
                                    busy.revise(|value| *value = true);
                                    let _ = owner.spawn(async move {
                                        let actor = crate::app::principal_id_owned(
                                            context.principal_id.get(),
                                        );
                                        let result = with_event_submitter(
                                            &context.base_url.get(),
                                            context.token.get(),
                                            |submitter| async move {
                                                crate::transport::realm_write::moderation_lift(
                                                    &submitter,
                                                    &realm,
                                                    &actor,
                                                    &target,
                                                    &reference,
                                                    "reviewer_lift",
                                                )
                                                .await
                                            },
                                        )
                                        .await;
                                        if weak.upgrade().is_none()
                                            || !context.session_matches(generation, &account)
                                        {
                                            return;
                                        }
                                        status.revise(|value| {
                                            *value = match result {
                                                Ok(response) => format!(
                                                    "decision lifted; event_id {}",
                                                    response.event_id
                                                ),
                                                Err(error) => {
                                                    format!("lift failed: {}", error.display())
                                                }
                                            }
                                        });
                                        busy.revise(|value| *value = false);
                                    });
                                },
                            ),
                        ])) as View);
                    }
                    if rows.len() == 1 {
                        rows.push(paragraph(
                            "muted",
                            context.translated(scope, "moderation.standing_empty"),
                        ));
                    }
                }
                rows.push(paragraph("muted", status));
                Box::new(view().class("event").fill(rows)) as View
            }
        },
    );
    Box::new(view().class("timeline").fill(vec![
        Box::new(view().class("event").fill(vec![
                    paragraph(
                        "event-head",
                        context.translated(scope, "moderation.decide_title"),
                    ),
                    input_field(
                        context.clone(),
                        "moderation-target",
                        context.translated(scope, "moderation.target_placeholder"),
                        target,
                        Purpose::Text,
                    ),
                    crate::views::settings::widgets::choice(
                        scope,
                        context.clone(),
                        "moderation-verdict",
                        "moderation.decide_badge",
                        verdict,
                        DECISION_VERDICTS
                            .iter()
                            .map(|value| (value.to_string(), value.to_string()))
                            .collect(),
                        true,
                        move |next| verdict.revise(|value| *value = next),
                    ),
                    input_field(
                        context.clone(),
                        "moderation-reason",
                        "reason_code",
                        reason,
                        Purpose::Text,
                    ),
                    submit,
                ])) as View,
        queue,
    ]))
}
#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn lift_removes_the_standing_decision_it_targets() {
        let operations = vec![
            json!({
                "kind": "ak.moderation.decision",
                "event_id": "ak:event:A42FkwFdQPw7aC_yPcdlVU5ZjKLAnFCbmrXTVRJTNhRc",
                "body": { "target_ref": "target", "decision": "quarantine", "reason_code": "policy_violation" }
            }),
            json!({
                "kind": "ak.moderation.decision.lift",
                "body": { "target_ref": "target", "decision_event_id": "ak:event:A42FkwFdQPw7aC_yPcdlVU5ZjKLAnFCbmrXTVRJTNhRc" }
            }),
        ];
        assert!(project_moderation_decisions(&operations).0.is_empty());
    }

    #[test]
    fn decision_verdicts_are_closed() {
        assert_eq!(
            DECISION_VERDICTS,
            &["hard_deny", "quarantine", "require_review"]
        );
    }

    #[test]
    fn resolution_only_clears_referenced_reviews_on_the_same_target() {
        let operations = vec![
            json!({
                "kind": "ak.moderation.decision",
                "event_id": "ak:event:A42FkwFdQPw7aC_yPcdlVU5ZjKLAnFCbmrXTVRJTNhRc",
                "body": { "target_ref": "target-1", "decision": "require_review", "reason_code": "spam_check" }
            }),
            json!({
                "kind": "ak.moderation.decision",
                "event_id": "ak:event:AQ4lJ43jR05ytJIf7AGNbPU_MuY1FqT_ny_e8MhCCnwc",
                "body": { "target_ref": "target-1", "decision": "require_review", "reason_code": "abuse_check" }
            }),
            json!({
                "kind": "ak.moderation.review.resolve",
                "payload": { "target_ref": "target-1", "decision_event_ids":["ak:event:A42FkwFdQPw7aC_yPcdlVU5ZjKLAnFCbmrXTVRJTNhRc"], "resolution": "allow" }
            }),
        ];
        let (standing, pending) = project_moderation_decisions(&operations);
        assert!(standing.is_empty());
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].target_ref, "target-1");
        assert_eq!(pending[0].reason_code, "abuse_check");
    }
}
