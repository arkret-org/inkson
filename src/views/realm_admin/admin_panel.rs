use std::rc::Rc;

use arkret_wire::{CapabilityActionId, event_kind_str};
use glory::{Cage, Scope};
use serde_json::{Value, json};

use super::metadata::{
    MetadataSubject, metadata_subject_for, projected_members_for_realm, reconcile_editor_value,
    resolve_realm_member_account,
};
use super::policy::build_principal_admission_join_policy;
use super::section::{REALM_ADMIN_NAV_GROUPS, RealmAdminSection};
use crate::models::RealmTreeNodeKind;
use crate::presentation::{InksonContext, View};
use crate::routes::Route;
use crate::transport::auth::with_event_submitter;
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;

mod agent_policy;
mod controller;
mod model;

use controller::*;
use model::*;

#[derive(Clone)]
struct AdminPage {
    context: Rc<InksonContext>,
    owner: glory::ui::WeakScope,
    realm: String,
    metadata_title: Cage<String>,
    metadata_summary: Cage<String>,
    metadata_avatar_blob_ref: Cage<String>,
    metadata_alias: Cage<String>,
    metadata_loaded_for: Cage<String>,
    metadata_loaded_subject: Cage<Option<MetadataSubject>>,
    join_rule: Cage<String>,
    principal_admission_enabled: Cage<bool>,
    principal_admission_methods: Cage<String>,
    principal_admission_allowed_ids: Cage<String>,
    principal_admission_denied_ids: Cage<String>,
    tighten_history_access: Cage<bool>,
    status_msg: Cage<String>,
    cap_grant_id: Cage<String>,
    cap_tag: Cage<String>,
    cap_subject: Cage<String>,
    cap_revoke_reason: Cage<String>,
    capability_grant_pending: Cage<bool>,
    archive_confirm_open: Cage<bool>,
    danger_confirm_text: Cage<String>,
    leave_confirm_open: Cage<bool>,
    security_diagnostics_open: Cage<bool>,
    advanced_access_open: Cage<bool>,
    admin_subject_id: Cage<String>,
    admin_grant_id: Cage<String>,
    cap_constraint_kind: Cage<String>,
    cap_temporal_not_before: Cage<String>,
    cap_temporal_expires_at: Cage<String>,
    cap_allowed_write_fields: Cage<String>,
    move_detail_open: Cage<Option<String>>,
}
mod commands;
mod grant;

pub(super) fn page(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm: String,
    section: RealmAdminSection,
) -> View {
    let state = AdminPage::new(scope, context.clone(), realm.clone());
    let cap_tag = state.cap_tag;
    let cap_allowed_write_fields = state.cap_allowed_write_fields;
    let previous_cap_tag = scope.cage(cap_tag.get_untracked());
    scope.effect(move || {
        let next = cap_tag.get();
        if previous_cap_tag.get_untracked() == next {
            return;
        }
        previous_cap_tag.revise(|value| *value = next);
        cap_allowed_write_fields.revise(|value| value.clear());
    });
    let sync_state = state.clone();
    let sync_context = context.clone();
    scope.effect(move || {
        let _ = sync_context.state_revision.get();
        let _ = sync_context.sync_cursor.get();
        let subject = sync_context
            .state_store
            .read(|store| metadata_subject_for(store, &sync_state.realm));
        let title = sync_state.metadata_title.get_untracked();
        let summary = sync_state.metadata_summary.get_untracked();
        let avatar = sync_state.metadata_avatar_blob_ref.get_untracked();
        let loaded_for = sync_state.metadata_loaded_for.get_untracked();
        let previous = sync_state.metadata_loaded_subject.get_untracked();
        let patch = reconcile_metadata_editors(
            &sync_state.realm,
            &subject,
            MetadataEditorState {
                loaded_for: &loaded_for,
                loaded_subject: previous.as_ref(),
                title: &title,
                summary: &summary,
                avatar_blob_ref: &avatar,
            },
        );
        if let Some(value) = patch.title {
            sync_state.metadata_title.revise(|current| *current = value);
        }
        if let Some(value) = patch.summary {
            sync_state
                .metadata_summary
                .revise(|current| *current = value);
        }
        if let Some(value) = patch.avatar_blob_ref {
            sync_state
                .metadata_avatar_blob_ref
                .revise(|current| *current = value);
        }
        if let Some(value) = patch.loaded_for {
            sync_state
                .metadata_loaded_for
                .revise(|current| *current = value);
        }
        if let Some(value) = patch.loaded_subject {
            sync_state
                .metadata_loaded_subject
                .revise(|current| *current = Some(value));
        }
    });
    let overview_context = context.clone();
    let overview_realm = realm.clone();
    let overview = scope.bond(move || {
        let _ = overview_context.state_revision.get();
        let _ = overview_context.sync_cursor.get();
        overview_context.state_store.read(|store| {
            let count = projected_members_for_realm(store, &overview_realm).len();
            let alerts =
                realm_security_health(store.realm_has_pending_mls_binding(&overview_realm))
                    .alert_count;
            let kind = metadata_subject_for(store, &overview_realm).kind;
            (
                count,
                alerts,
                if kind == RealmTreeNodeKind::Space {
                    "Space"
                } else {
                    "Realm"
                },
            )
        })
    });
    let subject_label = scope.bond(move || overview.get().2.to_owned());
    let mut groups = Vec::new();
    for (index, sections) in REALM_ADMIN_NAV_GROUPS.iter().enumerate() {
        let mut items = Vec::with_capacity(sections.len());
        for next in sections.iter().copied() {
            let nav = context.clone();
            let realm = realm.clone();
            items.push(action(
                scope,
                context.clone(),
                &format!("realm-admin-nav-item-{}", next.slug().unwrap_or("overview")),
                next.label(),
                if next == section {
                    "settings-nav-item active"
                } else {
                    "settings-nav-item"
                },
                true,
                move || nav.navigate(next.route(realm.clone())),
            ));
        }
        groups.push(stack("settings-nav-cluster", items));
        if index + 1 < REALM_ADMIN_NAV_GROUPS.len() {
            groups.push(stack("settings-nav-divider", vec![]));
        }
    }
    let content = match section {
        RealmAdminSection::Overview => {
            let link = |key: &str, label: String, route: Route| -> View {
                let nav = context.clone();
                Box::new(
                    crate::presentation::widgets::internal_link()
                        .class(format!("secondary {key}"))
                        .name(label.clone())
                        .target(route.to_string())
                        .fill(plain(label))
                        .on(glory::render::EventKind::Activate, move |_| {
                            nav.navigate(route.clone())
                        }),
                )
            };
            let metric =
                |label: View, value: View, link: View| stack("metric", vec![label, value, link]);
            let label = |value: glory::Vary<String>| {
                Box::new(
                    glory::prelude::text()
                        .class("realm-overview-label")
                        .content(value),
                ) as View
            };
            stack(
                "event realm-admin-overview",
                vec![
                    line(
                        "event-head",
                        vec![
                            plain("Realm settings"),
                            Box::new(
                                glory::prelude::view()
                                    .class("realm-overview-identity")
                                    .name(realm.clone())
                                    .fill(
                                        glory::prelude::text().content(short_protocol_id(&realm)),
                                    ),
                            ),
                        ],
                    ),
                    stack(
                        "metric-grid",
                        vec![
                            metric(
                                label(context.translated(scope, "realm_admin.members").into()),
                                plain(scope.bond(move || format!("{} known", overview.get().0))),
                                link(
                                    "realm-overview-members",
                                    "Open Members".into(),
                                    Route::RealmMembers {
                                        realm_id: realm.clone(),
                                    },
                                ),
                            ),
                            metric(
                                label("Profile".to_owned().into()),
                                plain(scope.bond(move || {
                                    format!("{} title, summary, avatar", subject_label.get())
                                })),
                                link(
                                    "realm-overview-profile",
                                    "Open Profile".into(),
                                    RealmAdminSection::Profile.route(realm.clone()),
                                ),
                            ),
                            metric(
                                label(context.translated(scope, "realm_admin.access").into()),
                                plain(state.join_rule),
                                link(
                                    "realm-overview-access",
                                    "Open Access".into(),
                                    RealmAdminSection::Access.route(realm.clone()),
                                ),
                            ),
                            metric(
                                label("Security & repair".to_owned().into()),
                                plain(scope.bond(move || format!("{} alerts", overview.get().1))),
                                link(
                                    "realm-overview-security",
                                    "Open Security".into(),
                                    RealmAdminSection::Security.route(realm.clone()),
                                ),
                            ),
                        ],
                    ),
                ],
            )
        }
        RealmAdminSection::Profile => profile_view(scope, &state),
        RealmAdminSection::Access => stack(
            "settings-content-stack",
            vec![
                super::invite_links::page(scope, context.clone(), Some(realm.clone()), None),
                access_view(scope, &state),
            ],
        ),
        RealmAdminSection::Security => security_view(scope, &state),
        RealmAdminSection::Federation => stack(
            "settings-content-stack",
            vec![
                card(
                    scope,
                    context.clone(),
                    "Federation trust",
                    vec![paragraph(
                        "muted",
                        "Trust bundle import, validation, and revocation are not wired in inkson. Use the deployment's admin tooling for federation trust changes.",
                    )],
                ),
                super::organization::page(scope, context.clone(), realm.clone()),
            ],
        ),
        RealmAdminSection::Moderation => crate::views::moderation::page(
            scope,
            context.clone(),
            Route::RealmAdminSection {
                realm_id: realm.clone(),
                section: "moderation".into(),
            },
        ),
        RealmAdminSection::Chats => super::chats::page(scope, context.clone(), realm.clone()),
        RealmAdminSection::Boards => {
            crate::views::kanban::page(scope, context.clone(), section.route(realm.clone()))
        }
        RealmAdminSection::Repair => repair_view(scope, &state),
    };
    let members = context.clone();
    let members_realm = realm.clone();
    stack(
        "settings realm-settings",
        vec![stack(
            "settings-shell realm-settings-shell",
            vec![
                stack("settings-sidebar-column", groups),
                stack(
                    "settings-content-column realm-settings-content",
                    vec![
                        stack(
                            "event settings-content-hero",
                            vec![
                                line(
                                    "settings-content-title-row",
                                    vec![
                                        heading(2, "settings-content-title", section.label()),
                                        Box::new(
                                            glory::prelude::text()
                                                .class("badge realm-admin-subject-badge")
                                                .content(subject_label),
                                        ),
                                    ],
                                ),
                                action(
                                    scope,
                                    context.clone(),
                                    "realm-admin-open-members",
                                    "realm_admin.members",
                                    "secondary",
                                    true,
                                    move || {
                                        members.navigate(Route::RealmMembers {
                                            realm_id: members_realm.clone(),
                                        })
                                    },
                                ),
                            ],
                        ),
                        content,
                        status(state.status_msg),
                    ],
                ),
            ],
        )],
    )
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod overview_surface_tests;

fn repair_view(scope: &Scope, state: &AdminPage) -> View {
    let context = state.context.clone();
    let archive = state.archive_confirm_open;
    let leave = state.leave_confirm_open;
    let confirmation_text = state.danger_confirm_text;
    let mut records = Vec::new();
    for record in context
        .state_store
        .read(|store| store.move_submissions_for_realm(&state.realm))
    {
        let mut details = vec![
            line(
                "event-head",
                vec![
                    plain(record.kind),
                    paragraph(
                        record.state.badge_class(),
                        crate::i18n::tr(record.state.label_key()),
                    ),
                ],
            ),
            paragraph("muted", short_protocol_id(&record.move_id)),
        ];
        if let Some(event) = record.event_id {
            details.push(paragraph("muted", short_protocol_id(&event)));
        }
        if record.state.is_failed() {
            let open = state.move_detail_open;
            let target = record.move_id.clone();
            let selected = target.clone();
            details.push(action(
                scope,
                context.clone(),
                "move-failure-detail-toggle",
                "Failure detail",
                "secondary",
                true,
                move || {
                    open.revise(|current| {
                        *current = if current.as_deref() == Some(target.as_str()) {
                            None
                        } else {
                            Some(target.clone())
                        }
                    });
                },
            ));
            let reason = record.reason.clone();
            let head = record.observed_stream_head.clone();
            let submitted = record.submitted_at;
            details.push(reactive(open, move |_, active| {
                if active.as_deref() != Some(selected.as_str()) {
                    return empty();
                }
                let mut lines = vec![paragraph(
                    "",
                    format!("reason: {}", reason.as_deref().unwrap_or("(none reported)")),
                )];
                if let Some(head) = &head {
                    lines.push(paragraph("", format!("observed stream head: {head}")));
                }
                lines.push(paragraph("", format!("submitted_at: {submitted}")));
                stack("muted move-failure-detail", lines)
            }));
        }
        records.push(stack("event move-submission-row", details));
    }
    let danger_state = state.clone();
    let leave_state = state.clone();
    let danger = reactive(archive, move |scope, is_archive| {
        if !is_archive {
            return empty();
        }
        let state = danger_state.clone();
        let context = state.context.clone();
        let submit = state.clone();
        let target = state.realm.clone();
        let matches = scope.bond(move || confirmation_text.get().trim() == target.trim());
        let mut body = vec![
            paragraph(
                "",
                "Archiving removes the Realm from active collaboration flows. Members may lose the normal working entry point until an operator restores or migrates it.",
            ),
            input(
                scope,
                context.clone(),
                "realm-danger-confirm-input",
                "Type the Realm ID to confirm",
                confirmation_text,
                true,
            ),
        ];
        body.push(action(
            scope,
            context.clone(),
            "realm-danger-confirm-submit",
            "Archive Realm",
            "destructive",
            matches,
            move || submit.danger(),
        ));
        confirmation(
            scope,
            context,
            "realm-danger-confirm-modal",
            "Archive Realm",
            stack("modal-body", body),
            move || {
                archive.revise(|value| {
                    *value = false;
                });
                confirmation_text.revise(|value| value.clear());
            },
        )
    });
    let leave_modal = reactive(leave, move |scope, open| {
        if !open {
            return empty();
        }
        let state = leave_state.clone();
        let context = state.context.clone();
        let submit = state.clone();
        confirmation(
            scope,
            context.clone(),
            "leave-realm-modal",
            "Leave Realm",
            stack(
                "modal-body",
                vec![
                    paragraph(
                        "muted",
                        "You will lose access to this Realm. You can rejoin through a new invitation.",
                    ),
                    action(
                        scope,
                        context,
                        "leave-realm-confirm-button",
                        "realm_admin.leave_realm",
                        "destructive",
                        true,
                        move || submit.leave(),
                    ),
                ],
            ),
            move || {
                leave.revise(|value| {
                    *value = false;
                })
            },
        )
    });
    let governance_status = scope.cage(String::new());
    let governance_busy = scope.cage(false);
    let transfer_open = scope.cage(false);
    let transfer_successor = scope.cage(String::new());
    let transfer_proof = scope.cage(String::new());
    let reset_open = scope.cage(false);
    let reset_confirm = scope.cage(String::new());
    let handoff_open = scope.cage(false);
    let handoff_station = scope.cage(String::new());
    let handoff_generation = scope.cage("0".to_owned());
    let handoff_commit = scope.cage(String::new());
    let tombstone_open = scope.cage(false);
    let tombstone_successor = scope.cage(String::new());
    let tombstone_reason = scope.cage(String::new());
    let tombstone_confirm = scope.cage(String::new());

    let verified_root = scope.bond({
        let context = context.clone();
        let realm = state.realm.clone();
        move || {
            let _ = context.state_revision.get();
            let account = context.active_account.get()?;
            context.state_store.read(|store| {
                let view = store.current_product_view()?;
                if view.realm_id != realm || !view.complete_cut {
                    return None;
                }
                verified_governance_root(&realm, &view.entries, &account.authority).ok()
            })
        }
    });
    let root_ready = scope.bond(move || verified_root.get().is_some());
    let is_ordinary_realm = scope.bond({
        let context = context.clone();
        let realm = state.realm.clone();
        move || {
            let _ = context.state_revision.get();
            context.state_store.read(|store| {
                let is_sidecar = store.verified_sidecar_inputs(&realm).is_ok();
                let snapshot = store.load();
                let is_pcr = snapshot
                    .realm_tree_projections
                    .get(&realm)
                    .is_some_and(crate::realm_tree::realm_projection_is_principal_control);
                let collaboration = store.realm_collaboration_role(&realm)
                    == Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::Collaboration);
                collaboration && !is_pcr && !is_sidecar
            })
        }
    });

    let lifecycle_op = {
        let context = context.clone();
        let realm = state.realm.clone();
        let weak = scope.downgrade();
        Rc::new(move |kind: &'static str| {
            let Some(owner) = weak.upgrade() else { return };
            if governance_busy.get_untracked() {
                return;
            }
            let context = context.clone();
            let realm = realm.clone();
            let generation = context.session_generation.get_untracked();
            let account = context.active_account.get_untracked();
            governance_busy.revise(|b| *b = true);
            let weak = owner.downgrade();
            let _ = owner.spawn(async move {
                let actor = crate::app::principal_id_owned(context.principal_id.get_untracked());
                let res = with_event_submitter(
                    &context.base_url.get_untracked(),
                    context.token.get_untracked(),
                    |submitter| async move {
                        match kind {
                            "restore" => {
                                crate::transport::realm_write::restore_realm(
                                    &submitter, &realm, &actor,
                                )
                                .await
                            }
                            "freeze" => {
                                crate::transport::realm_write::set_realm_frozen(
                                    &submitter,
                                    &realm,
                                    &actor,
                                    true,
                                    Some("operator_freeze"),
                                )
                                .await
                            }
                            _ => {
                                crate::transport::realm_write::set_realm_frozen(
                                    &submitter,
                                    &realm,
                                    &actor,
                                    false,
                                    Some("operator_unfreeze"),
                                )
                                .await
                            }
                        }
                    },
                )
                .await;
                if weak.upgrade().is_none() || !context.session_matches(generation, &account) {
                    return;
                }
                governance_status.revise(|s| {
                    *s = match res {
                        Ok(progress) => format!("{kind} submitted ({})", progress.event_id),
                        Err(err) => format!("{kind} failed: {}", err.display()),
                    };
                });
                governance_busy.revise(|b| *b = false);
            });
        })
    };

    let transfer_modal = reactive(transfer_open, {
        let context = context.clone();
        let realm = state.realm.clone();
        move |scope, open| {
            if !open {
                return empty();
            }
            let weak = scope.downgrade();
            let submit_ctx = context.clone();
            let submit_realm = realm.clone();
            confirmation(
                scope,
                context.clone(),
                "owner-transfer-modal",
                context.translated(scope, "realm_admin.transfer_ownership"),
                stack(
                    "modal-body workflow-form",
                    vec![
                        input(
                            scope,
                            context.clone(),
                            "owner-transfer-successor",
                            "realm_admin.transfer_successor_actor",
                            transfer_successor,
                            true,
                        ),
                        input(
                            scope,
                            context.clone(),
                            "owner-transfer-proof",
                            "realm_admin.transfer_acceptance_proof",
                            transfer_proof,
                            true,
                        ),
                        action(
                            scope,
                            context.clone(),
                            "owner-transfer-submit",
                            "realm_admin.transfer_ownership",
                            "destructive",
                            scope.bond(move || {
                                !governance_busy.get()
                                    && root_ready.get()
                                    && !transfer_successor.get().trim().is_empty()
                                    && !transfer_proof.get().trim().is_empty()
                            }),
                            move || {
                                let Some(owner) = weak.upgrade() else { return };
                                let Some(root) = verified_root.get_untracked() else {
                                    governance_status.revise(|s| {
                                        *s = VERIFIED_AUTHORITY_ROOT_UNAVAILABLE.to_owned();
                                    });
                                    return;
                                };
                                let Some(account) = submit_ctx.active_account.get_untracked()
                                else {
                                    return;
                                };
                                let joined = submit_ctx
                                    .state_store
                                    .read(|store| {
                                        store
                                            .complete_joined_member_hint_for_realm(&submit_realm)
                                            .ok()
                                            .flatten()
                                    })
                                    .unwrap_or_default();
                                let (realm, payload) = match build_verified_owner_transfer_payload(
                                    &submit_realm,
                                    &root,
                                    &account.authority,
                                    &transfer_successor.get_untracked(),
                                    &joined,
                                    &transfer_proof.get_untracked(),
                                ) {
                                    Ok(payload) => payload,
                                    Err(err) => {
                                        governance_status.revise(|s| *s = err);
                                        return;
                                    }
                                };
                                let ctx = submit_ctx.clone();
                                let generation = ctx.session_generation.get_untracked();
                                let active = ctx.active_account.get_untracked();
                                governance_busy.revise(|b| *b = true);
                                let weak = owner.downgrade();
                                let _ = owner.spawn(async move {
                                    let actor = crate::app::principal_id_owned(
                                        ctx.principal_id.get_untracked(),
                                    );
                                    let res = with_event_submitter(
                                        &ctx.base_url.get_untracked(),
                                        ctx.token.get_untracked(),
                                        |submitter| async move {
                                            crate::transport::realm_write::transfer_realm_owner(
                                                &submitter, &realm, &actor, payload,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    if weak.upgrade().is_none()
                                        || !ctx.session_matches(generation, &active)
                                    {
                                        return;
                                    }
                                    governance_status.revise(|s| {
                                        *s = match res {
                                            Ok(progress) => format!(
                                                "Ownership transfer submitted ({})",
                                                progress.event_id
                                            ),
                                            Err(err) => {
                                                format!("Transfer failed: {}", err.display())
                                            }
                                        };
                                    });
                                    transfer_open.revise(|v| *v = false);
                                    governance_busy.revise(|b| *b = false);
                                });
                            },
                        ),
                    ],
                ),
                move || transfer_open.revise(|v| *v = false),
            )
        }
    });

    let reset_modal = reactive(reset_open, {
        let context = context.clone();
        let realm = state.realm.clone();
        move |scope, open| {
            if !open {
                return empty();
            }
            let weak = scope.downgrade();
            let submit_ctx = context.clone();
            let target_realm = realm.clone();
            let confirm_realm = realm.clone();
            confirmation(
                scope,
                context.clone(),
                "authority-reset-modal",
                context.translated(scope, "realm_admin.reset_authority"),
                stack(
                    "modal-body workflow-form",
                    vec![
                        input(
                            scope,
                            context.clone(),
                            "authority-reset-confirm",
                            "realm_admin.confirm_realm_id",
                            reset_confirm,
                            true,
                        ),
                        action(
                            scope,
                            context.clone(),
                            "authority-reset-submit",
                            "realm_admin.reset_authority",
                            "destructive",
                            scope.bond(move || {
                                !governance_busy.get()
                                    && root_ready.get()
                                    && reset_confirm.get().trim() == confirm_realm.trim()
                            }),
                            move || {
                                let Some(owner) = weak.upgrade() else { return };
                                let Some(root) = verified_root.get_untracked() else {
                                    governance_status.revise(|s| {
                                        *s = VERIFIED_AUTHORITY_ROOT_UNAVAILABLE.to_owned();
                                    });
                                    return;
                                };
                                let Ok(realm_id) = arkret_sdk::RealmId::new(target_realm.clone())
                                else {
                                    return;
                                };
                                let payload = arkret_sdk::RealmAuthorityResetPayload {
                                    expected_state_digest: root.expected_state_digest,
                                };
                                let ctx = submit_ctx.clone();
                                let generation = ctx.session_generation.get_untracked();
                                let active = ctx.active_account.get_untracked();
                                governance_busy.revise(|b| *b = true);
                                let weak = owner.downgrade();
                                let _ = owner.spawn(async move {
                                    let actor = crate::app::principal_id_owned(
                                        ctx.principal_id.get_untracked(),
                                    );
                                    let res = with_event_submitter(
                                        &ctx.base_url.get_untracked(),
                                        ctx.token.get_untracked(),
                                        |submitter| async move {
                                            crate::transport::realm_write::reset_realm_authority(
                                                &submitter, &realm_id, &actor, payload,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    if weak.upgrade().is_none()
                                        || !ctx.session_matches(generation, &active)
                                    {
                                        return;
                                    }
                                    governance_status.revise(|s| {
                                        *s = match res {
                                            Ok(progress) => format!(
                                                "Authority reset submitted ({})",
                                                progress.event_id
                                            ),
                                            Err(err) => {
                                                format!("Reset failed: {}", err.display())
                                            }
                                        };
                                    });
                                    reset_open.revise(|v| *v = false);
                                    reset_confirm.revise(String::clear);
                                    governance_busy.revise(|b| *b = false);
                                });
                            },
                        ),
                    ],
                ),
                move || {
                    reset_open.revise(|v| *v = false);
                    reset_confirm.revise(String::clear);
                },
            )
        }
    });

    let handoff_modal = reactive(handoff_open, {
        let context = context.clone();
        let realm = state.realm.clone();
        move |scope, open| {
            if !open {
                return empty();
            }
            let weak = scope.downgrade();
            let submit_ctx = context.clone();
            let submit_realm = realm.clone();
            confirmation(
                scope,
                context.clone(),
                "governance-handoff-modal",
                context.translated(scope, "realm_admin.handoff_station"),
                stack(
                    "modal-body workflow-form",
                    vec![
                        input(
                            scope,
                            context.clone(),
                            "handoff-station-input",
                            "realm_admin.handoff_new_station",
                            handoff_station,
                            true,
                        ),
                        input(
                            scope,
                            context.clone(),
                            "handoff-generation-input",
                            "realm_admin.handoff_expected_gen",
                            handoff_generation,
                            true,
                        ),
                        input(
                            scope,
                            context.clone(),
                            "handoff-commit-input",
                            "realm_admin.handoff_expected_commit",
                            handoff_commit,
                            true,
                        ),
                        action(
                            scope,
                            context.clone(),
                            "handoff-submit-button",
                            "realm_admin.handoff_station",
                            "destructive",
                            scope.bond(move || {
                                !governance_busy.get()
                                    && root_ready.get()
                                    && is_ordinary_realm.get()
                                    && !handoff_station.get().trim().is_empty()
                                    && !handoff_commit.get().trim().is_empty()
                            }),
                            move || {
                                let Some(owner) = weak.upgrade() else { return };
                                let ordinary = is_ordinary_realm.get_untracked();
                                let new_station = match validate_governance_handoff_eligibility(
                                    !ordinary,
                                    false,
                                    false,
                                    root_ready.get_untracked(),
                                    &handoff_station.get_untracked(),
                                ) {
                                    Ok(id) => id,
                                    Err(err) => {
                                        governance_status.revise(|s| *s = err.to_owned());
                                        return;
                                    }
                                };
                                let Ok(expected_gen) =
                                    handoff_generation.get_untracked().trim().parse::<u64>()
                                else {
                                    governance_status.revise(|s| {
                                        *s = "Expected governance generation must be a number."
                                            .to_owned();
                                    });
                                    return;
                                };
                                let Ok(expected_commit) = arkret_sdk::StreamCommitId::new(
                                    handoff_commit.get_untracked().trim().to_owned(),
                                ) else {
                                    governance_status.revise(|s| {
                                        *s = "Invalid stream head commit ID.".to_owned();
                                    });
                                    return;
                                };
                                let payload = arkret_sdk::RealmGovernanceStationChangePayload {
                                    expected_governance_generation: expected_gen,
                                    expected_realm_stream_commit_id: expected_commit,
                                    new_governance_station_id: new_station,
                                };
                                let ctx = submit_ctx.clone();
                                let realm = submit_realm.clone();
                                let generation = ctx.session_generation.get_untracked();
                                let active = ctx.active_account.get_untracked();
                                governance_busy.revise(|b| *b = true);
                                let weak = owner.downgrade();
                                let _ = owner.spawn(async move {
                                    let actor =
                                        crate::app::principal_id_owned(ctx.principal_id.get_untracked());
                                    let res = with_event_submitter(
                                        &ctx.base_url.get_untracked(),
                                        ctx.token.get_untracked(),
                                        |submitter| async move {
                                            crate::transport::realm_write::governance_station_handoff(
                                                &submitter, &realm, &actor, payload,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    if weak.upgrade().is_none()
                                        || !ctx.session_matches(generation, &active)
                                    {
                                        return;
                                    }
                                    governance_status.revise(|s| {
                                        *s = match res {
                                            Ok(progress) => format!(
                                                "Station handoff submitted ({})",
                                                progress.event_id
                                            ),
                                            Err(err) => {
                                                format!("Handoff failed: {}", err.display())
                                            }
                                        };
                                    });
                                    handoff_open.revise(|v| *v = false);
                                    governance_busy.revise(|b| *b = false);
                                });
                            },
                        ),
                    ],
                ),
                move || handoff_open.revise(|v| *v = false),
            )
        }
    });

    let tombstone_modal = reactive(tombstone_open, {
        let context = context.clone();
        let realm = state.realm.clone();
        move |scope, open| {
            if !open {
                return empty();
            }
            let weak = scope.downgrade();
            let submit_ctx = context.clone();
            let submit_realm = realm.clone();
            let confirm_realm = realm.clone();
            confirmation(
                scope,
                context.clone(),
                "tombstone-realm-modal",
                context.translated(scope, "realm_admin.tombstone_realm"),
                stack(
                    "modal-body workflow-form",
                    vec![
                        paragraph(
                            "muted",
                            context.translated(scope, "realm_admin.tombstone_notice"),
                        ),
                        input(
                            scope,
                            context.clone(),
                            "tombstone-successor-input",
                            "realm_admin.tombstone_successor",
                            tombstone_successor,
                            true,
                        ),
                        input(
                            scope,
                            context.clone(),
                            "tombstone-reason-input",
                            "realm_admin.tombstone_reason",
                            tombstone_reason,
                            true,
                        ),
                        input(
                            scope,
                            context.clone(),
                            "tombstone-confirm-input",
                            "realm_admin.confirm_realm_id",
                            tombstone_confirm,
                            true,
                        ),
                        action(
                            scope,
                            context.clone(),
                            "tombstone-realm-submit",
                            "realm_admin.tombstone_realm",
                            "destructive",
                            scope.bond(move || {
                                !governance_busy.get()
                                    && tombstone_confirm.get().trim() == confirm_realm.trim()
                                    && !tombstone_successor.get().trim().is_empty()
                                    && !tombstone_reason.get().trim().is_empty()
                            }),
                            move || {
                                let Some(owner) = weak.upgrade() else { return };
                                let Ok(successor) = arkret_sdk::RealmId::new(
                                    tombstone_successor.get_untracked().trim().to_owned(),
                                ) else {
                                    governance_status.revise(|s| {
                                        *s = "Invalid successor Realm ID.".to_owned();
                                    });
                                    return;
                                };
                                let reason = tombstone_reason.get_untracked().trim().to_owned();
                                let ctx = submit_ctx.clone();
                                let realm = submit_realm.clone();
                                let generation = ctx.session_generation.get_untracked();
                                let active = ctx.active_account.get_untracked();
                                governance_busy.revise(|b| *b = true);
                                let weak = owner.downgrade();
                                let _ = owner.spawn(async move {
                                    let actor = crate::app::principal_id_owned(
                                        ctx.principal_id.get_untracked(),
                                    );
                                    let res = with_event_submitter(
                                        &ctx.base_url.get_untracked(),
                                        ctx.token.get_untracked(),
                                        |submitter| async move {
                                            crate::transport::realm_write::tombstone_realm(
                                                &submitter, &realm, &actor, successor, reason,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    if weak.upgrade().is_none()
                                        || !ctx.session_matches(generation, &active)
                                    {
                                        return;
                                    }
                                    governance_status.revise(|s| {
                                        *s = match res {
                                            Ok(progress) => {
                                                format!("Realm tombstoned ({})", progress.event_id)
                                            }
                                            Err(err) => {
                                                format!("Tombstone failed: {}", err.display())
                                            }
                                        };
                                    });
                                    tombstone_open.revise(|v| *v = false);
                                    tombstone_confirm.revise(String::clear);
                                    governance_busy.revise(|b| *b = false);
                                });
                            },
                        ),
                    ],
                ),
                move || {
                    tombstone_open.revise(|v| *v = false);
                    tombstone_confirm.revise(String::clear);
                },
            )
        }
    });

    let restore_cb = lifecycle_op.clone();
    let freeze_cb = lifecycle_op.clone();
    let unfreeze_cb = lifecycle_op.clone();
    let lifecycle_flags = scope.bond({
        let context = context.clone();
        let realm = state.realm.clone();
        move || {
            let _ = context.state_revision.get();
            context.state_store.read(|store| {
                let mut archived = false;
                let mut frozen = false;
                if let Some(view) = store.current_product_view()
                    && view.realm_id == realm
                {
                    for entry in view.entries {
                        match entry {
                            arkret_sdk::CurrentState::Value {
                                selector: arkret_sdk::CurrentSelector::RealmArchive,
                                value,
                                ..
                            } => {
                                archived = value
                                    .get("archived")
                                    .and_then(serde_json::Value::as_bool)
                                    .unwrap_or(!value.is_null());
                            }
                            arkret_sdk::CurrentState::Value {
                                selector: arkret_sdk::CurrentSelector::RealmFreeze,
                                value,
                                ..
                            } => {
                                frozen = value
                                    .get("frozen")
                                    .and_then(serde_json::Value::as_bool)
                                    .unwrap_or(false);
                            }
                            _ => {}
                        }
                    }
                }
                (archived, frozen)
            })
        }
    });

    stack(
        "settings-content-stack",
        vec![
            card(scope, context.clone(), "Recent Move submissions", records),
            card(
                scope,
                context.clone(),
                "realm_admin.lifecycle_card",
                vec![
                    reactive(lifecycle_flags, {
                        let context = context.clone();
                        move |scope, (is_archived, is_frozen)| {
                            let restore_cb = restore_cb.clone();
                            let freeze_cb = freeze_cb.clone();
                            let unfreeze_cb = unfreeze_cb.clone();
                            let archive_action = if is_archived {
                                action(
                                    scope,
                                    context.clone(),
                                    "restore-realm-button",
                                    "realm_admin.restore_realm",
                                    "primary",
                                    scope.bond(move || !governance_busy.get()),
                                    move || restore_cb("restore"),
                                )
                            } else {
                                action(
                                    scope,
                                    context.clone(),
                                    "archive-realm-button",
                                    "realm_admin.archive_realm",
                                    "destructive",
                                    scope.bond(move || !governance_busy.get()),
                                    move || {
                                        confirmation_text.revise(|value| value.clear());
                                        archive.revise(|value| {
                                            *value = true;
                                        });
                                    },
                                )
                            };
                            let freeze_action = if is_frozen {
                                action(
                                    scope,
                                    context.clone(),
                                    "unfreeze-realm-button",
                                    "realm_admin.unfreeze_realm",
                                    "primary",
                                    scope.bond(move || !governance_busy.get()),
                                    move || unfreeze_cb("unfreeze"),
                                )
                            } else {
                                action(
                                    scope,
                                    context.clone(),
                                    "freeze-realm-button",
                                    "realm_admin.freeze_realm",
                                    "secondary",
                                    scope.bond(move || !governance_busy.get()),
                                    move || freeze_cb("freeze"),
                                )
                            };
                            line("actions", vec![archive_action, freeze_action])
                        }
                    }),
                    paragraph("muted", governance_status),
                ],
            ),
            card(
                scope,
                context.clone(),
                "realm_admin.ownership_card",
                vec![
                    reactive(verified_root, |_, root| match root {
                        Some(r) => paragraph(
                            "badge green",
                            format!("Verified · Gen {}", r.authority_generation),
                        ),
                        None => paragraph("muted", VERIFIED_AUTHORITY_ROOT_UNAVAILABLE),
                    }),
                    line(
                        "actions",
                        vec![
                            action(
                                scope,
                                context.clone(),
                                "owner-transfer-button",
                                "realm_admin.transfer_ownership",
                                "destructive",
                                scope.bond(move || !governance_busy.get() && root_ready.get()),
                                move || transfer_open.revise(|v| *v = true),
                            ),
                            action(
                                scope,
                                context.clone(),
                                "authority-reset-button",
                                "realm_admin.reset_authority",
                                "destructive",
                                scope.bond(move || !governance_busy.get() && root_ready.get()),
                                move || reset_open.revise(|v| *v = true),
                            ),
                            action(
                                scope,
                                context.clone(),
                                "governance-handoff-button",
                                "realm_admin.handoff_station",
                                "destructive",
                                scope.bond(move || {
                                    !governance_busy.get()
                                        && root_ready.get()
                                        && is_ordinary_realm.get()
                                }),
                                move || handoff_open.revise(|v| *v = true),
                            ),
                        ],
                    ),
                ],
            ),
            card(
                scope,
                context.clone(),
                "Leave Realm",
                vec![action(
                    scope,
                    context.clone(),
                    "leave-realm-button",
                    "realm_admin.leave_realm",
                    "secondary",
                    true,
                    move || {
                        leave.revise(|value| {
                            *value = true;
                        })
                    },
                )],
            ),
            card(
                scope,
                context.clone(),
                "Danger Zone",
                vec![line(
                    "actions",
                    vec![action(
                        scope,
                        context.clone(),
                        "tombstone-realm-button",
                        "realm_admin.tombstone_realm",
                        "destructive",
                        scope.bond(move || !governance_busy.get()),
                        move || {
                            tombstone_confirm.revise(String::clear);
                            tombstone_open.revise(|v| *v = true);
                        },
                    )],
                )],
            ),
            danger,
            leave_modal,
            transfer_modal,
            reset_modal,
            handoff_modal,
            tombstone_modal,
        ],
    )
}

mod configuration;
use configuration::{access_view, profile_view, security_view};
