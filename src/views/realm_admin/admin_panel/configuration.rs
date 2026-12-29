use super::*;

pub(super) fn profile_view(scope: &Scope, state: &AdminPage) -> View {
    let context = state.context.clone();
    let title = state.metadata_title;
    let summary = state.metadata_summary;
    let alias = state.metadata_alias;
    let avatar = state.metadata_avatar_blob_ref;
    let status = state.status_msg;
    let subject = context
        .state_store
        .read(|store| metadata_subject_for(store, &state.realm));
    let save = state.clone();
    let save_context = context.clone();
    let target = subject.home_realm_id.clone();
    let is_realm = subject.kind == RealmTreeNodeKind::Realm;
    let save_ready =
        scope.bond(move || !is_realm || super::super::realm_write_ready(&save_context, &target));
    let remove = state.clone();
    let avatar_context = context.clone();
    let home_realm = subject.home_realm_id.clone();
    let uploader = reactive(avatar, move |scope, current| {
        crate::components::avatar_uploader(
            scope,
            avatar_context.clone(),
            crate::components::AvatarUploaderProps {
                current_blob_ref: current,
                alt_text: "Realm avatar".into(),
                api_token: avatar_context.token.get(),
                upload_realm_id: Some(home_realm.clone()),
                test_id_prefix: "realm-avatar".into(),
                on_uploaded: Rc::new(move |blob_ref| {
                    avatar.revise(|value| {
                        *value = blob_ref;
                    });
                    status.revise(|value| {
                        *value = "avatar uploaded; Save Profile publishes it".into();
                    });
                }),
                on_clear: Rc::new(move |()| {
                    avatar.revise(|value| value.clear());
                    status.revise(|value| {
                        *value = "avatar cleared; Save Profile publishes it".into();
                    });
                }),
            },
        )
    });
    card(
        scope,
        context.clone(),
        if subject.kind == RealmTreeNodeKind::Realm {
            "Realm Profile"
        } else {
            "Space Profile"
        },
        vec![
            paragraph("muted mono", short_protocol_id(&state.realm)),
            stack(
                "workflow-form",
                vec![
                    input(
                        scope,
                        context.clone(),
                        "realm-name-input",
                        "Title",
                        title,
                        true,
                    ),
                    field(
                        scope,
                        context.clone(),
                        "realm-summary-input",
                        "Summary",
                        summary,
                        true,
                        true,
                        move |next| {
                            summary.revise(|value| {
                                *value = next;
                            })
                        },
                    ),
                    input(
                        scope,
                        context.clone(),
                        "realm-alias-input",
                        "Alias",
                        alias,
                        subject.kind == RealmTreeNodeKind::Realm,
                    ),
                    uploader,
                    line(
                        "actions",
                        vec![
                            action(
                                scope,
                                context.clone(),
                                "update-metadata-button",
                                "realm_admin.save_profile",
                                "primary",
                                save_ready,
                                move || save.save_profile(),
                            ),
                            action(
                                scope,
                                context.clone(),
                                "remove-realm-alias-button",
                                "Remove Alias",
                                "secondary",
                                subject.kind == RealmTreeNodeKind::Realm,
                                move || remove.remove_alias(),
                            ),
                        ],
                    ),
                ],
            ),
        ],
    )
}

pub(super) fn access_view(scope: &Scope, state: &AdminPage) -> View {
    let context = state.context.clone();
    let join = state.join_rule;
    let admission = state.principal_admission_enabled;
    let tighten = state.tighten_history_access;
    let apply = state.clone();
    let mut rules = Vec::new();
    for rule in ["public", "invite", "knock", "restricted"] {
        rules.push(action(
            scope,
            context.clone(),
            &format!("join-rule-{rule}"),
            rule,
            "secondary",
            true,
            move || {
                join.revise(|value| {
                    *value = rule.to_owned();
                })
            },
        ));
    }
    let methods = state.principal_admission_methods;
    let allowed = state.principal_admission_allowed_ids;
    let denied = state.principal_admission_denied_ids;
    stack(
        "settings-content-stack",
        vec![
            agent_policy::page(scope, context.clone(), state.realm.clone()),
            card(
                scope,
                context.clone(),
                "Join Policy",
                vec![line("actions", rules), plain(join)],
            ),
            card(
                scope,
                context.clone(),
                "Principal Admission",
                vec![
                    toggle(
                        scope,
                        context.clone(),
                        "principal-admission-enabled",
                        "Enabled",
                        admission,
                        true,
                        move |next| {
                            admission.revise(|value| {
                                *value = next;
                            })
                        },
                    ),
                    input(
                        scope,
                        context.clone(),
                        "principal-admission-methods-input",
                        "Allowed DID methods",
                        methods,
                        admission,
                    ),
                    field(
                        scope,
                        context.clone(),
                        "principal-admission-allowed-ids-input",
                        "Allowed principal ids",
                        allowed,
                        admission,
                        true,
                        move |next| {
                            allowed.revise(|value| {
                                *value = next;
                            })
                        },
                    ),
                    field(
                        scope,
                        context.clone(),
                        "principal-admission-denied-ids-input",
                        "Denied principal ids",
                        denied,
                        admission,
                        true,
                        move |next| {
                            denied.revise(|value| {
                                *value = next;
                            })
                        },
                    ),
                ],
            ),
            card(
                scope,
                context.clone(),
                "History Access",
                vec![
                    toggle(
                        scope,
                        context.clone(),
                        "tighten-history-access",
                        "Tighten to since joining",
                        tighten,
                        true,
                        move |next| {
                            tighten.revise(|value| {
                                *value = next;
                            })
                        },
                    ),
                    action(
                        scope,
                        context.clone(),
                        "apply-policy-button",
                        "realm_admin.apply_policy",
                        "primary",
                        true,
                        move || apply.apply_policy(),
                    ),
                ],
            ),
            super::super::policy_cards::preview_policy_card(scope, context, state.realm.clone()),
        ],
    )
}

pub(super) fn security_view(scope: &Scope, state: &AdminPage) -> View {
    let context = state.context.clone();
    let pending = context
        .state_store
        .read(|store| store.realm_has_pending_mls_binding(&state.realm));
    let health = realm_security_health(pending);
    let diagnostics = state.security_diagnostics_open;
    let advanced = state.advanced_access_open;
    let rotate = state.clone();
    let extra = state.clone();
    let diag_state = state.clone();
    stack(
        "settings-content-stack",
        vec![
            card(
                scope,
                context.clone(),
                "Security health",
                vec![
                    paragraph(health.badge, health.label),
                    paragraph("muted", health.next_step),
                    action(
                        scope,
                        context.clone(),
                        "security-diagnostics-toggle",
                        "Diagnostics",
                        "secondary security-diagnostics-button",
                        true,
                        move || {
                            diagnostics.revise(|value| {
                                *value = !*value;
                            })
                        },
                    ),
                    reactive(diagnostics, move |scope, open| {
                        if !open {
                            return empty();
                        }
                        let context = diag_state.context.clone();
                        let basis = context.state_store.read(|store| {
                            store.active_authority().and_then(|issuer| {
                                capability_issuer_basis(
                                    &diag_state.realm,
                                    &store.realm_current_state_entries(&diag_state.realm),
                                    &issuer,
                                )
                            })
                        });
                        card(
                            scope,
                            context,
                            "Diagnostics",
                            vec![
                                paragraph(
                                    "muted",
                                    "Only verified governing Station lineage and accepted submission state are shown here.",
                                ),
                                plain(
                                    basis
                                        .map(|basis| {
                                            format!(
                                                "generation {} · {}",
                                                basis.authority_generation,
                                                basis.authority_event_ref
                                            )
                                        })
                                        .unwrap_or_else(|| {
                                            VERIFIED_AUTHORITY_ROOT_UNAVAILABLE.into()
                                        }),
                                ),
                            ],
                        )
                    }),
                ],
            ),
            card(
                scope,
                context.clone(),
                "Encryption keys",
                vec![
                    paragraph(
                        "muted",
                        "Keys update automatically when membership changes. You can also refresh them now.",
                    ),
                    action(
                        scope,
                        context.clone(),
                        "rotate-realm-epoch",
                        "Refresh keys",
                        "secondary",
                        true,
                        move || rotate.rotate(),
                    ),
                ],
            ),
            card(
                scope,
                context.clone(),
                "Advanced permissions",
                vec![
                    paragraph(
                        "muted",
                        "Grant individual capabilities or Realm administrator access.",
                    ),
                    action(
                        scope,
                        context.clone(),
                        "advanced-access-toggle",
                        "Manage permissions",
                        "secondary",
                        true,
                        move || {
                            advanced.revise(|value| {
                                *value = !*value;
                            })
                        },
                    ),
                    reactive(advanced, move |scope, open| {
                        if open {
                            advanced_view(scope, &extra)
                        } else {
                            empty()
                        }
                    }),
                ],
            ),
        ],
    )
}

pub(super) fn advanced_view(scope: &Scope, state: &AdminPage) -> View {
    let context = state.context.clone();
    let grant = state.clone();
    let revoke = state.clone();
    let grant_admin = state.clone();
    let revoke_admin = state.clone();
    let pending = state.capability_grant_pending;
    let enabled = scope.bond(move || !pending.get());
    let authority_context = context.clone();
    let authority_realm = state.realm.clone();
    let authority_ready = scope.bond(move || {
        let _ = authority_context.realm_live_epoch.get();
        let _ = authority_context.state_revision.get();
        let _ = authority_context.active_account.get();
        !pending.get()
            && authority_context.state_store.read(|store| {
                store.current_product_view_ready(&authority_realm)
                    && store.active_authority().is_some_and(|issuer| {
                        capability_issuer_basis(
                            &authority_realm,
                            &store.realm_current_state_entries(&authority_realm),
                            &issuer,
                        )
                        .is_some()
                    })
            })
    });
    let temporal = state.cap_constraint_kind;
    let before = state.cap_temporal_not_before;
    let expires = state.cap_temporal_expires_at;
    let field_state = state.clone();
    let field_tag = field_state.cap_tag;
    let field_context = context.clone();
    let field_editor = reactive(scope.bond(move || field_tag.get()), move |scope, tag| {
        if !capability_requires_write_fields(tag.trim()) {
            return empty();
        }
        let fields = field_state.cap_allowed_write_fields;
        let mut children = Vec::new();
        if tag.trim() == CapabilityActionId::STRAND_UPDATE {
            children.push(line(
                "actions",
                vec![
                    action(
                        scope,
                        field_context.clone(),
                        "cap-fields-description-only",
                        "realm_admin.description_only",
                        "secondary",
                        true,
                        move || {
                            fields.revise(|value| {
                                *value = "content\nencrypted_content".to_owned();
                            });
                        },
                    ),
                    action(
                        scope,
                        field_context.clone(),
                        "cap-fields-synthesis-only",
                        "realm_admin.synthesis_only",
                        "secondary",
                        true,
                        move || {
                            fields.revise(|value| {
                                *value =
                                    "tracks.synthesis.content\ntracks.synthesis.encrypted_content"
                                        .to_owned();
                            });
                        },
                    ),
                ],
            ));
        }
        children.push(field(
            scope,
            field_context.clone(),
            "cap-allowed-write-fields-input",
            "realm_admin.allowed_write_fields",
            fields,
            true,
            true,
            move |next| fields.revise(|value| *value = next),
        ));
        children.push(paragraph(
            "muted",
            field_context.translated(scope, "realm_admin.write_fields_hint"),
        ));
        stack("cap-field-access-editor", children)
    });
    stack(
        "security-advanced-controls",
        vec![
            card(
                scope,
                context.clone(),
                "Capability grant / revoke",
                vec![
                    input(
                        scope,
                        context.clone(),
                        "cap-grant-id-input",
                        "Grant ID (required for revoke only)",
                        state.cap_grant_id,
                        true,
                    ),
                    input(
                        scope,
                        context.clone(),
                        "cap-grant-tag-input",
                        "Capability tag (action / scope)",
                        state.cap_tag,
                        true,
                    ),
                    input(
                        scope,
                        context.clone(),
                        "cap-grant-subject-input",
                        "Subject AccountId (required for grant and revoke)",
                        state.cap_subject,
                        true,
                    ),
                    input(
                        scope,
                        context.clone(),
                        "cap-revoke-reason-input",
                        "Revoke reason (optional)",
                        state.cap_revoke_reason,
                        true,
                    ),
                    choice(
                        scope,
                        context.clone(),
                        "cap-constraint-kind-select",
                        "Constraint family",
                        temporal,
                        ["none", "temporal", "quota", "scope_limitation"]
                            .into_iter()
                            .map(|value| (value.to_owned(), value.to_owned()))
                            .collect(),
                        true,
                        move |next| {
                            temporal.revise(|value| {
                                *value = next;
                            })
                        },
                    ),
                    input(
                        scope,
                        context.clone(),
                        "cap-constraint-not-before-input",
                        "not_before (RFC 3339, optional)",
                        before,
                        true,
                    ),
                    input(
                        scope,
                        context.clone(),
                        "cap-constraint-expires-at-input",
                        "expires_at (RFC 3339, optional)",
                        expires,
                        true,
                    ),
                    field_editor,
                    line(
                        "actions",
                        vec![
                            action(
                                scope,
                                context.clone(),
                                "cap-grant-submit-button",
                                "realm_admin.grant_capability_move",
                                "primary",
                                authority_ready,
                                move || grant.grant(),
                            ),
                            action(
                                scope,
                                context.clone(),
                                "cap-revoke-submit-button",
                                "realm_admin.revoke_capability_move",
                                "secondary",
                                enabled,
                                move || revoke.revoke(),
                            ),
                        ],
                    ),
                ],
            ),
            card(
                scope,
                context.clone(),
                "Realm administrator",
                vec![
                    input(
                        scope,
                        context.clone(),
                        "realm-admin-subject-input",
                        "Subject",
                        state.admin_subject_id,
                        true,
                    ),
                    input(
                        scope,
                        context.clone(),
                        "realm-admin-grant-id-input",
                        "Grant ID",
                        state.admin_grant_id,
                        true,
                    ),
                    line(
                        "actions",
                        vec![
                            action(
                                scope,
                                context.clone(),
                                "realm-admin-grant-button",
                                "realm_admin.admin_grant_button",
                                "primary",
                                authority_ready,
                                move || grant_admin.grant_admin(),
                            ),
                            action(
                                scope,
                                context.clone(),
                                "realm-admin-revoke-button",
                                "realm_admin.admin_revoke_button",
                                "secondary",
                                true,
                                move || revoke_admin.revoke_admin(),
                            ),
                        ],
                    ),
                ],
            ),
            super::super::policy_cards::asset_privacy_policy_card(
                scope,
                context.clone(),
                state.realm.clone(),
            ),
            super::super::policy_cards::search_policy_card(
                scope,
                context.clone(),
                state.realm.clone(),
            ),
            super::super::policy_cards::media_service_card(scope, context, state.realm.clone()),
        ],
    )
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn profile_save_waits_for_this_account_and_realm_without_dropping_edits() {
    use crate::current_projection::RealmCurrentView;
    use crate::test_support::{AccountFixture, complete_realm_baseline};
    use crate::views::settings::restored_surface_tests::{class, enabled, harness};

    let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
        std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::default()),
    );
    let (app, context, _directory) = harness();
    let account = AccountFixture::new("did:web:alice.example").build();
    context
        .state_store
        .write(|store| store.switch_active_account(&account))
        .unwrap();
    context
        .active_account
        .revise(|value| *value = Some(account));
    let id = |byte| {
        arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [byte; 32],
        ))
        .to_string()
    };
    let realm = id(18);
    let other = id(19);
    let state = AdminPage::new(app.scope(), context.clone(), realm.clone());
    app.mount(profile_view(app.scope(), &state)).unwrap();
    app.flush().unwrap();
    let save = class(&app, "update-metadata-button");
    assert!(!enabled(&app, save));
    state
        .metadata_title
        .revise(|value| *value = "Edited".to_owned());
    let mut rows = Vec::new();
    complete_realm_baseline(&mut rows, arkret_sdk::RealmPurpose::Collaboration);
    for (target, complete) in [
        (&other, true),
        (&realm, false),
        (&realm, true),
        (&realm, false),
        (&realm, true),
    ] {
        let view = RealmCurrentView::new(target.as_str(), rows.clone(), complete).unwrap();
        context
            .state_store
            .write(|store| store.install_current_product_view(view))
            .unwrap();
        context.state_revision.revise(|value| *value += 1);
        app.flush().unwrap();
        assert_eq!(enabled(&app, save), target == &realm && complete);
        assert_eq!(state.metadata_title.get_untracked(), "Edited");
    }
    context.active_account.revise(|value| {
        *value = Some(AccountFixture::new("did:web:bob.example").build());
    });
    app.flush().unwrap();
    assert!(!enabled(&app, save));
}
