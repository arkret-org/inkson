use super::*;

pub(super) fn runtime_key_section(
    scope: &Scope,
    state: &AgentPage,
    key_state: KeyState,
    id: String,
) -> View {
    let context = state.context.clone();
    let import_open = scope.cage(false);
    let claim_input = scope.cage(String::new());
    let fingerprint_key = scope.cage(Option::<String>::None);
    let revoke_confirm_key = scope.cage(Option::<String>::None);
    let op_state = state.controller.key_auth_state;
    let busy = scope.bond(move || matches!(op_state.get(), RuntimeKeyOpState::Submitting));

    let head = line(
        "agent-admin-section-head",
        vec![
            paragraph(
                "agent-admin-section-title",
                context.translated(scope, "agents.key.section"),
            ),
            action(
                scope,
                context.clone(),
                "agent-key-import-toggle",
                "agents.key.import_toggle",
                "secondary",
                scope.bond(move || !busy.get()),
                move || {
                    import_open.revise(|open| *open = !*open);
                },
            ),
        ],
    );

    let mut rows: Vec<View> = Vec::new();
    if key_state.active_authorizations.is_empty() {
        rows.push(paragraph(
            "muted agent-key-empty",
            context.translated(scope, "agents.key.none"),
        ));
    } else {
        for entry in &key_state.active_authorizations {
            let key_id_str = entry.key_id.as_str().to_owned();
            let method_str = entry.verification_method.as_str().to_owned();
            let toggle_id = key_id_str.clone();
            let revoke_id = key_id_str.clone();
            let show_fp_id = key_id_str.clone();
            let confirm_id = key_id_str.clone();
            let renew = state.clone();
            let renew_key = key_id_str.clone();
            let renew_state = key_state.clone();
            let renew_id = id.clone();
            let key_id_for_submit = entry.key_id.clone();
            let key_state_for_revoke = key_state.clone();
            let state_for_revoke = state.clone();
            let agent_id_for_revoke = id.clone();
            let fp_digest = garth::agent_runtime::prepare_reconfirmation(&key_state, &key_id_str)
                .and_then(|renewal| renewal.fingerprint())
                .ok()
                .map(|digest| digest.to_string());
            let row_head = line(
                "event-head agent-key-row",
                vec![
                    paragraph("mono", short_protocol_id(&key_id_str)),
                    paragraph(
                        "badge green",
                        context.translated(scope, "agents.key.active_badge"),
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-key-fingerprint-toggle",
                        "agents.key.fingerprint",
                        "secondary",
                        true,
                        move || {
                            fingerprint_key.revise(|current| {
                                *current = if current.as_deref() == Some(toggle_id.as_str()) {
                                    None
                                } else {
                                    Some(toggle_id.clone())
                                };
                            });
                        },
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-key-reconfirm-button",
                        "agents.key.reconfirm",
                        "secondary",
                        scope.bond(move || !busy.get()),
                        move || {
                            renew.controller.clone().authorize_agent_runtime_key(
                                renew.context.base_url.get(),
                                renew.context.token.get(),
                                renew_id.clone(),
                                renew_state.clone(),
                                RuntimeAuthorization::Reconfirm(renew_key.clone()),
                            )
                        },
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-key-revoke-button",
                        "agents.key.revoke",
                        "destructive",
                        scope.bond(move || !busy.get()),
                        move || {
                            revoke_confirm_key.revise(|current| {
                                *current = if current.as_deref() == Some(revoke_id.as_str()) {
                                    None
                                } else {
                                    Some(revoke_id.clone())
                                };
                            });
                        },
                    ),
                ],
            );
            let fp_view = reactive(fingerprint_key, {
                let method_str = method_str.clone();
                let fp_digest = fp_digest.clone();
                move |_, selected| {
                    if selected.as_deref() != Some(show_fp_id.as_str()) {
                        return empty();
                    }
                    let mut items = vec![paragraph("mono muted", method_str.clone())];
                    if let Some(digest) = &fp_digest {
                        items.push(paragraph("mono muted", digest.clone()));
                    }
                    stack("nested-card agent-key-fingerprint-panel", items)
                }
            });
            let revoke_view = reactive(revoke_confirm_key, {
                let context = context.clone();
                let method_str = method_str.clone();
                move |scope, selected| {
                    if selected.as_deref() != Some(confirm_id.as_str()) {
                        return empty();
                    }
                    let state_for_revoke = state_for_revoke.clone();
                    let key_state_for_revoke = key_state_for_revoke.clone();
                    let agent_id_for_revoke = agent_id_for_revoke.clone();
                    let key_id_for_submit = key_id_for_submit.clone();
                    stack(
                        "callout danger agent-key-revoke-confirm",
                        vec![
                            paragraph("mono", method_str.clone()),
                            line(
                                "actions",
                                vec![
                                    action(
                                        scope,
                                        context.clone(),
                                        "agent-key-revoke-cancel",
                                        "common.cancel",
                                        "secondary",
                                        true,
                                        move || {
                                            revoke_confirm_key.revise(|v| *v = None);
                                        },
                                    ),
                                    action(
                                        scope,
                                        context.clone(),
                                        "agent-key-revoke-confirm-button",
                                        "agents.key.confirm_revoke",
                                        "destructive",
                                        scope.bond(move || !busy.get()),
                                        move || {
                                            revoke_confirm_key.revise(|v| *v = None);
                                            state_for_revoke
                                                .controller
                                                .clone()
                                                .revoke_agent_runtime_key(
                                                    state_for_revoke.context.base_url.get(),
                                                    state_for_revoke.context.token.get(),
                                                    agent_id_for_revoke.clone(),
                                                    key_state_for_revoke.clone(),
                                                    key_id_for_submit.clone(),
                                                );
                                        },
                                    ),
                                ],
                            ),
                        ],
                    )
                }
            });
            rows.push(stack(
                "agent-key-entry",
                vec![row_head, fp_view, revoke_view],
            ));
        }
    }

    let op_status_view = reactive(op_state, {
        let context = context.clone();
        move |scope, phase| match phase {
            RuntimeKeyOpState::Idle => empty(),
            RuntimeKeyOpState::Submitting => paragraph(
                "badge agent-key-op-submitting",
                context.translated(scope, "agents.key.submitting"),
            ),
            RuntimeKeyOpState::Accepted(short_ref) => paragraph(
                "badge green agent-key-op-accepted",
                format!("{} · {short_ref}", crate::i18n::tr("agents.key.accepted")),
            ),
            RuntimeKeyOpState::Rejected(reason) => paragraph(
                "callout danger agent-key-op-rejected",
                format!("{}: {reason}", crate::i18n::tr("agents.key.rejected")),
            ),
        }
    });

    let import_form = reactive(import_open, {
        let context = context.clone();
        let state = state.clone();
        let key_state = key_state.clone();
        let id = id.clone();
        move |scope, open| {
            if !open {
                return empty();
            }
            let presets = scope.cage(Vec::new());
            let services = scope.cage(Vec::new());
            let private_replies = scope.cage(false);
            let (mut content, service) = scope_choices(
                scope,
                "agent-key",
                presets,
                services,
                scope.bond(move || !busy.get()),
            );
            content.push(capability_row(
                "agent-key-private-replies".to_owned(),
                "Private replies",
                "Allow this key to reply in private discussions where you separately approve the agent. Requires Reply as agent and Secure messaging.".to_owned(),
                private_replies,
                scope.bond(move || !busy.get()),
                Some(Rc::new(move |checked| private_replies.revise(|v| *v = checked))),
            ));
            let provision = state.controller.runtime_target;
            let verify_state = key_state.clone();
            let verify_ctx = context.clone();
            let key_id = format!("agent-key-{}", crate::operation::uuid_v7());
            let target = scope.bond(move || {
                let (station, receipt) = provision.get()?;
                let account = verify_ctx.active_account.get()?;
                if account.authority != receipt.controller_account_id
                    || receipt.agent_id != verify_state.agent_id
                {
                    return None;
                }
                let mut selected = requested_scope_for_presets(
                    &account.authority.principal_id,
                    &presets.get(),
                    &services.get(),
                )?;
                if private_replies.get() {
                    if !presets.get().contains(&AgentGrantPreset::ReplyAsAgent)
                        || !services
                            .get()
                            .contains(&AgentServiceScopePreset::SecureMessaging)
                    {
                        return None;
                    }
                    selected
                        .actions
                        .push(arkret_wire::CapabilityActionId::SIDECAR_WRITE.to_owned());
                }
                let generation =
                    crate::identity::endpoint_issuance::controller_generation(&account.authority)
                        .ok()?;
                arkret_sdk::http_client::Client::agent_runtime_target(
                    &station,
                    &receipt,
                    arkret_wire::AgentKeyId::new(key_id.clone()).ok()?,
                    generation,
                    selected,
                )
                .ok()
            });
            let export = reactive(target, move |_, target| {
                match target.and_then(|v| serde_json::to_string(&v).ok()) {
                    Some(config) => paragraph("agent-runtime-target mono", config),
                    None => paragraph(
                        "muted",
                        crate::i18n::tr("agents.key.choose_scope").to_string(),
                    ),
                }
            });
            let verify_state = key_state.clone();
            let verify_ctx = context.clone();
            let verified = scope.bond(move || {
                let account = verify_ctx
                    .active_account
                    .get()
                    .ok_or_else(|| "No active controller".to_owned())?;
                let target = target
                    .get()
                    .ok_or_else(|| "No active enrollment target".to_owned())?;
                review_runtime_enrollment(
                    &claim_input.get(),
                    &target,
                    &verify_state,
                    &account.authority,
                    crate::clock::now_utc_millis(),
                    |subject, at| {
                        crate::identity::endpoint_issuance::propose_for_candidate_issued_at(
                            &account.authority,
                            subject,
                            at,
                        )
                        .map_err(|e| e.to_string())
                    },
                )
                .map_err(|e| e.to_string())
            });
            let claim_field = Box::new(
                sapid::field(format!("agent-key-claim-{}", scope.id().slot()))
                    .unstyled()
                    .class("form-row agent-key-claim-field")
                    .label(context.translated(scope, "agents.key.claim_label"))
                    .control(move |control| {
                        sapid::text_field()
                            .unstyled()
                            .class("input mono agent-key-claim-input")
                            .field(control)
                            .value(claim_input)
                            .multiline(true)
                            .on_value_change(move |next| {
                                claim_input.revise(|value| *value = next);
                            })
                    }),
            ) as View;
            let preview = reactive(verified, {
                let context = context.clone();
                let state = state.clone();
                let key_state = key_state.clone();
                let id = id.clone();
                move |scope, result| match result {
                    Err(reason) => {
                        if claim_input.get_untracked().trim().is_empty() {
                            empty()
                        } else {
                            paragraph("callout danger agent-key-claim-error", reason)
                        }
                    }
                    Ok(valid) => {
                        let submit_state = state.clone();
                        let submit_key_state = key_state.clone();
                        let submit_id = id.clone();
                        confirmation::view(
                            scope,
                            context.clone(),
                            valid,
                            busy,
                            move || {
                                claim_input.revise(String::clear);
                                import_open.revise(|v| *v = false);
                            },
                            move |approval| {
                                submit_state.controller.clone().authorize_agent_runtime_key(
                                    submit_state.context.base_url.get(),
                                    submit_state.context.token.get(),
                                    submit_id.clone(),
                                    submit_key_state.clone(),
                                    RuntimeAuthorization::Claim(Box::new(approval)),
                                );
                            },
                        )
                    }
                }
            });
            stack(
                "nested-card agent-key-import-form",
                vec![
                    heading(
                        3,
                        "agent-admin-section-head",
                        context.translated(scope, "agents.content_capabilities"),
                    ),
                    stack("agent-admin-preset-list", content),
                    heading(
                        3,
                        "agent-admin-section-head",
                        context.translated(scope, "agents.runtime_services"),
                    ),
                    stack("agent-admin-preset-list", service),
                    export,
                    claim_field,
                    preview,
                ],
            )
        }
    });

    let mut section = vec![head];
    section.extend(rows);
    section.push(op_status_view);
    section.push(import_form);
    stack("agent-admin-section agent-admin-runtime-keys", section)
}

pub(super) fn mount_agent_selection(
    scope: &Scope,
    agents: Cage<Vec<AgentView>>,
    selected: Cage<String>,
    filter: Cage<String>,
    search: glory::Bond<String>,
) {
    scope.effect(move || {
        let rows = agents.get();
        let filter = filter.get();
        let search = search.get();
        let current = selected.get_untracked();
        let next = if rows
            .iter()
            .any(|row| agent_id(row) == current && agent_visible(row, &filter, &search))
        {
            current.clone()
        } else {
            rows.iter()
                .find(|row| agent_visible(row, &filter, &search))
                .map(agent_id)
                .unwrap_or_default()
        };
        if next != current {
            selected.revise(|value| *value = next);
        }
    });
}

pub(super) fn agent_icon_action(
    scope: &Scope,
    context: Rc<InksonContext>,
    key: &str,
    label: &str,
    icon: &str,
    enabled: impl Into<glory::Vary<bool>>,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(format!("btn icon secondary {key}"))
            .name(context.translated(scope, label))
            .enabled(enabled)
            .fill(crate::components::ui_icon(icon))
            .on_press(handler),
    )
}
