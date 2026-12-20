use super::*;

pub(super) fn management_page(scope: &Scope, state: AppletPage) -> View {
    let context = state.context.clone();
    let open = state.install_open;
    let preview = state.install_preview;
    let form = {
        let state = state.clone();
        reactive(open, move |scope, open| {
            if !open {
                return empty();
            }
            let mut fields = vec![];
            let revision = state.revision;
            let (delegation, e2ee, widget) = (state.delegation, state.e2ee, state.widget);
            let update = {
                let state = state.clone();
                move |next: String| {
                    state.install_manifest.revise(|v| *v = next);
                    state.registration_event.revise(String::clear);
                    state.install_approve_actions.revise(String::clear);
                    for flag in [delegation, e2ee, widget] {
                        flag.revise(|v| *v = false);
                    }
                    state.ghost_mode.revise(|v| *v = "off".into());
                    revision.revise(|v| *v += 1);
                    preview.revise(|v| *v = None);
                    state.install_status.revise(|v| *v = None);
                }
            };
            let import = update;
            let ctx = state.context.clone();
            let owner = scope.downgrade();
            let feedback = state.install_status;
            fields.push(action(
                scope,
                ctx.clone(),
                "applet-import",
                "applets.import",
                "secondary",
                true,
                move || {
                    let owner = owner.clone();
                    let import = import;
                    let start = revision.get_untracked();
                    let _ = ctx.spawn(async move {
                        let result = crate::components::platform_io::choose_json().await;
                        if owner.upgrade().is_none() || revision.get_untracked() != start {
                            return;
                        }
                        match result {
                            Ok(Some(raw)) => import(raw),
                            Ok(None) => {}
                            Err(_) => feedback
                                .revise(|v| *v = Some(AppletInstallFeedback::InvalidManifest)),
                        }
                    });
                },
            ));
            {
                let key = "applet-install-manifest-input";
                let label = "applets.manifest_placeholder";
                let value = state.install_manifest;
                let placeholder = state.context.translated(scope, label);
                let control: View = Box::new(
                    sapid::field(key)
                        .unstyled()
                        .class(format!("applet-install-field {key}"))
                        .label(state.context.translated(scope, label))
                        .control(move |field| {
                            sapid::text_field()
                                .unstyled()
                                .placeholder(placeholder)
                                .class("input")
                                .field(field)
                                .value(value)
                                .multiline(true)
                                .on_value_change(update)
                        }),
                );
                fields.push(stack(
                    format!("applet-install-prompt {key}-prompt"),
                    vec![control],
                ));
            }
            let proposal = state.install_manifest;
            let evidence = state.registration_event;
            let evidence_context = state.context.clone();
            fields.push(reactive(proposal, move |scope, raw| {
                if serde_json::from_str::<AppletPackage>(&raw).is_err() {
                    return empty();
                }
                field(
                    scope,
                    evidence_context.clone(),
                    "applet-registration-event",
                    "applets.registration_event",
                    evidence,
                    true,
                    true,
                    move |next| {
                        evidence.revise(|v| *v = next);
                        revision.revise(|v| *v += 1);
                        preview.revise(|v| *v = None);
                    },
                )
            }));
            let actions = state.install_approve_actions;
            let proposal_context = state.context.clone();
            let material = scope.bond(move || (proposal.get(), evidence.get()));
            fields.push(reactive(material, move |scope, (raw, event)| {
                let Some((package, _)) = install_material(&raw, &event) else {
                    return paragraph(
                        "muted",
                        proposal_context.translated(scope, "permissions.package_needed"),
                    );
                };
                let mut choices = vec![
                    paragraph(
                        "applet-permission-identity",
                        format!("{} · {}", package.applet_id, package.service_id),
                    ),
                    paragraph("applet-permission-location", package.base_url.clone()),
                    paragraph(
                        "muted",
                        proposal_context.translated(scope, "permissions.package_unverified"),
                    ),
                    paragraph(
                        "applet-permission-expiry",
                        format!(
                            "{}: {}",
                            tr("permissions.package_expiry"),
                            package
                                .expires_at
                                .map(|time| time.format_rfc3339(false))
                                .unwrap_or_else(|| tr("permissions.no_fixed_expiry"))
                        ),
                    ),
                ];
                if let Some(declaration) = &package.widget {
                    choices.push(paragraph(
                        "mono muted",
                        format!(
                            "{} · {}",
                            declaration.widget_origin.as_str(),
                            declaration.token_scope.actions.join(", ")
                        ),
                    ));
                }
                for (enabled, flag, key) in [
                    (
                        package.delegation_policy.enabled,
                        delegation,
                        "applets.delegate",
                    ),
                    (
                        package.e2ee_policy.enabled
                            && package.e2ee_policy.mls_join_requested == Some(true),
                        e2ee,
                        "applets.e2ee",
                    ),
                    (package.widget.is_some(), widget, "applets.widget"),
                ] {
                    if enabled {
                        choices.push(toggle(
                            scope,
                            proposal_context.clone(),
                            key,
                            key,
                            flag,
                            true,
                            move |next| {
                                flag.revise(|v| *v = next);
                                revision.revise(|v| *v += 1);
                                preview.revise(|v| *v = None);
                            },
                        ));
                    }
                }
                for requested in package.requested_scopes {
                    let selected = requested.clone();
                    choices.push(Box::new(
                        sapid::checkbox()
                            .unstyled()
                            .class("checkbox-row applet-permission-choice")
                            .label(format!(
                                "{} · {}",
                                applet_action_label(&requested),
                                requested
                            ))
                            .checked(scope.bond(move || {
                                parse_applet_approval_actions(&actions.get()).contains(&selected)
                            }))
                            .on_checked_change(move |checked| {
                                let mut values =
                                    parse_applet_approval_actions(&actions.get_untracked());
                                values.retain(|value| value != &requested);
                                if checked {
                                    values.push(requested.clone());
                                }
                                revision.revise(|v| *v += 1);
                                actions.revise(|value| *value = values.join("\n"));
                                preview.revise(|value| *value = None);
                            }),
                    ) as View);
                }
                stack("applet-permission-proposal", choices)
            }));
            let preview_context = state.context.clone();
            fields.push(reactive(preview, move |scope, snapshot| {
                let Some(snapshot) = snapshot else {
                    return empty();
                };
                let mut plan = Some(paragraph(
                    "mono permission-source-json",
                    serde_json::to_string_pretty(&snapshot.preview.plan).unwrap_or_default(),
                ));
                stack(
                    "applet-permission-plan",
                    vec![
                        paragraph(
                            "",
                            preview_context.translated(scope, "permissions.plan_note"),
                        ),
                        Box::new(
                            sapid::collapsible(format!("applet-plan-{}", scope.id().slot()))
                                .unstyled()
                                .class("applet-permission-plan-details")
                                .label(preview_context.translated(scope, "permissions.sources"))
                                .default_open(false)
                                .content_policy(sapid::ContentPolicy::KeepMounted)
                                .content(move || plan.take().unwrap_or_else(empty)),
                        ),
                    ],
                )
            }));
            let ghost = state.ghost_mode;
            fields.push(choice(
                scope,
                state.context.clone(),
                "applet-ghost-mode",
                "applets.ghost_mode",
                ghost,
                [
                    ("off", "applets.ghost_off"),
                    ("controller", "applets.ghost_controller"),
                    ("policy", "applets.ghost_policy"),
                ]
                .into_iter()
                .map(|(v, k)| (v.into(), tr(k)))
                .collect(),
                true,
                move |next| {
                    ghost.revise(|v| *v = next);
                    revision.revise(|v| *v += 1);
                    preview.revise(|v| *v = None);
                },
            ));
            let st = state.clone();
            let verify = action(
                scope,
                state.context.clone(),
                "applet-install-verify-button",
                "applets.preview_plan",
                "secondary",
                true,
                move || st.clone().preview(),
            );
            let st = state.clone();
            let install = action(
                scope,
                state.context.clone(),
                "applet-install-confirm-button",
                "applets.install",
                "primary",
                scope.bond(move || preview.get().is_some()),
                move || st.clone().install(),
            );
            fields.push(line("applet-install-actions", vec![verify, install]));
            stack("workflow-form", fields)
        })
    };
    let source = {
        let realm = state.realm.clone();
        let ctx = context.clone();
        scope.bond(move || {
            let _ = ctx.state_revision.get();
            let _ = ctx.locale.get();
            realm.clone()
        })
    };
    let installed_count = scope.cage(0usize);
    let inventory = reactive(source, {
        let state = state.clone();
        move |_, selected_realm_id| applet_inventory_surface(state.clone(), selected_realm_id)
    });
    let services = applet_services_surface(scope, state.clone(), installed_count);
    let audit = audit::page(scope, context.clone(), state.realm.clone());
    let trace = {
        let state = state.clone();
        reactive(state.trace_open_for, move |scope, target| {
            let Some((applet, service)) = target else {
                return empty();
            };
            let ctx = state.context.clone();
            let events = ctx
                .snapshot()
                .raw_operations
                .into_iter()
                .filter(|record| {
                    let event = observed_applet_event(&record.payload);
                    let body = observed_applet_body(&record.payload);
                    let lifecycle = event.get("kind").and_then(Value::as_str).is_some_and(|kind| kind.starts_with("ak.applet."))
                        && body.and_then(|b| b.get("applet_id")).and_then(Value::as_str) == Some(applet.as_str())
                        && body.and_then(|b| b.get("service_id")).and_then(Value::as_str) == Some(service.as_str());
                    let delegated = event.get("applet_id").and_then(Value::as_str) == Some(applet.as_str())
                        && event.get("executed_by").and_then(|v| serde_json::from_value::<arkret_sdk::ActorId>(v.clone()).ok())
                            .is_some_and(|actor| matches!(actor, arkret_sdk::ActorId::Service {service_id} if service_id.as_str() == service));
                    (lifecycle || delegated)
                        && event
                            .get("scope_ref")
                            .and_then(|scope| {
                                serde_json::from_value::<ScopeRef>(scope.clone()).ok()
                            })
                            .and_then(|scope| scope.realm_id().map(ToString::to_string))
                            .as_deref()
                            == Some(state.realm.as_str())
                })
                .map(|record| {
                    stack(
                        "event applet-accountability-event",
                        vec![
                            paragraph("mono", record.operation_id),
                            paragraph(
                                "muted",
                                observed_applet_event(&record.payload)
                                    .get("kind")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                            ),
                        ],
                    )
                })
                .collect();
            confirmation(
                scope,
                ctx.clone(),
                "applet-accountability-modal",
                ctx.translated(scope, "applets.trace_events"),
                stack("applet-trace-events", events),
                move || state.trace_open_for.revise(|v| *v = None),
            )
        })
    };
    Box::new(
        glory::ui::view()
            .role(glory::render::Role::Section)
            .name(context.translated(scope, "applets.region"))
            .class("timeline applets-panel")
            .fill(vec![
                stack(
                    "event applet-list-panel",
                    vec![
                        line(
                            "event-head",
                            vec![
                                plain(context.translated(scope, "applets.installed")),
                                paragraph(
                                    "badge",
                                    scope.bond(move || installed_count.get().to_string()),
                                ),
                                Box::new(
                                    sapid::button()
                                        .unstyled()
                                        .class("primary applet-install-button")
                                        .label({
                                            let context = context.clone();
                                            scope.bond(move || {
                                                context.tr(if open.get() {
                                                    "applets.close_install"
                                                } else {
                                                    "applets.open_install"
                                                })
                                            })
                                        })
                                        .on_press(move || open.revise(|v| *v = !*v)),
                                ),
                            ],
                        ),
                        form,
                        reactive(state.install_status, move |_, feedback| {
                            applet_install_feedback(feedback.as_ref())
                        }),
                        services,
                    ],
                ),
                inventory,
                audit,
                trace,
            ]),
    )
}
