use super::*;

pub(super) fn applet_inventory_surface(st: AppletPage, selected_realm_id: String) -> View {
    let state_store = st.context.state_store.clone();
    let raw_ops = state_store.read(|store| store.load()).raw_operations;
    let registrations: Vec<_> = raw_ops
        .iter()
        .filter(|r| {
            r.realm_id.as_deref()
                == Some(crate::operation::trim_realm_id(&selected_realm_id).as_str())
        })
        .filter_map(|r| {
            let is_registration = observed_applet_event(&r.payload)
                .get("kind")
                .and_then(Value::as_str)
                .map(|k| k == event_kind_str::APPLET_REGISTRATION)
                .unwrap_or(false);
            if !is_registration {
                return None;
            }
            let service_id = observed_applet_body(&r.payload)
                .and_then(|body| body.get("service_id"))
                .and_then(Value::as_str)
                .and_then(|value| DidCoreId::new(value.to_owned()).ok())?;
            Some((r.clone(), service_id.into_string()))
        })
        .collect();
    let bridge_errors: Vec<_> = raw_ops
        .iter()
        .filter(|r| {
            r.realm_id.as_deref()
                == Some(crate::operation::trim_realm_id(&selected_realm_id).as_str())
        })
        .filter(|r| {
            observed_applet_event(&r.payload)
                .get("kind")
                .and_then(Value::as_str)
                .map(|k| k == event_kind_str::APPLET_BRIDGE_ERROR)
                .unwrap_or(false)
        })
        .cloned()
        .collect();

    {
        let registry = stack(
            "event",
            vec![
                line(
                    "event-head",
                    vec![
                        plain(tr("applets.registry")),
                        paragraph("badge", applet_registered_count(registrations.len())),
                    ],
                ),
                paragraph("muted", tr("applets.registry_help")),
                if registrations.is_empty() {
                    paragraph("muted applet-registry-empty", tr("applets.registry_empty"))
                } else {
                    stack(
                        "applet-registration-list",
                        registrations
                            .into_iter()
                            .map(|(record, service)| {
                                let namespace = registration_namespace_label(observed_applet_body(
                                    &record.payload,
                                ));
                                stack(
                                    "event applet-registration-row",
                                    vec![
                                        line(
                                            "event-head",
                                            vec![
                                                paragraph("mono", short_protocol_id(&service)),
                                                paragraph("badge", namespace),
                                            ],
                                        ),
                                        paragraph(
                                            "muted",
                                            applet_value_label(
                                                "applets.operation_id",
                                                &short_protocol_id(&record.operation_id),
                                            ),
                                        ),
                                    ],
                                )
                            })
                            .collect(),
                    )
                },
            ],
        );
        let errors = stack(
            "event applet-bridge-errors",
            vec![
                line(
                    "event-head",
                    vec![
                        plain(tr("applets.bridge_errors")),
                        paragraph("badge red", bridge_errors.len().to_string()),
                    ],
                ),
                if bridge_errors.is_empty() {
                    paragraph("muted", tr("applets.bridge_errors_empty"))
                } else {
                    stack(
                        "applet-error-list",
                        bridge_errors
                            .into_iter()
                            .map(|record| {
                                let body = observed_applet_body(&record.payload);
                                stack(
                                    "event applet-bridge-error-row",
                                    vec![
                                        line(
                                            "event-head",
                                            vec![
                                                paragraph(
                                                    "mono",
                                                    body.and_then(|b| b.get("error_code"))
                                                        .and_then(Value::as_str)
                                                        .unwrap_or("?")
                                                        .to_owned(),
                                                ),
                                                paragraph(
                                                    "mono",
                                                    short_protocol_id(
                                                        body.and_then(|b| {
                                                            b.get("failed_transaction_ref")
                                                        })
                                                        .and_then(Value::as_str)
                                                        .unwrap_or("?"),
                                                    ),
                                                ),
                                            ],
                                        ),
                                        paragraph(
                                            "muted",
                                            body.and_then(|b| b.get("message"))
                                                .and_then(Value::as_str)
                                                .unwrap_or_default()
                                                .to_owned(),
                                        ),
                                    ],
                                )
                            })
                            .collect(),
                    )
                },
            ],
        );
        Box::new(glory::ui::group().fill(vec![registry, errors]))
    }
}

pub(super) fn applet_service_ids(
    context: &InksonContext,
    selected_realm_id: &str,
) -> BTreeSet<(String, String)> {
    let state_store = context.state_store.clone();
    let raw_ops = state_store.read(|store| store.load()).raw_operations;
    // Observed registrations identify Services, not active installation scopes.
    // Revisions remain visible in the history panel; each Service has one action row.
    let mut applet_rows: BTreeSet<_> = raw_ops
        .iter()
        .filter_map(|r| {
            if r.realm_id.as_deref()
                != Some(crate::operation::trim_realm_id(selected_realm_id).as_str())
                || observed_applet_event(&r.payload)
                    .get("kind")
                    .and_then(Value::as_str)
                    != Some(event_kind_str::APPLET_REGISTRATION)
            {
                return None;
            }
            let service_id = observed_applet_body(&r.payload)?
                .get("service_id")?
                .as_str()?;
            let service_id = DidCoreId::new(service_id.to_owned()).ok()?.into_string();
            let body = observed_applet_body(&r.payload)?;
            let applet_id = arkret_sdk::AppletId::new(body.get("applet_id")?.as_str()?).ok()?;
            let scope: ScopeRef =
                serde_json::from_value(observed_applet_event(&r.payload).get("scope_ref")?.clone())
                    .ok()?;
            if !matches!(scope, ScopeRef::Realm { .. })
                || scope.realm_id()?.as_str() != crate::operation::trim_realm_id(selected_realm_id)
            {
                return None;
            }
            Some((applet_id.to_string(), service_id.clone()))
        })
        .collect();

    if let Some(entries) = state_store.read(|store| {
        store.realm_current_view_entries(&crate::operation::trim_realm_id(selected_realm_id))
    }) {
        for entry in entries {
            let arkret_wire::CurrentState::Value {
                selector, value, ..
            } = entry;
            if let arkret_wire::CurrentSelector::AppletRegistration {
                applet_id,
                service_id,
            } = selector
                && let Ok(registration) =
                    serde_json::from_value::<arkret_sdk::AppletRegistrationPayload>(value)
                && registration.applet_id == applet_id
                && registration.service_id == service_id
            {
                applet_rows.insert((applet_id.to_string(), service_id.to_string()));
            }
        }
    }

    applet_rows
}

pub(super) fn active_grant_counts(
    context: &InksonContext,
    realm: &str,
) -> std::collections::BTreeMap<(String, String), usize> {
    let mut counts = std::collections::BTreeMap::new();
    let Ok(scope) = applet_effective_scope(realm) else {
        return counts;
    };
    let Some(entries) = context.state_store.read(|store| {
        store
            .current_product_view_ready(realm)
            .then(|| store.realm_current_view_entries(realm))
            .flatten()
    }) else {
        return counts;
    };
    let mut epochs = std::collections::BTreeMap::new();
    for entry in &entries {
        let arkret_wire::CurrentState::Value {
            selector:
                arkret_wire::CurrentSelector::AppletRegistration {
                    applet_id,
                    service_id,
                },
            value,
            ..
        } = entry
        else {
            continue;
        };
        let Ok(reg) =
            serde_json::from_value::<arkret_sdk::AppletRegistrationPayload>(value.clone())
        else {
            continue;
        };
        if reg.applet_id == *applet_id && reg.service_id == *service_id {
            let key = (applet_id.to_string(), service_id.to_string());
            counts.insert(key.clone(), 0);
            epochs.insert(key, reg.registration_epoch);
        }
    }
    for entry in entries {
        let arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::CapabilityGrant { grant_id },
            value,
            ..
        } = entry
        else {
            continue;
        };
        let Ok(grant) = serde_json::from_value::<arkret_sdk::CapabilityGrant>(value) else {
            continue;
        };
        let arkret_sdk::CapabilitySubject::Actor(
            actor @ arkret_sdk::ActorId::Service { service_id },
        ) = &grant.subject
        else {
            continue;
        };
        if grant.id != grant_id
            || grant.validate_authority_shape().is_err()
            || grant.status
                != arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Active
            || grant.realm_id.as_ref() != scope.realm_id()
            || !grant.resources.iter().any(|r| r.is_exact_scope(&scope))
        {
            continue;
        }
        for constraint in &grant.constraints {
            let Some(applet) = &constraint.applet_id else {
                continue;
            };
            let key = (applet.to_string(), service_id.to_string());
            if let Some(epoch) = epochs.get(&key)
                && constraint.executed_by.as_ref() == Some(actor)
                && constraint.registration_epoch.as_ref() == Some(epoch)
            {
                if let Some(count) = counts.get_mut(&key) {
                    *count += 1;
                }
                break;
            }
        }
    }
    counts
}

pub(super) fn applet_services_surface(
    scope: &Scope,
    state: AppletPage,
    installed_count: Cage<usize>,
) -> View {
    let context = state.context.clone();
    let page_realm = state.realm.clone();
    let counts = scope.bond({
        let context = context.clone();
        move || {
            let _ = context.state_revision.get();
            active_grant_counts(&context, &page_realm)
        }
    });
    let row_realm = state.realm.clone();
    let rows = scope.bond(move || {
        let _ = context.state_revision.get();
        let _ = context.locale.get();
        let realm = row_realm.clone();
        let Some(account) = context.active_account.get() else {
            return Vec::new();
        };
        applet_service_ids(&context, &realm)
            .into_iter()
            .map(|(applet, service)| {
                (
                    account.authority.principal_id.to_string(),
                    account.authority.station_id.to_string(),
                    realm.clone(),
                    applet,
                    service,
                )
            })
            .collect::<Vec<_>>()
    });
    scope.effect(move || {
        let count = rows.get().len();
        if installed_count.get_untracked() != count {
            installed_count.revise(|value| *value = count);
        }
    });
    let empty_state = reactive(
        scope.bond(move || rows.get().is_empty()),
        move |_, is_empty| {
            if is_empty {
                paragraph("muted applet-empty", tr("applets.installed_empty"))
            } else {
                empty()
            }
        },
    );
    let services: View = Box::new(
        glory::ui::each(rows)
            .key(|row: &(String, String, String, String, String)| row.clone())
            .seed(move |(_, _, realm, applet, service)| {
                let state = state.clone();
                glory::ui::widget(move |scope| {
                    use glory::ui::Widget;
                    let applet = applet.clone();
                    let service = service.clone();
                    let mut row = {
                        let trace = state.trace_open_for;
                        let aid = applet.clone();
                        let sid = service.clone();
                        let revoke = state.clone();
                        let mode = scope.cage("runtime".to_owned());
                        let status_key = (applet.clone(), service.clone());
                        let status_context = state.context.clone();
                        let a = applet.clone();
                        let s = service.clone();
                        stack(
                            "event applet-row",
                            vec![
                                line(
                                    "event-head",
                                    vec![
                                        paragraph("mono", short_protocol_id(&service)),
                                        paragraph("mono muted", short_protocol_id(&applet)),
                                        paragraph(
                                            "badge",
                                            scope.bond(move || {
                                                let _ = status_context.locale.get();
                                                match counts
                                                    .with(|rows| rows.get(&status_key).copied())
                                                {
                                                    None => tr("applets.grant_unknown"),
                                                    Some(0) => tr("applets.no_grants"),
                                                    Some(n) => format!(
                                                        "{} · {n}",
                                                        tr("applets.active_grants")
                                                    ),
                                                }
                                            }),
                                        ),
                                    ],
                                ),
                                configuration::page(
                                    scope,
                                    state.context.clone(),
                                    realm.clone(),
                                    applet,
                                    service,
                                ),
                                line(
                                    "actions",
                                    vec![
                                        action(
                                            scope,
                                            state.context.clone(),
                                            "applet-accountability-trace-button",
                                            "applets.trace_events",
                                            "secondary",
                                            true,
                                            move || {
                                                trace.revise(|v| {
                                                    *v = Some((aid.clone(), sid.clone()))
                                                })
                                            },
                                        ),
                                        choice(
                                            scope,
                                            state.context.clone(),
                                            "applet-revoke-mode",
                                            "applets.revoke_mode",
                                            mode,
                                            [
                                                ("runtime", "applets.runtime_only"),
                                                ("widget", "applets.widget_only"),
                                                ("all", "applets.revoke_all"),
                                            ]
                                            .into_iter()
                                            .map(|(v, k)| (v.into(), tr(k)))
                                            .collect(),
                                            true,
                                            move |next| mode.revise(|value| *value = next),
                                        ),
                                        action(
                                            scope,
                                            state.context.clone(),
                                            "applet-uninstall-button",
                                            "applets.prepare",
                                            "destructive",
                                            true,
                                            move || {
                                                revoke.clone().revoke(
                                                    a.clone(),
                                                    s.clone(),
                                                    match mode.get().as_str() {
                                                        "all" => AppletRevokeMode::RevokeAll,
                                                        "widget" => {
                                                            AppletRevokeMode::RevokeWidgetOnly
                                                        }
                                                        _ => AppletRevokeMode::RevokeRuntimeOnly,
                                                    },
                                                )
                                            },
                                        ),
                                    ],
                                ),
                            ],
                        )
                    };
                    row.build(scope)
                })
            }),
    );
    stack("applet-service-list", vec![empty_state, services])
}
