use super::*;

pub(super) fn build_formal_applet_install_events(
    package: &AppletPackage,
    registration_epoch_evidence: &AppletRegistrationEpochEvidence,
    expected_commit_id: Option<arkret_sdk::StreamCommitId>,
    effective_scope: &ScopeRef,
    approved_actions: &[String],
    actor_id: &str,
    target_station_id: &arkret_sdk::DidCoreId,
    issuer_authority_basis: &crate::operation::ak_ops::IssuerRealmAuthorityBasis,
    created_at: arkret_canonical::Timestamp,
) -> anyhow::Result<(
    crate::operation::LocalOperation,
    Vec<crate::operation::LocalOperation>,
)> {
    let actor = crate::mls_api_helpers::principal_core_id(actor_id)
        .map_err(|error| anyhow::anyhow!("invalid install actor DID: {error}"))?;
    package.validate_with_epoch_evidence(registration_epoch_evidence)?;
    let registration_payload: arkret_sdk::AppletRegistrationPayload =
        package.to_registration(registration_epoch_evidence, expected_commit_id)?;
    let registration = operation_builder_for_scope::<arkret_sdk::event_spec::AppletRegistration>(
        &ScopeRef::Realm {
            realm_id: effective_scope.require_realm_id()?.clone(),
        },
        actor_id,
        registration_payload,
    )
    .created_at(created_at)
    .build_sdk_event("inkson")?;

    let requested = package
        .requested_scopes
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let actions = approved_actions
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if actions.is_empty() || !actions.iter().all(|action| requested.contains(action)) {
        anyhow::bail!("approved Applet actions must be a non-empty subset of requested_scopes");
    }
    let constraint = arkret_sdk::GrantConstraint::applet_authority(
        package.applet_id.clone(),
        arkret_sdk::ActorId::service(package.service_id.clone()),
        package.registration_epoch.clone(),
    );
    let resource = applet_install_resource(effective_scope)?;
    let realm_id = match effective_scope {
        ScopeRef::Realm { realm_id } => realm_id.clone(),
        _ => unreachable!("validated Applet effective scope"),
    };
    let mut grant_events = Vec::with_capacity(actions.len());
    for action in actions {
        let grant = arkret_sdk::CapabilityGrantCreateBody {
            schema: arkret_wire::SchemaId::CAPABILITY_V1.to_owned(),
            realm_id: Some(realm_id.clone()),
            issuer_id: arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                actor.clone(),
                target_station_id.clone(),
            )),
            subject: arkret_sdk::CapabilitySubject::Actor(arkret_sdk::ActorId::service(
                package.service_id.clone(),
            )),
            actions: vec![action.to_owned()],
            resources: vec![resource.clone()],
            constraints: vec![constraint.clone()].into(),
            // The installing owner issues these under the Realm authority
            // root, which is what `issuer_authority_refs` now records.
            issuer_authority_refs: vec![arkret_sdk::IssuerAuthorityRef::RealmRoot {
                realm_id: realm_id.clone(),
                authority_event_ref: issuer_authority_basis.authority_event_ref.clone(),
                authority_generation: issuer_authority_basis.authority_generation,
            }],
            issued_at: created_at,
        };
        let payload = arkret_sdk::CapabilityGrantPayload { grant };
        grant_events.push(
            operation_builder_for_scope::<arkret_sdk::event_spec::CapabilityGrant>(
                &ScopeRef::Realm {
                    realm_id: realm_id.clone(),
                },
                actor_id,
                payload,
            )
            .created_at(created_at)
            .build_sdk_event("inkson")?,
        );
    }
    Ok((registration, grant_events))
}

pub(super) fn observed_applet_event(payload: &Value) -> &Value {
    payload.get("event").unwrap_or(payload)
}

pub(super) fn observed_applet_body(payload: &Value) -> Option<&Value> {
    let event = observed_applet_event(payload);
    event.get("payload").or_else(|| event.get("body"))
}

/// Render the namespace keys from the canonical registration payload. The
/// retired short form carried one `namespace` string; full registrations use
/// the closed `namespaces` object.
pub(super) fn registration_namespace_label(body: Option<&Value>) -> String {
    body.and_then(|value| value.get("namespaces"))
        .and_then(Value::as_object)
        .map(|namespaces| namespaces.keys().cloned().collect::<Vec<_>>().join(", "))
        .filter(|label| !label.is_empty())
        .unwrap_or_else(|| "—".to_owned())
}

pub fn classify_manifest_input(raw: &str) -> ManifestInputKind {
    let t = raw.trim();
    if t.is_empty() {
        return ManifestInputKind::Invalid;
    }
    if t.starts_with("http://") || t.starts_with("https://") {
        return ManifestInputKind::Url(t.to_owned());
    }
    if t.starts_with('{') && serde_json::from_str::<Value>(t).is_ok() {
        return ManifestInputKind::Json(t.to_owned());
    }
    ManifestInputKind::Invalid
}

/// Translate only the count label, keeping the observed registration count intact.
pub(super) fn applet_registered_count(count: usize) -> String {
    crate::i18n::tr_args("applets.registered_count", &[("count", count.to_string())])
}

/// Substitute one presentation value once; raw identifiers are never dictionary keys.
pub(super) fn applet_value_label(key: &'static str, value: &str) -> String {
    crate::i18n::tr_args(key, &[("value", value.to_owned())])
}

pub(super) fn parse_retry_after_secs(text: &str) -> u64 {
    let lower = text.to_ascii_lowercase();
    for marker in [
        "retry_after=",
        "retry-after:",
        "retry_after:",
        "retry after ",
    ] {
        if let Some(pos) = lower.find(marker) {
            let digits: String = lower[pos + marker.len()..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(secs) = digits.parse::<u64>()
                && secs > 0
            {
                return secs;
            }
        }
    }
    5
}

pub(super) fn classify_preview_error_priority(error_text: &str) -> PreviewErrorPriority {
    let lower = error_text.to_ascii_lowercase();
    if lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("permission_denied")
        || lower.contains("revoked")
        || lower.contains("401")
        || lower.contains("403")
    {
        PreviewErrorPriority::AuthOrPermission
    } else if lower.contains("rate_limited")
        || lower.contains("too_many_requests")
        || lower.contains("429")
    {
        PreviewErrorPriority::RateLimited {
            retry_after_secs: parse_retry_after_secs(error_text),
        }
    } else if lower.contains("cas_conflict")
        || lower.contains("conflict")
        || lower.contains("precondition")
        || lower.contains("409")
    {
        PreviewErrorPriority::Conflict
    } else if lower.contains("schema_violation")
        || lower.contains("invalid")
        || lower.contains("400")
    {
        PreviewErrorPriority::Validation
    } else {
        PreviewErrorPriority::Other
    }
}

pub(super) fn applet_install_feedback(status: Option<&AppletInstallFeedback>) -> View {
    match status {
        Some(status) if !status.render().is_empty() => {
            paragraph("muted applet-install-status", status.render())
        }
        Some(_) => empty(),
        None => empty(),
    }
}
