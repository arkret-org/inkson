//! Exact installation receipts, recoverable requests and verified disclosure.
use std::collections::BTreeMap;

use anyhow::Context as _;
use arkret_models_integration::{AppletRevokeEffectRef, AppletRevokeStep};
use arkret_sdk::exact_current_state::*;
use arkret_sdk::{AccountId, CommittedEventView, EventId, GrantId};

use super::*;
use crate::outbound_store::applet_audit::{AuditAttempt, AuditRecord};
use crate::outbound_store::{InksonOutboundStore, OutboundLane};

pub(super) fn changed(context: &InksonContext) {
    context
        .state_revision
        .revise(|revision| *revision = revision.wrapping_add(1));
}

pub(super) async fn freeze(candidate: AuditRecord) -> anyhow::Result<AuditRecord> {
    let store = InksonOutboundStore::open(&candidate.authority, OutboundLane::Standard)?;
    Ok(store.freeze_applet_audit(candidate).await?)
}

pub(super) async fn submit(
    base: &str,
    token: String,
    mut record: AuditRecord,
) -> Result<AuditRecord, crate::transport::auth::ApiCallError> {
    with_event_submitter(base, token, |submitter| async move {
        anyhow::ensure!(
            submitter.authority()? == &record.authority,
            "Applet attempt belongs to another active Account"
        );
        match &mut record.attempt {
            AuditAttempt::Observed { .. } => anyhow::bail!("observed selectors are read-only"),
            AuditAttempt::Install { request, outcome } => {
                *outcome = Some(
                    submitter
                        .http()
                        .applet_install(
                            request.plan_digest.as_str(),
                            &submitter.verify_publication(request.as_ref().clone())?,
                        )
                        .await?,
                );
            }
            AuditAttempt::Revoke {
                idempotency_key,
                request,
                outcome,
                ..
            } => {
                *outcome = Some(
                    submitter
                        .http()
                        .applet_revoke(
                            &record.applet_id,
                            idempotency_key,
                            &submitter.verify_publication(request.as_ref().clone())?,
                        )
                        .await?,
                );
            }
        }
        let store = InksonOutboundStore::open(&record.authority, OutboundLane::Standard)?;
        Ok(store.retain_applet_audit(record).await?)
    })
    .await
}

#[derive(Clone)]
struct AuditLine {
    label: &'static str,
    value: String,
}
fn row(label: &'static str, value: impl Into<String>) -> AuditLine {
    AuditLine {
        label,
        value: value.into(),
    }
}
fn text<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

fn effect_target(request: &AppletRevokeRequestBody, id: &EventId) -> String {
    request
        .capability_revoke_events
        .iter()
        .chain(&request.membership_state_events)
        .find(|submission| &submission.event.event_id == id)
        .and_then(|submission| {
            submission
                .event
                .payload
                .get("grant_id")
                .or_else(|| submission.event.payload.get("member_actor_id"))
        })
        .map(text)
        .unwrap_or_else(|| tr("applets.audit.unknown"))
}

fn receipt_lines(record: &AuditRecord) -> Vec<AuditLine> {
    let mut rows = vec![
        row("applets.audit.applet", record.applet_id.to_string()),
        row("applets.audit.service", record.service_id.to_string()),
        row("applets.audit.scope", text(&record.effective_scope)),
        row("applets.audit.attempt", record.key()),
    ];
    match &record.attempt {
        AuditAttempt::Observed { .. } => {
            rows.push(row("applets.audit.receipt", tr("applets.audit.observed")))
        }
        AuditAttempt::Install { request, outcome } => {
            rows.push(row(
                "applets.audit.requested",
                text(&request.applet_package.requested_scopes),
            ));
            rows.push(row(
                "applets.audit.approved",
                request
                    .authoring_request_basis
                    .approval_request
                    .approve_actions
                    .join(", "),
            ));
            if let Some(outcome) = outcome {
                rows.push(row(
                    "applets.audit.receipt",
                    text(&outcome.effective_status),
                ));
                rows.push(row("applets.audit.install_id", &outcome.install_id));
                rows.push(row(
                    "applets.audit.registration",
                    outcome.registration_event_ref.to_string(),
                ));
                rows.push(row(
                    "applets.audit.epoch",
                    outcome.registration_epoch.to_string(),
                ));
                for id in &outcome.capability_grant_refs {
                    rows.push(row("applets.audit.accepted_grant", id.to_string()));
                }
                for event in &request.authoring_request_basis.capability_grant_events {
                    if !outcome
                        .capability_grant_refs
                        .contains(&GrantId::from_event_id(&event.event_id))
                    {
                        rows.push(row(
                            "applets.audit.not_accepted",
                            GrantId::from_event_id(&event.event_id).to_string(),
                        ));
                    }
                }
                for rejection in &outcome.rejections {
                    rows.push(row(
                        "applets.audit.rejection",
                        format!(
                            "{} · {}",
                            rejection.requested_scope.as_deref().unwrap_or("—"),
                            rejection.reason_code.as_str()
                        ),
                    ));
                }
                rows.push(row(
                    "applets.audit.widget",
                    outcome
                        .widget_policy_ref
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| tr("applets.audit.no_policy")),
                ));
            } else {
                rows.push(row(
                    "applets.audit.receipt",
                    tr("applets.audit.unconfirmed"),
                ));
            }
        }
        AuditAttempt::Revoke {
            plan,
            request,
            outcome,
            ..
        } => {
            rows.push(row(
                "applets.audit.epoch",
                plan.registration_epoch.to_string(),
            ));
            rows.push(row("applets.audit.mode", text(&plan.revoke_mode)));
            for intent in &plan.capability_revocations {
                rows.push(row(
                    "applets.audit.planned_revoke",
                    format!(
                        "{} · {} · {}",
                        intent.grant_id,
                        intent.expected_commit_id,
                        intent.reason_code.as_str()
                    ),
                ));
            }
            for intent in &plan.membership_removals {
                rows.push(row(
                    "applets.audit.affected_actor",
                    intent.member_id.to_string(),
                ));
            }
            for reference in &plan.widget_token_refs {
                rows.push(row("applets.audit.widget_ref", reference));
            }
            if let Some(outcome) = outcome {
                rows.push(row("applets.audit.receipt", text(&outcome.status)));
                rows.push(row(
                    "applets.audit.operation",
                    outcome.operation_id.to_string(),
                ));
                for step in &outcome.steps {
                    let value = match step {
                        AppletRevokeStep::SubmittedEvent(step) => format!(
                            "{} · {} · {} · {} · {}",
                            text(&step.effect_kind),
                            effect_target(request, &step.submitted_event_id),
                            step.submitted_event_id,
                            text(&step.status),
                            step.reason_code
                                .as_ref()
                                .map(|reason| reason.as_str().to_owned())
                                .unwrap_or_default()
                        ),
                        AppletRevokeStep::CommittedEvent(step) => format!(
                            "{} · {} · {} · {}",
                            text(&step.effect_kind),
                            effect_target(request, &step.committed_event_ref.event_id),
                            text(&step.committed_event_ref),
                            text(&step.status)
                        ),
                        AppletRevokeStep::LocalEffect(step) => format!(
                            "{} · {} · {} · {}",
                            step.effect_ref.as_str(),
                            text(&step.effect_kind),
                            text(&step.status),
                            step.reason_code
                                .as_ref()
                                .map(|reason| reason.as_str().to_owned())
                                .unwrap_or_default()
                        ),
                    };
                    rows.push(row("applets.audit.step", value));
                }
                for rejection in &outcome.rejections {
                    rows.push(row(
                        "applets.audit.rejection",
                        format!(
                            "{} · {}",
                            rejection.requested_scope.as_deref().unwrap_or("—"),
                            rejection.reason_code.as_str()
                        ),
                    ));
                }
            } else {
                rows.push(row(
                    "applets.audit.receipt",
                    tr("applets.audit.review_revoke"),
                ));
            }
        }
    }
    rows
}

async fn original(
    client: &arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    record: &AuditRecord,
    id: &EventId,
) -> anyhow::Result<arkret_sdk::CommittedEventFullView> {
    let result = client.committed_event_get(id).await?;
    let CommittedEventView::Full(full) = result.into_value()? else {
        anyhow::bail!("original Event is not disclosed");
    };
    full.validate_shape()?;
    anyhow::ensure!(
        full.event.event_id == *id && full.event.scope_ref == record.effective_scope,
        "original Event belongs to another installation Realm"
    );
    let suite = full.event.event_id.event_digest().digest_suite()?;
    full.event
        .verify_event_id_matches_content_with_digest_suite(suite)?;
    full.commit.validate_content_address()?;
    Ok(full)
}

fn material_nonce() -> anyhow::Result<String> {
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce).map_err(|error| anyhow::anyhow!("audit nonce: {error}"))?;
    Ok(arkret_sdk::base64url_encode(nonce))
}

async fn actor_lines(
    http: &arkret_sdk::http_client::Client,
    client: &arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    record: &AuditRecord,
    actor: &arkret_sdk::ActorId,
    authority: &arkret_identity::VerifiedRealmAuthority,
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    keys: &arkret_identity::RealmAuthorityKeyMap,
) -> anyhow::Result<Option<(Vec<AuditLine>, arkret_sdk::CommitStreamHead)>> {
    use arkret_models_integration::{
        RealmActorMaterial, RealmActorMaterialCurrentEntry, RealmActorMaterialRequestBody,
    };
    use arkret_wire::{CurrentSelector, CurrentState, RealmActorStatusGate};
    let requester = arkret_sdk::ActorId::account(record.authority.clone());
    let selectors = vec![
        CurrentSelector::RealmActorIdentity {
            actor_id: actor.clone(),
        },
        CurrentSelector::RealmActorManager {
            actor_id: actor.clone(),
        },
        CurrentSelector::RealmActorStatus {
            actor_id: actor.clone(),
            gate: RealmActorStatusGate::Owner,
        },
        CurrentSelector::RealmActorStatus {
            actor_id: actor.clone(),
            gate: RealmActorStatusGate::Governance,
        },
    ];
    let request = RealmActorMaterialRequestBody::Current {
        actor_id: actor.clone(),
        request_nonce: material_nonce()?,
        selectors: selectors.clone(),
    };
    let material = http
        .realm_actor_material(&request, &requester, authority, resolution, keys)
        .await
        .context("audit private current")?
        .into_material();
    let head = material
        .control_stream_head
        .context("audit private control head")?;
    let RealmActorMaterial::Current { entries, .. } = material.material else {
        anyhow::bail!("audit private current omitted")
    };
    let current = entries
        .into_iter()
        .map(|entry| match entry {
            RealmActorMaterialCurrentEntry::Present {
                current_state,
                source_ref,
            } => Ok((current_state, source_ref)),
            _ => anyhow::bail!("audit private selector is unavailable"),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    anyhow::ensure!(
        current.len() == selectors.len(),
        "audit private selector set differs"
    );
    let CurrentState::Value {
        value: identity,
        revision: identity_revision,
        ..
    } = &current[0].0;
    if identity.get("applet_id").and_then(Value::as_str) != Some(record.applet_id.as_str()) {
        return Ok(None);
    }
    let role = identity
        .get("actor_role")
        .and_then(Value::as_str)
        .filter(|role| matches!(*role, "bot" | "ghost"))
        .context("audit actor role unavailable")?;
    let CurrentState::Value {
        value,
        revision: manager_revision,
        ..
    } = &current[1].0;
    let manager: arkret_models_integration::RealmActorManagerValue =
        serde_json::from_value(value.clone())?;
    if manager.service_id != record.service_id {
        return Ok(None);
    }
    let registration = original(client, record, &manager.registration_ref).await?;
    anyhow::ensure!(
        registration.event.kind == arkret_sdk::EventKind::AppletRegistration,
        "audit manager registration kind differs"
    );
    let payload: arkret_sdk::AppletRegistrationPayload =
        serde_json::from_value(serde_json::to_value(&registration.event.payload)?)?;
    anyhow::ensure!(
        payload.applet_id == record.applet_id && payload.service_id == record.service_id,
        "audit manager registration coordinates differ"
    );
    let mut rows = vec![
        row(
            "applets.audit.manager",
            format!(
                "{} · {} · {} · {} · {}",
                actor,
                manager.service_id,
                manager.registration_ref,
                manager_revision.commit_id,
                head.commit_id
            ),
        ),
        row(
            "applets.audit.actor_registration",
            format!("{} · {} · {}", actor, role, identity_revision.commit_id),
        ),
    ];
    let mut originals = BTreeMap::new();
    for (_, source) in &current {
        originals.insert(text(source), source.clone());
    }
    for source in originals.into_values() {
        let request = RealmActorMaterialRequestBody::Event {
            actor_id: actor.clone(),
            request_nonce: material_nonce()?,
            target: source.clone(),
        };
        let original = http
            .realm_actor_material(&request, &requester, authority, resolution, keys)
            .await
            .context("audit private original")?
            .into_material();
        anyhow::ensure!(
            original.control_stream_head.as_ref() == Some(&head),
            "audit private original crossed a control cut"
        );
        let RealmActorMaterial::Event { event, commit, .. } = original.material else {
            anyhow::bail!("audit private original omitted")
        };
        for (state, reference) in &current {
            if reference == &source {
                let CurrentState::Value { selector, .. } = state;
                arkret_models_integration::validate_realm_actor_current_writer(selector, &event)?;
            }
        }
        rows.push(row(
            "applets.audit.original",
            format!(
                "{} · {} · {}",
                event.event_id, commit.commit_id, commit.stream_position
            ),
        ));
    }
    for (state, _) in current.iter().skip(2) {
        let CurrentState::Value {
            selector: CurrentSelector::RealmActorStatus { gate, .. },
            revision,
            value,
            ..
        } = state
        else {
            anyhow::bail!("audit status selector differs")
        };
        let status = value
            .as_str()
            .filter(|status| matches!(*status, "active" | "paused" | "retired"))
            .context("audit status unavailable")?;
        rows.push(row(
            "applets.audit.actor_gate",
            format!(
                "{} · {} · {} · {}",
                actor,
                text(gate),
                status,
                revision.commit_id
            ),
        ));
    }
    let confirmation = RealmActorMaterialRequestBody::Current {
        actor_id: actor.clone(),
        request_nonce: material_nonce()?,
        selectors,
    };
    let confirmation = http
        .realm_actor_material(&confirmation, &requester, authority, resolution, keys)
        .await
        .context("audit private confirmation")?
        .into_material();
    anyhow::ensure!(
        confirmation.control_stream_head.as_ref() == Some(&head),
        "audit private control cut changed"
    );
    Ok(Some((rows, head)))
}

async fn verified_lines(
    http: &arkret_sdk::http_client::Client,
    record: &AuditRecord,
) -> anyhow::Result<Vec<AuditLine>> {
    let client = crate::transport::own_station_results::client_for_http(http)
        .await
        .context("audit session binding")?;
    anyhow::ensure!(
        client.session()?.account_id() == &record.authority,
        "audit read belongs to another Account"
    );
    let realm = record.effective_scope.require_realm_id()?;
    let (before, authority, keys) =
        crate::transport::own_station_results::current_realm_authority_verified(http, realm)
            .await
            .context("audit authority basis")?;
    let snapshot = client
        .snapshot_head(&arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await
        .context("audit current snapshot")?;
    garth::own_station_results::consume_bound_snapshot(&snapshot, snapshot.request())?;
    let snapshot = snapshot.into_value()?;
    anyhow::ensure!(
        snapshot.governance_generation == before.current_assertion.current_generation
            && snapshot
                .visible_stream_heads
                .iter()
                .any(|head| head == &before.current_assertion.realm_stream_head),
        "audit snapshot crossed the current Realm cut"
    );
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_sdk::StreamRef::Realm {
            realm_id: realm.clone(),
        },
        selector: ExactCurrentStateSelector::AppletRegistration(
            AppletRegistrationExactCurrentSelector {
                kind: AppletRegistrationExactCurrentSelectorKind::AppletRegistration,
                applet_id: record.applet_id.clone(),
                service_id: record.service_id.clone(),
            },
        ),
    };
    let registration = client
        .exact_current_state(&request, before.current_assertion.current_generation)
        .await
        .context("audit registration current")?;
    let mut rows = vec![row(
        "applets.audit.read_cut",
        format!(
            "{} · {}",
            before.current_assertion.realm_stream_head.commit_id,
            before.current_assertion.current_generation
        ),
    )];
    match registration
        .into_value()
        .context("audit registration consumption")?
    {
        ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::AppletRegistration(current),
            effective_stream_head,
            ..
        } => {
            anyhow::ensure!(
                effective_stream_head == before.current_assertion.realm_stream_head,
                "registration read crossed the accepted current cut"
            );
            let payload: arkret_sdk::AppletRegistrationPayload = *current.value;
            rows.push(row(
                "applets.audit.current_registration",
                format!(
                    "{} · {}",
                    current.revision.commit_id, payload.registration_epoch
                ),
            ));
        }
        _ => rows.push(row(
            "applets.audit.current_registration",
            tr("applets.audit.unknown"),
        )),
    }
    let (registration_id, grants) = match &record.attempt {
        AuditAttempt::Observed { grant_ids, .. } => (None, grant_ids.clone()),
        AuditAttempt::Install { request, outcome } => (
            Some(
                request
                    .authoring_request_basis
                    .registration_event
                    .event_id
                    .clone(),
            ),
            outcome
                .as_ref()
                .map(|outcome| outcome.capability_grant_refs.clone())
                .unwrap_or_default(),
        ),
        AuditAttempt::Revoke { plan, .. } => (
            None,
            plan.capability_revocations
                .iter()
                .map(|intent| intent.grant_id.clone())
                .collect(),
        ),
    };
    if let Some(id) = registration_id {
        match original(&client, record, &id).await {
            Ok(full) if full.event.kind == arkret_sdk::EventKind::AppletRegistration => {
                let payload: arkret_sdk::AppletRegistrationPayload =
                    serde_json::from_value(serde_json::to_value(&full.event.payload)?)?;
                anyhow::ensure!(
                    payload.applet_id == record.applet_id
                        && payload.service_id == record.service_id,
                    "registration original coordinates differ"
                );
                rows.push(row(
                    "applets.audit.original",
                    format!(
                        "{} · {} · {}",
                        id, full.commit.commit_id, full.commit.stream_position
                    ),
                ));
            }
            _ => rows.push(row(
                "applets.audit.original",
                format!("{} · {}", id, tr("applets.audit.unknown")),
            )),
        }
    }
    for grant in grants {
        let id = EventId::from_token_bytes(grant.token_bytes())?;
        match original(&client, record, &id).await {
            Ok(full) if full.event.kind == arkret_sdk::EventKind::CapabilityGrant => {
                let payload: arkret_sdk::CapabilityGrantPayload =
                    serde_json::from_value(serde_json::to_value(&full.event.payload)?)?;
                rows.push(row(
                    "applets.audit.original_grant",
                    format!(
                        "{} · {} · {}",
                        grant, full.commit.commit_id, full.commit.stream_position
                    ),
                ));
                rows.push(row("applets.audit.subject", text(&payload.grant.subject)));
                rows.push(row(
                    "applets.audit.actions",
                    payload.grant.actions.join(", "),
                ));
                rows.push(row(
                    "applets.audit.resources",
                    text(&payload.grant.resources),
                ));
            }
            _ => rows.push(row(
                "applets.audit.original_grant",
                format!("{} · {}", grant, tr("applets.audit.unknown")),
            )),
        }
        let current = snapshot.current_state_entries.iter().find(|entry| matches!(entry,
            arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::CapabilityGrant { grant_id }, .. } if grant_id == &grant));
        if let Some(arkret_wire::CurrentState::Value {
            revision, value, ..
        }) = current
        {
            let current: arkret_sdk::CapabilityGrant = serde_json::from_value(value.clone())?;
            current.validate_authority_shape()?;
            anyhow::ensure!(
                current.id == grant
                    && current.realm_id.as_ref() == Some(realm)
                    && arkret_sdk::ScopeRef::Realm {
                        realm_id: realm.clone(),
                    } == record.effective_scope
                    && matches!(&current.subject, arkret_sdk::CapabilitySubject::Actor(actor) if actor == &arkret_sdk::ActorId::service(record.service_id.clone())),
                "audit grant current coordinates differ"
            );
            rows.push(row(
                "applets.audit.current_grant",
                format!(
                    "{} · {} · {}",
                    grant,
                    text(&current.status),
                    revision.commit_id
                ),
            ));
        } else {
            rows.push(row(
                "applets.audit.current_grant",
                format!("{} · {}", grant, tr("applets.audit.unknown")),
            ));
        }
    }
    if let AuditAttempt::Revoke {
        request,
        outcome: Some(outcome),
        ..
    } = &record.attempt
    {
        for reference in &outcome.revoked_refs {
            if let AppletRevokeEffectRef::CommittedEvent(reference) = reference {
                let result = original(&client, record, &reference.event_id).await;
                let proved = result.ok().is_some_and(|full| {
                    full.commit.commit_id == reference.commit_id
                        && full.commit.stream_ref == reference.stream_ref
                        && full.commit.stream_position == reference.stream_position
                        && request
                            .capability_revoke_events
                            .iter()
                            .chain(&request.membership_state_events)
                            .any(|submission| submission.event == full.event)
                });
                rows.push(row(
                    "applets.audit.original_revoke",
                    format!(
                        "{} · {}",
                        text(reference),
                        tr(if proved {
                            "applets.audit.disclosed"
                        } else {
                            "applets.audit.unknown"
                        })
                    ),
                ));
            }
        }
    }
    // Explicit audit grants are target locators, never local read permission.
    let mut candidates = BTreeMap::new();
    {
        for entry in &snapshot.current_state_entries {
            let arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::CapabilityGrant { .. },
                value,
                ..
            } = entry
            else {
                continue;
            };
            let Ok(grant) = serde_json::from_value::<arkret_sdk::CapabilityGrant>(value.clone())
            else {
                continue;
            };
            if !matches!(&grant.subject, arkret_sdk::CapabilitySubject::Actor(actor) if actor == &arkret_sdk::ActorId::account(record.authority.clone()))
                || !grant
                    .actions
                    .iter()
                    .any(|action| action == "ak.realm.actor.audit")
            {
                continue;
            }
            for resource in grant.resources {
                if let Some(actor) = resource.realm_actor_id().filter(|actor| {
                    actor
                        .as_realm_actor_id()
                        .is_some_and(|id| &id.realm_id == realm)
                }) {
                    candidates.insert(text(actor), actor.clone());
                }
            }
        }
    }
    let resolution: arkret_models_identity::AuthenticatedServiceResolution =
        serde_json::from_value(before.current_route_record.clone())?;
    let mut control_head = None;
    let mut managed = false;
    let mut unavailable = false;
    for actor in candidates.into_values() {
        match actor_lines(
            http,
            &client,
            record,
            &actor,
            &authority,
            &resolution,
            &keys,
        )
        .await
        {
            Ok(Some((lines, head))) => {
                anyhow::ensure!(
                    control_head
                        .as_ref()
                        .is_none_or(|expected| expected == &head),
                    "audit crossed a private control cut"
                );
                control_head = Some(head);
                managed = true;
                rows.extend(lines);
            }
            Ok(None) => {}
            Err(error) => {
                let stage = match error.to_string().as_str() {
                    "audit private current" => "current",
                    "audit private original" => "original",
                    "audit private confirmation" => "confirmation",
                    _ => "binding or control cut",
                };
                tracing::warn!(stage, "Applet private audit verification unavailable");
                unavailable = true;
            }
        }
    }
    if !managed || unavailable {
        rows.push(row("applets.audit.manager", tr("applets.audit.unknown")));
    }
    let after = crate::transport::own_station_results::current_realm_authority(http, realm)
        .await
        .context("audit final authority")?;
    anyhow::ensure!(
        before.current_assertion.current_generation == after.current_assertion.current_generation
            && before.current_assertion.current_service_id
                == after.current_assertion.current_service_id
            && before.current_assertion.realm_stream_head
                == after.current_assertion.realm_stream_head,
        "audit crossed a current cut; refresh again"
    );
    Ok(rows)
}

fn render_rows(rows: Vec<AuditLine>) -> View {
    stack(
        "applet-audit-details",
        rows.into_iter()
            .map(|row| {
                line(
                    "applet-audit-line",
                    vec![
                        paragraph("muted", tr(row.label)),
                        paragraph("mono", row.value),
                    ],
                )
            })
            .collect(),
    )
}

pub(super) fn page(scope: &Scope, context: Rc<InksonContext>, realm: String) -> View {
    let records = scope.cage(Vec::<AuditRecord>::new());
    let feedback = scope.cage(String::new());
    let verified = scope.cage(BTreeMap::<String, Vec<AuditLine>>::new());
    let busy = scope.cage(false);
    let active = context.active_account;
    let loaded_account = scope.cage(None::<AccountId>);
    let loaded_session = scope.cage(None::<u64>);
    let loaded_source = scope.cage(None::<String>);
    let loaded_denied = scope.cage(false);
    let read_epoch = scope.cage(0_u64);
    let load_epoch = scope.cage(0_u64);
    let owner = scope.downgrade();
    let page_owner = scope.downgrade();
    let load_context = context.clone();
    let load_realm = crate::operation::trim_realm_id(&realm);
    scope.effect(move || {
        let _ = load_context.state_revision.get();
        let session_generation = load_context.session_generation.get();
        let account = active.get().map(|account| account.authority);
        if loaded_account.get_untracked() != account || loaded_session.get_untracked() != Some(session_generation) {
            loaded_account.revise(|value| *value = account.clone());
            loaded_session.revise(|value| *value = Some(session_generation));
            loaded_source.revise(|value| *value = None);
            read_epoch.revise(|value| *value = value.wrapping_add(1));
            records.revise(|value| value.clear());
            verified.revise(|value| value.clear());
            busy.revise(|value| *value = false);
            feedback.revise(|value| value.clear());
        }
        let realm = load_realm.clone();
        let observed_pairs = applet_service_ids(&load_context, &realm);
        let denied = load_context.state_store.read(|store| store.account_scope_read_denied(&realm));
        if loaded_denied.get_untracked() != denied {
            loaded_denied.revise(|value| *value = denied);
            verified.revise(|value| value.clear());
            read_epoch.revise(|value| *value = value.wrapping_add(1));
        }
        let known_rows = load_context.state_store.read(|store| store.current_product_view()
            .filter(|view| view.realm_id == realm && view.complete_cut && !denied).map(|view| view.entries));
        let prior_observed = if known_rows.is_none() && !denied {
            records.get_untracked().into_iter().filter(|record| matches!(record.attempt, AuditAttempt::Observed { .. })).collect::<Vec<_>>()
        } else { Vec::new() };
        let observed_rows = known_rows.clone().unwrap_or_default();
        let authority = load_context.state_store.read(|store| store.realm_authority_basis(&realm))
            .map(|basis| (basis.current_service_id, basis.current_generation, basis.genesis_ref, basis.last_authority_change_ref));
        let mut source_rows = observed_rows.iter().map(text).collect::<Vec<_>>();
        source_rows.sort();
        let source = arkret_sdk::canonical::canonical_sha256(&(&account, session_generation, &realm, authority, source_rows)).ok();
        if known_rows.is_some() && (source.is_none() || loaded_source.get_untracked() != source) {
            loaded_source.revise(|value| *value = source);
            verified.revise(|value| value.clear());
            read_epoch.revise(|value| *value = value.wrapping_add(1));
        }
        load_epoch.revise(|value| *value = value.wrapping_add(1));
        let started_load = load_epoch.get_untracked();
        let session_context = load_context.clone();
        let owner = owner.clone();
        let _ = load_context.spawn(async move {
            let expected = account.clone();
            let result = async {
                let Some(account) = account else {
                    return Ok::<_, anyhow::Error>(Vec::new());
                };
                let store = InksonOutboundStore::open(&account, OutboundLane::Standard)?;
                let mut attempts = store.applet_audits(&account).await?.into_iter().filter(|record| record.effective_scope.realm_id().is_some_and(|id|id.as_str()==realm) && matches!(record.effective_scope, ScopeRef::Realm { .. })).collect::<Vec<_>>();
                for observed in prior_observed {
                    if !attempts.iter().any(|record| record.same_installation(&observed)) { attempts.push(observed); }
                }
                for (applet, service) in observed_pairs {
                    if denied { continue; }
                    if attempts.iter().any(|record| record.applet_id.as_str() == applet && record.service_id.as_str() == service) { continue; }
                    let applet: arkret_sdk::AppletId = applet.parse()?;
                    let service: DidCoreId = service.parse()?;
                    let scope = ScopeRef::realm(realm.parse()?);
                    let mut grants = Vec::new();
                    for entry in &observed_rows {
                        let arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::CapabilityGrant { grant_id }, value, .. } = entry else { continue; };
                        let Ok(grant) = serde_json::from_value::<arkret_sdk::CapabilityGrant>(value.clone()) else { continue; };
                        if matches!(&grant.subject, arkret_sdk::CapabilitySubject::Actor(actor) if actor == &arkret_sdk::ActorId::service(service.clone()))
                            && grant.constraints.iter().any(|constraint| constraint.applet_id.as_ref() == Some(&applet))
                            && grant.resources.iter().any(|resource| resource.is_exact_scope(&scope)) { grants.push(grant_id.clone()); }
                    }
                    grants.sort_by(|left, right| left.as_str().cmp(right.as_str()));
                    grants.dedup();
                    let key = arkret_sdk::canonical::canonical_sha256(&(&account, &applet, &service, &scope))?;
                    attempts.push(AuditRecord { authority: account.clone(), applet_id: applet, service_id: service, effective_scope: scope, attempt: AuditAttempt::Observed { key, grant_ids: grants } });
                }
                Ok(attempts)
            }
            .await;
            if owner.upgrade().is_none()
                || active.get().map(|account| account.authority) != expected
                || session_context.session_generation.get_untracked() != session_generation
                || load_epoch.get_untracked() != started_load
            {
                return;
            }
            match result {
                Ok(value) => {
                    if serde_json::to_value(records.get_untracked()).ok() != serde_json::to_value(&value).ok() {
                        verified.revise(|rows| rows.clear());
                        read_epoch.revise(|epoch| *epoch = epoch.wrapping_add(1));
                        records.revise(|records| *records = value);
                    }
                },
                Err(_) => feedback.revise(|value| *value = tr("applets.audit.unknown")),
            }
        });
    });
    let render_context = context.clone();
    let content = reactive(
        scope.bond(move || {
            let _ = context.locale.get();
            {
                let _ = active.get();
                (records.get(), verified.get(), busy.get())
            }
        }),
        move |scope, (records, verified_rows, is_busy)| {
            let mut children = vec![paragraph("muted", tr("applets.audit.receipt_notice"))];
            if records.is_empty() {
                children.push(paragraph("muted", tr("applets.audit.empty")));
            }
            for record in records.into_iter().rev().filter(|record| {
                active.get().map(|account| account.authority).as_ref() == Some(&record.authority)
            }) {
                let mut details = vec![render_rows(receipt_lines(&record))];
                details.push(render_rows(
                    verified_rows.get(record.key()).cloned().unwrap_or_else(|| {
                        vec![row("applets.audit.current", tr("applets.audit.unknown"))]
                    }),
                ));
                let read_context = render_context.clone();
                let read_record = record.clone();
                let row_owner = page_owner.clone();
                details.push(action(
                    scope,
                    render_context.clone(),
                    "applet-audit-refresh",
                    "applets.audit.refresh",
                    "secondary",
                    !is_busy,
                    move || {
                        let record = read_record.clone();
                        let expected = record.authority.clone();
                        if active.get().map(|account| account.authority).as_ref() != Some(&expected)
                        {
                            return;
                        }
                        let base = read_context.base_url.get_untracked();
                        let token = read_context.token.get();
                        let owner = row_owner.clone();
                        let source_context = read_context.clone();
                        let session_generation = read_context.session_generation.get_untracked();
                        busy.revise(|value| *value = true);
                        let _ = read_context.spawn(async move {
                            let key = record.key().to_owned();
                            let mut accepted = None;
                            for _ in 0..3 {
                                if owner.upgrade().is_none()
                                    || active.get().map(|account| account.authority).as_ref()
                                        != Some(&expected)
                                    || source_context.session_generation.get_untracked()
                                        != session_generation
                                {
                                    return;
                                }
                                let started_epoch = read_epoch.get_untracked();
                                let candidate = record.clone();
                                let result = with_authed_sdk_client(
                                    &base,
                                    token.clone(),
                                    |http| async move {
                                        let result = verified_lines(&http, &candidate).await;
                                        if let Err(error) = &result {
                                            let stage = match error.to_string().as_str() {
                                                "audit session binding" => "session binding",
                                                "audit authority basis" => "authority basis",
                                                "audit registration current" => {
                                                    "registration current"
                                                }
                                                "audit registration consumption" => {
                                                    "registration consumption"
                                                }
                                                "audit final authority" => "final authority",
                                                _ => "current material or cut",
                                            };
                                            tracing::warn!(
                                                stage,
                                                "Applet audit verification unavailable"
                                            );
                                        }
                                        result
                                    },
                                )
                                .await;
                                if owner.upgrade().is_none()
                                    || active.get().map(|account| account.authority).as_ref()
                                        != Some(&expected)
                                    || source_context.session_generation.get_untracked()
                                        != session_generation
                                {
                                    return;
                                }
                                if read_epoch.get_untracked() == started_epoch {
                                    accepted = result.ok();
                                    break;
                                }
                            }
                            verified.revise(|rows| {
                                rows.insert(
                                    key,
                                    accepted.unwrap_or_else(|| {
                                        vec![row(
                                            "applets.audit.current",
                                            tr("applets.audit.unknown"),
                                        )]
                                    }),
                                );
                            });
                            busy.revise(|value| *value = false);
                        });
                    },
                ));
                if record.pending() {
                    let write_context = render_context.clone();
                    let row_owner = page_owner.clone();
                    details.push(action(
                        scope,
                        render_context.clone(),
                        "applet-audit-resume",
                        "applets.audit.resume",
                        "destructive",
                        !is_busy,
                        move || {
                            let record = record.clone();
                            let expected = record.authority.clone();
                            if active.get().map(|account| account.authority).as_ref()
                                != Some(&expected)
                            {
                                return;
                            }
                            let base = write_context.base_url.get_untracked();
                            let token = write_context.token.get();
                            let owner = row_owner.clone();
                            let context = write_context.clone();
                            busy.revise(|value| *value = true);
                            let _ = write_context.spawn(async move {
                                let result = submit(&base, token, record).await;
                                changed(&context);
                                if owner.upgrade().is_none()
                                    || active.get().map(|account| account.authority).as_ref()
                                        != Some(&expected)
                                {
                                    return;
                                }
                                feedback.revise(|value| {
                                    *value = match result {
                                        Ok(record) => tr(if record.pending() {
                                            "applets.audit.remaining"
                                        } else {
                                            "applets.audit.received"
                                        }),
                                        Err(_) => tr("applets.audit.retryable"),
                                    }
                                });
                                busy.revise(|value| *value = false);
                                verified.revise(|rows| rows.clear());
                            });
                        },
                    ));
                }
                children.push(stack("applet-audit-record", details));
            }
            stack("applet-audit-records", children)
        },
    );
    stack(
        "applet-audit",
        vec![
            paragraph("settings-section-title", tr("applets.audit.title")),
            content,
            reactive(feedback, |_, value| paragraph("muted", value)),
        ],
    )
}
