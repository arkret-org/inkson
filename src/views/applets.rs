mod audit;
mod configuration;
use std::collections::BTreeSet;
use std::rc::Rc;

use arkret_models_applet::{
    AppletActorPolicy, AppletApprovalRequest, AppletGhostActorMode,
    AppletInstallAuthoringRequestBasis, AppletInstallIntent, AppletInstallPlan,
    AppletInstallPrepareRequestBody, AppletInstallPrepareResponseBody, AppletInstallRequestBody,
    AppletPackage, AppletRegistrationEpochEvidence, AppletRevokeRequestBody,
    InstallCapabilityGrantIntent,
};
use arkret_wire::{AppletRevokeMode, DidCoreId, ScopeRef, event_kind_str};
use glory::{Cage, Scope};
use serde_json::Value;

use crate::i18n::tr;
use crate::presentation::{InksonContext, View};
use crate::transport::auth::{with_authed_sdk_client, with_event_submitter};
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;

/// Local disclosure material only. The authenticated installer constructs
/// the unsigned intent from their own selections and fresh Realm evidence.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppletInstallMaterial {
    applet_package: AppletPackage,
    registration_epoch_evidence: AppletRegistrationEpochEvidence,
}

pub fn applet_install_material_from_manifest(
    kind: &ManifestInputKind,
) -> Option<(AppletPackage, AppletRegistrationEpochEvidence)> {
    let ManifestInputKind::Json(raw) = kind else {
        return None;
    };
    let material = serde_json::from_str::<AppletInstallMaterial>(raw).ok()?;
    Some((
        material.applet_package,
        material.registration_epoch_evidence,
    ))
}

fn install_material(
    input: &str,
    registration_event: &str,
) -> Option<(AppletPackage, AppletRegistrationEpochEvidence)> {
    if let Some(material) = applet_install_material_from_manifest(&classify_manifest_input(input)) {
        return Some(material);
    }
    let package: AppletPackage = serde_json::from_str(input).ok()?;
    let event: arkret_sdk::Event = serde_json::from_str(registration_event).ok()?;
    if event.kind != arkret_sdk::EventKind::AppletRegistration {
        return None;
    }
    let registration: arkret_sdk::AppletRegistrationPayload =
        serde_json::from_value(serde_json::to_value(event.payload).ok()?).ok()?;
    if registration.applet_id != package.applet_id
        || registration.service_id != package.service_id
        || registration.registration_epoch != package.registration_epoch
    {
        return None;
    }
    let evidence = registration.manifest.registration_epoch_evidence;
    package.validate_with_epoch_evidence(&evidence).ok()?;
    Some((package, evidence))
}

/// Select the Realm in which the Station authorizes the Applet operation.
pub fn applet_effective_scope(realm_id: &str) -> Result<ScopeRef, String> {
    let realm_id = crate::operation::trim_realm_id(realm_id);
    let realm = arkret_sdk::RealmId::new(realm_id.clone())
        .map_err(|err| format!("invalid Realm id {realm_id:?}: {err:?}"))?;
    Ok(ScopeRef::Realm { realm_id: realm })
}

pub fn parse_applet_approval_actions(raw: &str) -> Vec<String> {
    raw.split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .filter(|value| value.starts_with("ak."))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[derive(Clone)]
struct AppletInstallPreviewSnapshot {
    package: AppletPackage,
    intent: AppletInstallIntent,
    epoch_evidence: AppletRegistrationEpochEvidence,
    issuer: crate::operation::ak_ops::IssuerRealmAuthorityBasis,
    preview: AppletInstallPrepareResponseBody,
}

fn applet_action_label(action: &str) -> String {
    tr(match action {
        "ak.event.read" => "permissions.action_read_events",
        "ak.object.read" => "permissions.action_read_objects",
        "ak.message.create" => "permissions.action_send",
        "ak.reaction.add" => "permissions.action_react",
        "ak.strand.create" => "permissions.action_create_strand",
        "ak.strand.update" => "permissions.action_update_strand",
        "ak.relation.create" => "permissions.action_relate",
        "ak.blob.read" => "permissions.action_read_blob",
        _ => "permissions.action_other",
    })
}

fn approved_actions_from_plan(
    plan: &AppletInstallPlan,
    package: &AppletPackage,
) -> anyhow::Result<Vec<String>> {
    if plan.schema != AppletInstallPlan::SCHEMA {
        anyhow::bail!("preview returned unsupported schema {}", plan.schema);
    }
    if plan.compute_plan_digest()? != plan.plan_digest {
        anyhow::bail!("preview plan_digest does not cover the returned plan");
    }
    if plan.applet_id != package.applet_id
        || plan.service_id != package.service_id
        || Some(&plan.package_digest) != package.package_digest.as_ref()
        || plan.registration_epoch != package.registration_epoch
    {
        anyhow::bail!("preview identity does not match the Applet package");
    }
    let requested = package
        .requested_scopes
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut approved = BTreeSet::new();
    for scope in &plan.approved_scopes {
        for action in &scope.actions {
            if !requested.contains(action.as_str()) {
                anyhow::bail!("preview approved an action the Applet did not request: {action}");
            }
            if !approved.insert(action.clone()) {
                anyhow::bail!("preview approved the same action more than once: {action}");
            }
        }
    }
    if approved.is_empty() {
        anyhow::bail!("preview approved no Applet capability actions");
    }
    Ok(approved.into_iter().collect())
}

fn operation_builder_for_scope<K: arkret_sdk::EventSpec>(
    scope: &ScopeRef,
    actor_id: &str,
    payload: K::Payload,
) -> crate::operation::TypedOperationBuilder {
    match scope {
        ScopeRef::Realm { realm_id } => crate::operation::TypedOperationBuilder::new::<K>(
            realm_id.to_string(),
            actor_id,
            payload,
        ),
        _ => unreachable!("Applet install schema only permits Realm scope"),
    }
}

fn applet_install_resource(scope: &ScopeRef) -> anyhow::Result<arkret_sdk::WireResourceSelector> {
    let selector = match scope {
        ScopeRef::Realm { realm_id } => arkret_sdk::WireResourceSelector::realm(realm_id.clone()),
        _ => anyhow::bail!("Applet install schema only permits Realm scope"),
    };
    selector.validate()?;
    Ok(selector)
}

/// Convert only a previously verified governing-Station authority bundle into
/// the semantic Realm-root lineage carried by Applet capability grants.
/// Missing or cross-Realm cached state is not an authoring basis.
fn applet_capability_issuer_basis(
    basis: Option<crate::state::PersistedRealmAuthorityBasis>,
    realm_id: &arkret_sdk::RealmId,
) -> Option<crate::operation::ak_ops::IssuerRealmAuthorityBasis> {
    let basis = basis.filter(|basis| &basis.realm_id == realm_id)?;
    let authority_event_ref = basis
        .last_authority_change_ref
        .as_ref()
        .unwrap_or(&basis.genesis_ref)
        .event_id
        .clone();
    Some(crate::operation::ak_ops::IssuerRealmAuthorityBasis {
        authority_generation: basis.current_generation,
        authority_event_ref,
    })
}

fn build_formal_applet_install_events(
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

fn observed_applet_event(payload: &Value) -> &Value {
    payload.get("event").unwrap_or(payload)
}

fn observed_applet_body(payload: &Value) -> Option<&Value> {
    let event = observed_applet_event(payload);
    event.get("payload").or_else(|| event.get("body"))
}

/// Render the namespace keys from the canonical registration payload. The
/// retired short form carried one `namespace` string; full registrations use
/// the closed `namespaces` object.
fn registration_namespace_label(body: Option<&Value>) -> String {
    body.and_then(|value| value.get("namespaces"))
        .and_then(Value::as_object)
        .map(|namespaces| namespaces.keys().cloned().collect::<Vec<_>>().join(", "))
        .filter(|label| !label.is_empty())
        .unwrap_or_else(|| "—".to_owned())
}

/// Parse a manifest input as either a URL (returns Url variant) or
/// inline JSON (returns Json variant). The cotest harness pastes a
/// `https://mock-applet-registry/.../manifest.json` URL OR a raw JSON
/// body in the same input; this helper disambiguates so the verifier
/// can take the right branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestInputKind {
    Url(String),
    Json(String),
    Invalid,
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
fn applet_registered_count(count: usize) -> String {
    crate::i18n::tr_args("applets.registered_count", &[("count", count.to_string())])
}

/// Substitute one presentation value once; raw identifiers are never dictionary keys.
fn applet_value_label(key: &'static str, value: &str) -> String {
    crate::i18n::tr_args(key, &[("value", value.to_owned())])
}

/// Canonical `0307` / `0958` preview error precedence for Applet/Bot preview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreviewErrorPriority {
    AuthOrPermission,
    RateLimited { retry_after_secs: u64 },
    Conflict,
    Validation,
    Other,
}

fn parse_retry_after_secs(text: &str) -> u64 {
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

fn classify_preview_error_priority(error_text: &str) -> PreviewErrorPriority {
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

/// Transient presentation state; retained errors are rendered with the current locale.
/// This type is neither an installation authority nor a protocol/persistence model.
#[derive(Clone, Debug)]
enum AppletInstallFeedback {
    InvalidManifest,
    PreviewAccountUnavailable,
    InvalidRealm(String),
    Previewing,
    InvalidScope(String),
    MissingPackageDigest,
    PlanReady {
        scopes: usize,
        actions: usize,
        digest: String,
    },
    ScopeMismatch,
    InvalidPreview(String),
    PreviewFailed(std::sync::Arc<crate::transport::auth::ApiCallError>),
    PreviewRequired,
    Installing,
    Installed(String),
    PartiallyInstalled {
        applet_id: String,
        rejected: usize,
    },
    InstallFailed(std::sync::Arc<crate::transport::auth::ApiCallError>),
    RevokeAccountUnavailable,
    Revoking,
    RevokePrepared,
    RevokeFailed(std::sync::Arc<crate::transport::auth::ApiCallError>),
}

impl AppletInstallFeedback {
    fn render(&self) -> String {
        use AppletInstallFeedback::*;

        use crate::i18n::tr_args;
        match self {
            InvalidManifest => tr("applets.feedback.invalid_manifest"),
            PreviewAccountUnavailable => tr("applets.feedback.preview_account_unavailable"),
            InvalidRealm(error) => tr_args(
                "applets.feedback.invalid_realm",
                &[("error", error.clone())],
            ),
            Previewing => tr("applets.feedback.previewing"),
            // Existing local validation diagnostics remain literal parameters.
            InvalidScope(error) => error.clone(),
            MissingPackageDigest => tr("applets.feedback.missing_package_digest"),
            PlanReady {
                scopes,
                actions,
                digest,
            } => tr_args(
                "applets.feedback.plan_ready",
                &[
                    ("scopes", scopes.to_string()),
                    ("actions", actions.to_string()),
                    ("digest", digest.clone()),
                ],
            ),
            ScopeMismatch => tr("applets.feedback.scope_mismatch"),
            InvalidPreview(error) => tr_args(
                "applets.feedback.invalid_preview",
                &[("error", error.clone())],
            ),
            PreviewFailed(error) => {
                let raw = error.display();
                match classify_preview_error_priority(&raw) {
                    PreviewErrorPriority::AuthOrPermission => {
                        tr("applets.feedback.preview_forbidden")
                    }
                    PreviewErrorPriority::RateLimited { retry_after_secs } => tr_args(
                        "applets.feedback.preview_rate_limited",
                        &[("seconds", retry_after_secs.to_string())],
                    ),
                    PreviewErrorPriority::Conflict => tr("applets.feedback.preview_conflict"),
                    PreviewErrorPriority::Validation | PreviewErrorPriority::Other => {
                        tr_args("applets.feedback.preview_failed", &[("error", raw)])
                    }
                }
            }
            PreviewRequired => tr("applets.feedback.preview_required"),
            Installing => tr("applets.feedback.installing"),
            Installed(applet_id) => tr_args(
                "applets.feedback.installed",
                &[("applet_id", applet_id.clone())],
            ),
            PartiallyInstalled {
                applet_id,
                rejected,
            } => tr_args(
                "applets.feedback.partially_installed",
                &[
                    ("rejected", rejected.to_string()),
                    ("applet_id", applet_id.clone()),
                ],
            ),
            InstallFailed(error) => tr_args(
                "applets.feedback.install_failed",
                &[("error", error.display())],
            ),
            RevokeAccountUnavailable => tr("applets.feedback.revoke_account_unavailable"),
            Revoking => tr("applets.feedback.revoking"),
            RevokePrepared => tr("applets.audit.review_revoke"),
            RevokeFailed(error) => tr_args(
                "applets.feedback.revoke_failed",
                &[("error", error.display())],
            ),
        }
    }
}

fn applet_install_feedback(status: Option<&AppletInstallFeedback>) -> View {
    match status {
        Some(status) if !status.render().is_empty() => {
            paragraph("muted applet-install-status", status.render())
        }
        Some(_) => empty(),
        None => empty(),
    }
}

#[derive(Clone)]
struct AppletPage {
    context: Rc<InksonContext>,
    realm: String,
    install_open: Cage<bool>,
    install_manifest: Cage<String>,
    registration_event: Cage<String>,
    install_status: Cage<Option<AppletInstallFeedback>>,
    install_preview: Cage<Option<AppletInstallPreviewSnapshot>>,
    install_approve_actions: Cage<String>,
    ghost_mode: Cage<String>,
    delegation: Cage<bool>,
    e2ee: Cage<bool>,
    widget: Cage<bool>,
    revision: Cage<u64>,
    trace_open_for: Cage<Option<(String, String)>>,
}
impl AppletPage {
    fn preview(self) {
        let context = self.context.clone();
        let token = context.token;
        let active_account = context.active_account;
        let base_url = context.base_url.get_untracked();
        let selected_realm_id = self.realm.clone();
        let _install_open = self.install_open;
        let install_manifest = self.install_manifest;
        let install_status = self.install_status;
        let install_preview = self.install_preview;
        let install_approve_actions = self.install_approve_actions;
        let ghost_mode = self.ghost_mode;
        let _trace_open_for = self.trace_open_for;
        let handler = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            move |_| {
                let raw = install_manifest.get();

                let Some((package, registration_epoch_evidence)) =
                    install_material(&raw, &self.registration_event.get())
                else {
                    install_preview.revise(|value| {
                        *value = None;
                    });
                    install_status.revise(|value| {
                        *value = Some(AppletInstallFeedback::InvalidManifest);
                    });
                    return;
                };
                let base = base.clone();
                let realm = realm.clone();
                let api_token = token.get();
                let Some(account) = active_account.get_untracked().clone() else {
                    install_status.revise(|value| {
                        *value = Some(AppletInstallFeedback::PreviewAccountUnavailable);
                    });
                    return;
                };

                let install_actor_id = arkret_sdk::ActorId::account(account.authority.clone());
                let target_station_id = account.authority.station_id.clone();
                let realm_typed = match arkret_sdk::RealmId::new(realm.clone()) {
                    Ok(realm_id) => realm_id,
                    Err(error) => {
                        install_status.revise(|value| {
                            *value = Some(AppletInstallFeedback::InvalidRealm(error.to_string()));
                        });
                        return;
                    }
                };
                let approve_actions = parse_applet_approval_actions(&install_approve_actions.get());
                let ghost_actor_mode = match ghost_mode.get().as_str() {
                    "controller" => AppletGhostActorMode::ControllerApproved,
                    "policy" => AppletGhostActorMode::PolicyDeclared,
                    _ => AppletGhostActorMode::Disallowed,
                };
                let delegated = self.delegation.get() && package.delegation_policy.enabled;
                let e2ee = self.e2ee.get()
                    && package.e2ee_policy.mls_join_requested == Some(true)
                    && package.e2ee_policy.enabled;
                let widget = self.widget.get() && package.widget.is_some();
                let revision = self.revision;
                revision.revise(|v| *v = v.wrapping_add(1));
                let started = revision.get_untracked();
                install_preview.revise(|v| *v = None);
                install_status.revise(|value| {
                    *value = Some(AppletInstallFeedback::Previewing);
                });
                {
                    let task_owner = context.clone();
                    let _ = task_owner.spawn(async move {
                                               let effective_scope = match applet_effective_scope(
                                                   &realm,
                                               ) {
                                                   Ok(scope) => scope,
                                                   Err(err) => {
                                                       install_status.revise(|value|{*value=Some(AppletInstallFeedback::InvalidScope(err));});
                                                       return;
                                                   }
                                               };
                                               let approval_request = AppletApprovalRequest {
                                                   approve_actions: approve_actions.clone(), ghost_actor_mode,
                                                   delegated_native_actors_allowed: delegated, e2ee_join_allowed: e2ee, widget_allowed: widget,
                                               };
                                               let actor_policy = AppletActorPolicy {
                                                   ghost_actor_mode: Some(ghost_actor_mode),
                                               };
                                               let requested_at = crate::clock::now_utc_millis();
                                               let package_digest = match package.package_digest.clone() {
                                                   Some(value) => value,
                                                   None => {
                                                       install_status.revise(|value|{*value=Some(AppletInstallFeedback::MissingPackageDigest);});
                                                       return;
                                                   }
                                               };
                                               let authored_package = package.clone();
                                               let authored_scope = effective_scope.clone();
                                               let result = with_event_submitter(&base, api_token, |submitter| async move {
                                                   let authority = crate::transport::own_station_results::current_realm_authority(
                                                       submitter.http(), &realm_typed,
                                                   ).await?;
                                                   let committed_ref = |event: &arkret_sdk::Event, commit: &arkret_sdk::StreamCommit| arkret_sdk::CommittedEventRef {
                                                       event_id: event.event_id.clone(), commit_id: commit.commit_id.clone(),
                                                       stream_ref: commit.stream_ref.clone(), stream_position: commit.stream_position,
                                                   };
                                                   let issuer_authority_basis = applet_capability_issuer_basis(Some(crate::state::PersistedRealmAuthorityBasis {
                                                       realm_id: authority.realm_id.clone(),
                                                       current_service_id: authority.current_assertion.current_service_id.clone(),
                                                       current_generation: authority.current_assertion.current_generation,
                                                       genesis_ref: committed_ref(&authority.genesis_event, &authority.genesis_commit),
                                                       last_authority_change_ref: authority.authority_transitions.last().map(|transition| committed_ref(&transition.change_event, &transition.change_commit)),
                                                       validated_at: crate::clock::now_utc_millis(),
                                                   }), &realm_typed).ok_or_else(|| anyhow::anyhow!("fresh authority belongs to another Realm"))?;
                                                   use arkret_sdk::exact_current_state::{
                                                       AppletRegistrationExactCurrentSelector, AppletRegistrationExactCurrentSelectorKind,
                                                       ExactCurrentStateSelector, ExactCurrentState, ExactCurrentStateReadRequestBody,
                                                       ExactCurrentStateReadResponseBody, NeverWrittenExactCurrentSelector,
                                                   };
                                                   let registration_current = submitter.http().exact_current_state(
                                                       &ExactCurrentStateReadRequestBody {
                                                           stream_ref: arkret_sdk::StreamRef::Realm {realm_id: authored_scope.require_realm_id()?.clone()},
                                                           selector: ExactCurrentStateSelector::AppletRegistration(AppletRegistrationExactCurrentSelector {
                                                               kind: AppletRegistrationExactCurrentSelectorKind::AppletRegistration,
                                                               applet_id: authored_package.applet_id.clone(), service_id: authored_package.service_id.clone(),
                                                           }),
                                                       }, issuer_authority_basis.authority_generation,
                                                   ).await?;
                                                   let expected_commit_id = match registration_current {
                                                       ExactCurrentStateReadResponseBody::Present { current_state: ExactCurrentState::AppletRegistration(row), .. } => Some(row.revision.commit_id),
                                                       ExactCurrentStateReadResponseBody::NeverWritten { selector: NeverWrittenExactCurrentSelector::AppletRegistration(_), .. } => None,
                                                       _ => anyhow::bail!("registration current returned a different selector"),
                                                   };
                                                   anyhow::ensure!(install_actor_id.as_account_id() == Some(submitter.authority()?), "active account changed before preview");
                                                   authored_package.validate_with_epoch_evidence(&registration_epoch_evidence)?;
                                                   anyhow::ensure!(!approve_actions.is_empty() && approve_actions.iter().all(|action| authored_package.requested_scopes.contains(action)), "invalid requested Applet actions");
                                                   let capability_grants = approve_actions.iter().map(|action| InstallCapabilityGrantIntent {
                                                       actions: vec![action.clone()],
                                                       constraints: vec![arkret_sdk::GrantConstraint::applet_authority(
                                                           authored_package.applet_id.clone(),
                                                           arkret_sdk::ActorId::service(authored_package.service_id.clone()),
                                                           authored_package.registration_epoch.clone(),
                                                       )].into(),
                                                   }).collect();
                                                   let body = AppletInstallPrepareRequestBody {
                                                       applet_package: authored_package.clone(),
                                                       install_intent: AppletInstallIntent {
                                                           schema: "ak.schema.applet_install_intent.v1".to_owned(),
                                                           target_station_id,
                                                           install_actor_id,
                                                           applet_id: authored_package.applet_id.clone(),
                                                           service_id: authored_package.service_id.clone(),
                                                           package_digest,
                                                           effective_scope: authored_scope,
                                                           approval_request,
                                                           actor_policy: Some(actor_policy),
                                                           e2ee_policy: e2ee.then_some(arkret_models_applet::artifacts_applet::E2eePolicy { mls_join_allowed: Some(true) }),
                                                           widget_policy: widget.then_some(arkret_models_applet::AppletWidgetPolicy { widget_allowed: Some(true) }),
                                                           expected_registration_epoch: authored_package.registration_epoch.clone(),
                                                           expected_commit_id,
                                                           issued_at: requested_at,
                                                           authority_ref: issuer_authority_basis.authority_event_ref.clone(),
                                                           capability_grants,
                                                       },
                                                   };
                                                   let preview = submitter
                                                       .http()
                                                       .applet_install_prepare(&body)
                                                       .await
                                                       .map_err(anyhow::Error::from)?;
                                                   Ok((preview, body.install_intent, issuer_authority_basis, registration_epoch_evidence))
                                               })
                                               .await;
                                               if revision.get_untracked() != started { return; }
                                               match result {
                                                   Ok((preview, intent, issuer, epoch_evidence)) => match approved_actions_from_plan(&preview.plan, &package) {
                                                       Ok(actions)
                                                           if preview.plan.effective_scope == effective_scope && actions == intent.approval_request.approve_actions
    =>
                                                       {
                                                           let scope_count = preview.plan.approved_scopes.len();
                                                           let digest = preview.plan.plan_digest.to_string();
                                                           install_preview.revise(|value|{*value=Some(AppletInstallPreviewSnapshot {
                                                               package,
                                                               intent, issuer, epoch_evidence,
                                                               preview,
                                                           });});
                                                           install_status.revise(|value|{*value=Some(AppletInstallFeedback::PlanReady {
                                                               scopes: scope_count,
                                                               actions: actions.len(),
                                                               digest: short_protocol_id(&digest),
                                                           });});
                                                       }
                                                       Ok(_) => {
                                                           install_preview.revise(|value|{*value=None;});
                                                           install_status.revise(|value|{*value=Some(AppletInstallFeedback::ScopeMismatch);});
                                                       }
                                                       Err(err) => {
                                                           install_preview.revise(|value|{*value=None;});
                                                           install_status.revise(|value|{*value=Some(AppletInstallFeedback::InvalidPreview(err.to_string()));});
                                                       }
                                                   },
                                                   Err(err) => {
                                                       install_preview.revise(|value|{*value=None;});
                                                       install_status.revise(|value|{*value=Some(AppletInstallFeedback::PreviewFailed(std::sync::Arc::new(err)));});
                                                   }
                                               }
                                           });
                };
            }
        };
        handler(());
    }
    fn install(self) {
        let context = self.context.clone();
        let token = context.token;
        let active_account = context.active_account;
        let base_url = context.base_url.get_untracked();
        let _selected_realm_id = self.realm.clone();
        let install_open = self.install_open;
        let install_manifest = self.install_manifest;
        let install_status = self.install_status;
        let install_preview = self.install_preview;
        let install_approve_actions = self.install_approve_actions;
        let ghost_mode = self.ghost_mode;
        let _trace_open_for = self.trace_open_for;
        let handler = {
            let base = base_url.clone();
            move |_| {
                let Some(snapshot) = install_preview.get() else {
                    install_status.revise(|value| {
                        *value = Some(AppletInstallFeedback::PreviewRequired);
                    });
                    return;
                };
                let Some(account) = active_account
                    .get_untracked()
                    .map(|account| account.authority)
                else {
                    return;
                };
                if snapshot.intent.install_actor_id.as_account_id() != Some(&account)
                    || snapshot.intent.effective_scope.realm_id().is_none_or(|id| {
                        id.as_str() != crate::operation::trim_realm_id(&self.realm)
                    })
                {
                    install_status
                        .revise(|value| *value = Some(AppletInstallFeedback::ScopeMismatch));
                    return;
                }
                let audit_context = context.clone();
                let base = base.clone();
                let api_token = token.get();
                install_status.revise(|value| {
                    *value = Some(AppletInstallFeedback::Installing);
                });
                {
                    let task_owner = context.clone();
                    let _ = task_owner.spawn(async move {
                                               let result = with_event_submitter(&base, api_token, |submitter| async move {
                                                   anyhow::ensure!(submitter.authority()? == &account, "active Account changed before Applet installation");
                                                   let intent = snapshot.intent;
                                                   let (registration, grants) = build_formal_applet_install_events(
                                                       &snapshot.package,
                                                       &snapshot.epoch_evidence,
                                                       intent.expected_commit_id.clone(),
                                                       &intent.effective_scope,
                                                       &intent.approval_request.approve_actions,
                                                       account.principal_id.as_str(),
                                                       &intent.target_station_id,
                                                       &snapshot.issuer,
                                                       intent.issued_at,
                                                   )?;
                                                   let drafts = std::iter::once(registration).chain(grants)
                                                       .map(crate::operation::LocalOperation::into_intent).collect();
                                                   let mut events = submitter.author_independent_events(drafts).await?
                                                       .into_iter().map(arkret_sdk::AuthoredEvent::into_event);
                                                   let basis = AppletInstallAuthoringRequestBasis {
                                                       schema: AppletInstallAuthoringRequestBasis::SCHEMA.to_owned(),
                                                       target_station_id: intent.target_station_id.clone(),
                                                       install_actor_id: intent.install_actor_id.clone(),
                                                       applet_id: intent.applet_id.clone(),
                                                       service_id: intent.service_id.clone(),
                                                       package_digest: intent.package_digest.clone(),
                                                       effective_scope: intent.effective_scope.clone(),
                                                       approval_request: intent.approval_request.clone(),
                                                       actor_policy: intent.actor_policy.clone(),
                                                       e2ee_policy: intent.e2ee_policy.clone(),
                                                       widget_policy: intent.widget_policy.clone(),
                                                       registration_event: events.next().ok_or_else(|| anyhow::anyhow!("missing signed registration"))?,
                                                       capability_grant_events: events.collect(),
                                                   };
                                                   anyhow::ensure!(serde_json::to_value(basis.install_intent()?)? == serde_json::to_value(&intent)?, "signed installation differs from preview");
                                                   let body = AppletInstallRequestBody {
                                                       applet_package: snapshot.package,
                                                       authoring_request_basis: basis,
                                                       plan_digest: snapshot.preview.plan.plan_digest,
                                                   };
                                                   let record = audit::freeze(crate::outbound_store::applet_audit::AuditRecord {
                                                       authority: account, applet_id: body.applet_package.applet_id.clone(), service_id: body.applet_package.service_id.clone(),
                                                       effective_scope: body.authoring_request_basis.effective_scope.clone(),
                                                       attempt: crate::outbound_store::applet_audit::AuditAttempt::Install { request: Box::new(body), outcome: None },
                                                   }).await?;
                                                   let crate::outbound_store::applet_audit::AuditAttempt::Install { request, .. } = &record.attempt else { anyhow::bail!("wrong Applet audit operation"); };
                                                   let outcome = submitter.http().applet_install(request.plan_digest.as_str(), &submitter.verify_publication(request.as_ref().clone())?).await?;
                                                   let mut record = record;
                                                   if let crate::outbound_store::applet_audit::AuditAttempt::Install { outcome: saved, .. } = &mut record.attempt { *saved = Some(outcome.clone()); }
                                                   let store = crate::outbound_store::InksonOutboundStore::open(&record.authority, crate::outbound_store::OutboundLane::Standard)?;
                                                   store.retain_applet_audit(record).await?;
                                                   Ok(outcome)
                                               })
                                               .await;
                                               audit::changed(&audit_context);
                                               match result {
                                                   Ok(outcome) => {
                                                       use arkret_models_applet::AppletInstallEffectiveStatus as Status;
                                                       let aid = short_protocol_id(&outcome.applet_id);
                                                       let feedback = match outcome.effective_status {
                                                           Status::Installed => {
                                                               AppletInstallFeedback::Installed(aid)
                                                           }
                                                           Status::PartiallyInstalled => AppletInstallFeedback::PartiallyInstalled {
                                                               applet_id: aid,
                                                               rejected: outcome.rejections.len(),
                                                           },
                                                       };
                                                       let installed = matches!(outcome.effective_status, Status::Installed);
                                                       install_status.revise(|value|{*value=Some(feedback);});
                                                       // Keep the form open on a partial outcome so the
                                                       // admin can adjust and retry denied scopes.
                                                       if installed {
                                                           install_open.revise(|value|{*value=false;});
                                                           install_manifest.revise(|value|{*value=String::new();});
                                                           install_approve_actions.revise(|value|{*value=String::new();});
                                                           ghost_mode.revise(|value| *value = "off".into());
                                                           install_preview.revise(|value|{*value=None;});
                                                       }
                                                   }
                                                   Err(err) => install_status.revise(|value|{*value=Some(AppletInstallFeedback::InstallFailed(std::sync::Arc::new(err)));}),
                                               }
                                           });
                };
            }
        };
        handler(());
    }
    fn revoke(self, applet_id: String, service_id: String, revoke_mode: AppletRevokeMode) {
        let context = self.context.clone();
        let token = context.token;
        let active_account = context.active_account;
        let base_url = context.base_url.get_untracked();
        let selected_realm_id = self.realm.clone();
        let _install_open = self.install_open;
        let _install_manifest = self.install_manifest;
        let install_status = self.install_status;
        let _install_preview = self.install_preview;
        let _install_approve_actions = self.install_approve_actions;

        let _trace_open_for = self.trace_open_for;
        let handler = {
            let base = base_url.clone();
            let realm = selected_realm_id.clone();
            let service_id = service_id.clone();
            let aid = applet_id.clone();
            move |_| {
                let base = base.clone();
                let realm = crate::operation::trim_realm_id(&realm);
                let effective_scope = match applet_effective_scope(&realm) {
                    Ok(scope) => scope,
                    Err(error) => {
                        install_status.revise(|value| {
                            *value = Some(AppletInstallFeedback::InvalidScope(error));
                        });
                        return;
                    }
                };
                let service_id = service_id.clone();
                let aid = aid.clone();
                let api_token = token.get();
                let Some(account) = active_account.get_untracked().clone() else {
                    install_status.revise(|value| {
                        *value = Some(AppletInstallFeedback::RevokeAccountUnavailable);
                    });
                    return;
                };
                let authority = account.authority;
                let principal_id = authority.principal_id.clone();
                let audit_context = context.clone();
                install_status.revise(|value| {
                    *value = Some(AppletInstallFeedback::Revoking);
                });
                {
                    let task_owner = context.clone();
                    let _ = task_owner.spawn(async move {
                                                           let reason_code = arkret_sdk::ReasonCode::PolicyRevoked;

                                                           let result = with_event_submitter(&base, api_token, |submitter| async move {
                                                               anyhow::ensure!(submitter.authority()? == &authority, "active Account changed before Applet revoke preview");
                                                               let service_id: DidCoreId = service_id.parse()?;
                                                               let applet_id: arkret_sdk::AppletId = aid.parse()?;
                                                               let store = crate::outbound_store::InksonOutboundStore::open(&authority, crate::outbound_store::OutboundLane::Standard)?;
                                                               if let Some(original) = store.applet_audits(&authority).await?.into_iter().find(|record| record.applet_id == applet_id && record.service_id == service_id && record.effective_scope == effective_scope && record.pending() && matches!(record.attempt, crate::outbound_store::applet_audit::AuditAttempt::Revoke { .. })) {
                                                                   if let crate::outbound_store::applet_audit::AuditAttempt::Revoke { plan, .. } = &original.attempt {
                                                                       anyhow::ensure!(plan.revoke_mode == revoke_mode, "A different revocation is pending for this installation");
                                                                   }
                                                                   return Ok(original);
                                                               }
                                                               let preview = submitter.http().applet_revoke_preview(
                                                                   &applet_id,
                                                                   &arkret_sdk::AppletRevokePreviewRequestBody {
                                                                       service_id: service_id.clone(),
                                                                       effective_scope: effective_scope.clone(),
                                                                       reason_code: reason_code.clone(),
                                                                       revoke_mode,
                                                                   },
                                                               ).await.map_err(anyhow::Error::from)?;
                                                               if preview.revoke_plan.applet_id != applet_id || preview.revoke_plan.effective_scope != effective_scope || preview.revoke_plan.service_id != service_id || preview.revoke_plan.reason_code != reason_code || preview.revoke_plan.revoke_mode != revoke_mode {
                                                                   anyhow::bail!("revoke preview changed the requested scope");
                                                               }
                                                               let mut revoke_events = Vec::with_capacity(
                                                                   preview.revoke_plan.capability_revocations.len(),
                                                               );
                                                               for intent in &preview.revoke_plan.capability_revocations {
                                                                   let builder = crate::operation::ak_ops::capability_revoke_from_applet_preview(
                                                                       &realm,
                                                                       principal_id.as_str(),
                                                                       intent,
                                                                   )?;
                                                                   revoke_events.push(builder.build_sdk_event("inkson")?);
                                                               }
                                                               let grant_count = revoke_events.len();
                                                               for intent in &preview.revoke_plan.membership_removals {
                                                                   use arkret_models_kernel::governance::membership_invite::{
                                                                       MembershipPayload,
                                                                       MembershipPayloadState,
                                                                   };
                                                                   anyhow::ensure!(intent.event_kind == "ak.member.state" && revoke_mode != AppletRevokeMode::RevokeWidgetOnly && matches!(&intent.member_id, arkret_sdk::ActorId::Realm {realm_actor_id} if Some(&realm_actor_id.realm_id) == effective_scope.realm_id()), "unexpected membership removal");
                                                                   let payload = MembershipPayload::transition(MembershipPayloadState::Leave, intent.member_id.clone(), intent.reason_code.as_str());
                                                                   revoke_events.push(operation_builder_for_scope::<arkret_sdk::event_spec::MemberState>(&effective_scope, principal_id.as_str(), payload).build_sdk_event("inkson")?);
                                                               }
                                                               let authored_revokes = submitter
                                                                   .author_independent_events(
                                                                       revoke_events
                                                                           .into_iter()
                                                                           .map(crate::operation::LocalOperation::into_intent)
                                                                           .collect(),
                                                                   )
                                                                   .await?;
                                                               let mut capability_revoke_events = submitter
                                                                   .prepare_initial_submissions(&authored_revokes)
                                                                   .await?;
                                                               let membership_state_events = capability_revoke_events.split_off(grant_count);
                                                               let revoke_plan_digest = arkret_sdk::Hash::new(
                                                                   arkret_sdk::canonical::canonical_sha256(&preview.revoke_plan)?,
                                                               )?;
                                                               let body = AppletRevokeRequestBody {
                                                                   revoke_plan_digest,
                                                                   service_id: preview.revoke_plan.service_id.clone(),
                                                                   effective_scope,
                                                                   reason_code,
                                                                   revoke_mode,
                                                                   capability_revoke_events,
                                                                   membership_state_events,
                                                               };
                                                               let idempotency_key = crate::operation::uuid_v7();
                                                               audit::freeze(crate::outbound_store::applet_audit::AuditRecord {
                                                                   authority, applet_id: aid.parse()?, service_id,
                                                                   effective_scope: body.effective_scope.clone(),
                                                                   attempt: crate::outbound_store::applet_audit::AuditAttempt::Revoke {
                                                                       idempotency_key, plan: preview.revoke_plan, request: Box::new(body), outcome: None,
                                                                   },
                                                               }).await
                                                           })
                                                           .await;
                                                           audit::changed(&audit_context);
                                                           match result {
                                                               Ok(_) => install_status.revise(|value|{*value=Some(AppletInstallFeedback::RevokePrepared);}),
                                                               Err(err) => install_status.revise(|value|{*value=Some(AppletInstallFeedback::RevokeFailed(std::sync::Arc::new(err)));}),
                                                           }
                                                       });
                };
            }
        };
        handler(());
    }
}
fn applet_inventory_surface(st: AppletPage, selected_realm_id: String) -> View {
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

fn applet_service_ids(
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

fn active_grant_counts(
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

fn applet_services_surface(scope: &Scope, state: AppletPage, installed_count: Cage<usize>) -> View {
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

pub fn page(scope: &Scope, context: Rc<InksonContext>, route_realm: Option<String>) -> View {
    let session = scope.bond({
        let context = context.clone();
        move || {
            (
                route_realm
                    .clone()
                    .unwrap_or_else(|| context.selected_realm_id.get()),
                context.active_account.get().map(|a| a.authority),
                context.session_generation.get(),
            )
        }
    });
    crate::presentation::widgets::reactive_distinct(session, move |scope, (realm, account, _)| {
        let Some(account) = account else {
            return empty();
        };
        if realm.is_empty() {
            return paragraph("muted", context.translated(scope, "applets.pick_realm"));
        }
        let context = context.clone();
        let state = AppletPage {
            context: context.clone(),
            realm: realm.clone(),
            install_open: scope.cage(false),
            install_manifest: scope.cage(String::new()),
            registration_event: scope.cage(String::new()),
            install_status: scope.cage(None),
            install_preview: scope.cage(None),
            install_approve_actions: scope.cage(String::new()),
            ghost_mode: scope.cage("off".to_owned()),
            delegation: scope.cage(false),
            e2ee: scope.cage(false),
            widget: scope.cage(false),
            revision: scope.cage(0),
            trace_open_for: scope.cage(None),
        };
        let actor = arkret_wire::ActorId::account(account);
        let Ok(realm_id) = arkret_wire::RealmId::new(realm.clone()) else {
            return paragraph("muted", context.translated(scope, "applets.pick_realm"));
        };
        let target = arkret_wire::WireResourceSelector::realm(realm_id);
        let selection = scope.bond({
            let context = context.clone();
            let realm = realm.clone();
            move || {
                context.state_revision.get();
                context.state_store.read(|store| {
                    (
                        store.account_scope_read_denied(&realm),
                        store
                            .local_authorization_preview(
                                &actor,
                                arkret_wire::CapabilityActionId::REALM_ADMIN,
                                &target,
                            )
                            .is_some(),
                    )
                })
            }
        });
        crate::presentation::widgets::reactive_distinct(
            selection,
            move |scope, (denied, preview_allowed)| {
                state.revision.revise(|v| *v += 1);
                state.install_preview.revise(|v| *v = None);
                if denied {
                    return paragraph("muted", context.translated(scope, "applets.admin_required"));
                }
                let management = management_page(scope, state.clone());
                if preview_allowed {
                    management
                } else {
                    stack(
                        "workflow-form",
                        vec![
                            paragraph("muted", context.translated(scope, "applets.access_unknown")),
                            management,
                        ],
                    )
                }
            },
        )
    })
}

fn management_page(scope: &Scope, state: AppletPage) -> View {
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
#[cfg(test)]
mod tests {

    use crate::i18n::UiLocale;
    #[test]
    fn retained_applet_feedback_rerenders_original_parameters_and_safe_api_errors() {
        use std::sync::Arc;

        use super::AppletInstallFeedback as Feedback;
        use crate::transport::auth::ApiCallError;

        let original = "applets.registry {value} {scopes} {actions} {digest} {rejected} 原文";
        let server_detail = "applets.registry {error} private server detail";
        let diagnostic = "private diagnostic {error}";
        let problem = arkret_sdk::Problem::new("internal_error", 500, server_detail)
            .with_extension("reason_detail", serde_json::json!(diagnostic));
        let server_error = Arc::new(ApiCallError::Failed(anyhow::Error::new(
            crate::api_error::TransportClientError {
                status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                error: problem,
            },
        )));
        let local_error = Arc::new(ApiCallError::Failed(anyhow::anyhow!(original)));
        let cases = [
            (
                Feedback::PlanReady { scopes: 2, actions: 3, digest: original.to_owned() },
                format!("plan ready (2 scope(s), 3 action(s)); digest {original}"),
                format!("计划已就绪（2 个范围，3 项操作）；摘要 {original}"),
            ),
            (
                Feedback::PartiallyInstalled { applet_id: original.to_owned(), rejected: 4 },
                format!("⚠ partially installed: applet_id {original} — 4 scope(s) rejected"),
                format!("⚠ 部分安装成功：applet_id {original} — 4 个范围被拒绝"),
            ),
            (
                Feedback::Installed(String::new()),
                "✅ Service installed: applet_id . Bots are created separately by the Applet.".to_owned(),
                "✅ Service 已安装：applet_id 。Bot 由小程序另行创建。".to_owned(),
            ),
            (
                Feedback::InvalidRealm(original.to_owned()),
                format!("cannot preview install: invalid Realm id: {original}"),
                format!("无法预览安装：Realm 标识无效：{original}"),
            ),
            (
                Feedback::InvalidScope(original.to_owned()),
                original.to_owned(),
                original.to_owned(),
            ),
            (
                Feedback::InvalidPreview(original.to_owned()),
                format!("preview invalid: {original}"),
                format!("预览无效：{original}"),
            ),
            (
                Feedback::PreviewFailed(local_error.clone()),
                format!("preview failed: {original}"),
                format!("预览失败：{original}"),
            ),
            (
                Feedback::InstallFailed(server_error.clone()),
                "install failed: Something went wrong while talking to the server. Try again.".to_owned(),
                "安装失败：与服务器通信时出现问题。请重试。".to_owned(),
            ),
            (
                Feedback::RevokeFailed(server_error.clone()),
                "revoke failed: Something went wrong while talking to the server. Try again.".to_owned(),
                "撤销失败：与服务器通信时出现问题。请重试。".to_owned(),
            ),
            (
                Feedback::RevokePrepared,
                "Revoke plan ready. Review its details before submitting the original request.".to_owned(),
                "撤销计划已就绪。请核对明细后提交原请求。".to_owned(),
            ),
            (
                Feedback::PreviewFailed(Arc::new(ApiCallError::Unavailable(anyhow::anyhow!(server_detail)))),
                "preview failed: The server is unavailable right now. Check the server address, or wait a moment and try again.".to_owned(),
                "预览失败：服务器当前不可用。请检查服务器地址,或稍等片刻后重试。".to_owned(),
            ),
            (
                Feedback::PreviewFailed(Arc::new(ApiCallError::AuthExpired(anyhow::anyhow!(server_detail)))),
                "preview failed: Your session has expired. Sign in again to continue.".to_owned(),
                "预览失败：登录已过期。请重新登录以继续。".to_owned(),
            ),
        ];
        for (feedback, english, chinese) in cases {
            for (locale, expected) in [(UiLocale::En, english), (UiLocale::Zh, chinese)] {
                crate::i18n::with_test_locale(locale, || assert_eq!(feedback.render(), expected));
            }
            if let Feedback::InstallFailed(error) | Feedback::RevokeFailed(error) = &feedback {
                assert!(Arc::ptr_eq(error, &server_error));
                let (_, envelope) = crate::api_error::api_error_status_and_envelope(error.inner())
                    .expect("original server envelope is retained");
                assert_eq!(envelope.detail, server_detail);
                assert_eq!(envelope.extensions["reason_detail"], diagnostic);
            }
        }
        assert_eq!(Feedback::InvalidScope(String::new()).render(), "");
    }
    #[test]
    fn retained_applet_labels_rerender_without_interpreting_identifiers_or_empty_values() {
        let original = "applets.registry {value} {count} 原文";
        let english = format!(
            "7 registered | operation_id {original} | Accountability trace — {original} | event_id  | {original}"
        );
        let chinese = format!(
            "已注册 7 个 | 操作标识 {original} | 问责事件追踪 — {original} | 事件标识  | {original}"
        );
        for (locale, expected) in [(UiLocale::En, english), (UiLocale::Zh, chinese)] {
            crate::i18n::with_test_locale(locale, || {
                assert_eq!(
                    format!(
                        "{} | {} | {} | {} | {}",
                        super::applet_registered_count(7),
                        super::applet_value_label("applets.operation_id", original),
                        super::applet_value_label("applets.trace_title", original),
                        super::applet_value_label("applets.event_id", ""),
                        original
                    ),
                    expected
                )
            });
        }
    }
    // ── G3.Y4 — install helpers ─────────────────────────────────

    use super::{ManifestInputKind, classify_manifest_input};

    #[test]
    fn registration_namespace_label_reads_canonical_namespace_object() {
        let body = serde_json::json!({
            "namespaces": {
                "extensions": {"capabilities": ["read"]},
                "messaging": {"capabilities": ["write"]}
            }
        });
        assert_eq!(
            super::registration_namespace_label(Some(&body)),
            "extensions, messaging"
        );
        assert_eq!(super::registration_namespace_label(None), "—");
    }

    // ── P3 install wizard helpers ───────────────────────────────

    use super::{
        applet_effective_scope, applet_install_material_from_manifest, applet_install_resource,
        parse_applet_approval_actions,
    };

    #[test]
    fn applet_install_material_rejects_incomplete_json_and_url_kinds() {
        let json = super::ManifestInputKind::Json("{\"package_id\":\"package:demo\"}".to_owned());
        assert!(applet_install_material_from_manifest(&json).is_none());

        let url = super::ManifestInputKind::Url("https://x/manifest.json".to_owned());
        assert!(applet_install_material_from_manifest(&url).is_none());

        assert!(
            applet_install_material_from_manifest(&super::ManifestInputKind::Invalid).is_none()
        );
    }

    #[test]
    fn applet_permission_proposal_accepts_only_local_disclosure_material() {
        let raw = include_str!("../../tests/e2e/fixtures/applet-permission-proposal.json");
        let _: super::AppletInstallMaterial =
            serde_json::from_str(raw).expect("closed local disclosure fixture");
        let (package, evidence) =
            applet_install_material_from_manifest(&super::ManifestInputKind::Json(raw.to_owned()))
                .expect("package proposal is readable without granting access");
        package.validate_with_epoch_evidence(&evidence).unwrap();
        // This fixture key authenticates only the test transcript. The UI
        // cannot grant access on the basis of local disclosure material.
        let proof = package.proof.as_ref().unwrap();
        let signature = ed25519_dalek::Signature::from_slice(
            &arkret_sdk::canonical::base64url_decode(&proof.signature).unwrap(),
        )
        .unwrap();
        ed25519_dalek::SigningKey::from_bytes(&[71; 32])
            .verifying_key()
            .verify_strict(
                &package.package_proof_transcript(proof).unwrap(),
                &signature,
            )
            .unwrap();
        assert_eq!(
            package.requested_scopes,
            ["ak.message.create", "ak.reaction.add"]
        );
    }

    #[test]
    fn effective_scope_trims_realm_prefix_consistently() {
        let scope = applet_effective_scope("ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h")
            .unwrap();
        assert!(matches!(
            scope,
            arkret_wire::ScopeRef::Realm { ref realm_id }
                if realm_id.as_str() == "ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h"
        ));
    }

    #[test]
    fn applet_grant_resource_is_the_exact_effective_scope() {
        let realm_scope =
            applet_effective_scope("ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h")
                .unwrap();
        assert_eq!(
            serde_json::to_value(applet_install_resource(&realm_scope).unwrap()).unwrap(),
            serde_json::json!({
                "kind": "realm",
                "realm_id": "ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h"
            })
        );
    }

    #[test]
    fn applet_grant_basis_uses_verified_generation_anchor_and_rejects_other_realms() {
        let realm_id = arkret_sdk::RealmId::new(
            "ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h".to_owned(),
        )
        .unwrap();
        let other_realm = arkret_sdk::RealmId::new(
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned(),
        )
        .unwrap();
        let genesis =
            arkret_sdk::EventId::new("ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap();
        let change =
            arkret_sdk::EventId::new("ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1")
                .unwrap();
        let committed = |event_id, position| arkret_wire::CommittedEventRef {
            event_id,
            commit_id: arkret_wire::StreamCommitId::from_digest(
                [u8::try_from(position).expect("fixture position fits a digest byte") + 1; 32],
            ),
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
            stream_position: position,
        };
        let basis = crate::state::PersistedRealmAuthorityBasis {
            realm_id: realm_id.clone(),
            current_service_id: "ak:did_core:web:station.example".parse().unwrap(),
            current_generation: 4,
            genesis_ref: committed(genesis, 0),
            last_authority_change_ref: Some(committed(change.clone(), 4)),
            validated_at: arkret_canonical::Timestamp::now(),
        };

        let issuer = super::applet_capability_issuer_basis(Some(basis.clone()), &realm_id)
            .expect("verified matching Realm authority is usable");
        assert_eq!(issuer.authority_generation, 4);
        assert_eq!(issuer.authority_event_ref, change);
        assert!(super::applet_capability_issuer_basis(Some(basis), &other_realm).is_none());
        assert!(super::applet_capability_issuer_basis(None, &realm_id).is_none());
    }

    #[test]
    fn parse_applet_approval_actions_splits_and_dedupes() {
        assert_eq!(
            parse_applet_approval_actions(
                "ak.message.create, ak.applet.ghost.provision\nck.message.create"
            ),
            vec![
                "ak.applet.ghost.provision".to_owned(),
                "ak.message.create".to_owned()
            ]
        );
    }

    #[test]
    fn classify_manifest_input_detects_url_and_json_and_invalid() {
        assert_eq!(
            classify_manifest_input(
                "https://mock-applet-registry.local/_arkret/edge/applet/bridge.demo/manifest"
            ),
            ManifestInputKind::Url(
                "https://mock-applet-registry.local/_arkret/edge/applet/bridge.demo/manifest"
                    .to_owned(),
            )
        );
        let json = "{\"package_id\":\"package:demo\",\"namespace\":\"bridge.demo\"}";
        assert_eq!(
            classify_manifest_input(json),
            ManifestInputKind::Json(json.to_owned())
        );
        assert_eq!(classify_manifest_input("  "), ManifestInputKind::Invalid);
        // non-URL, non-{ prefix → invalid
        assert_eq!(
            classify_manifest_input("just a comment"),
            ManifestInputKind::Invalid
        );
        // looks like JSON but not parseable → invalid
        assert_eq!(
            classify_manifest_input("{not_json"),
            ManifestInputKind::Invalid
        );
    }

    #[test]
    fn preview_error_priority_follows_0307_0958_precedence_and_backoff() {
        use super::{PreviewErrorPriority, classify_preview_error_priority};
        assert_eq!(
            classify_preview_error_priority("403 forbidden: permission_denied; retry_after=10"),
            PreviewErrorPriority::AuthOrPermission
        );
        assert_eq!(
            classify_preview_error_priority("429 rate_limited retry_after=12"),
            PreviewErrorPriority::RateLimited {
                retry_after_secs: 12
            }
        );
        assert_eq!(
            classify_preview_error_priority("409 cas_conflict: stale revision"),
            PreviewErrorPriority::Conflict
        );
        assert_eq!(
            classify_preview_error_priority("400 schema_violation"),
            PreviewErrorPriority::Validation
        );
    }
}
