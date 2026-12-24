mod audit;
mod configuration;
use std::collections::BTreeSet;
use std::rc::Rc;

use arkret_models_applet::{
    AppletActorPolicy, AppletApprovalRequest, AppletGhostActorMode,
    AppletInstallAuthoringRequestBasis, AppletInstallIntent, AppletInstallPrepareRequestBody,
    AppletInstallPrepareResponseBody, AppletInstallRequestBody, AppletPackage,
    AppletRegistrationEpochEvidence, AppletRevokeRequestBody, InstallCapabilityGrantIntent,
};
use arkret_wire::{AppletRevokeMode, DidCoreId, ScopeRef, event_kind_str};
use glory::{Cage, Scope};
use serde_json::Value;

use crate::i18n::{tr, tr_args};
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

use garth::applet_configuration::{AppletFailure, RetryWindow};

use crate::transport::auth::ApiCallError;

fn now_ms() -> i64 {
    crate::clock::now_utc_millis().as_millisecond()
}
fn failure(error: &ApiCallError) -> AppletFailure {
    let status = crate::api_error::api_error_status_and_envelope(error.inner())
        .map(|(status, _)| status.as_u16());
    AppletFailure::classify(
        if error.is_auth_expired() {
            Some(401)
        } else {
            status
        },
        crate::api_error::retry_hint(error.inner()),
    )
}
fn wait_label(seconds: u64, preview: bool) -> String {
    tr_args(
        if preview {
            "applets.feedback.preview_rate_limited"
        } else {
            "applets.feedback.configure_rate_limited"
        },
        &[("seconds", seconds.to_string())],
    )
}
fn failure_label(error: &ApiCallError, preview: bool) -> String {
    match failure(error) {
        AppletFailure::Permission if !error.is_auth_expired() => tr(if preview {
            "applets.feedback.preview_forbidden"
        } else {
            "applets.feedback.configure_forbidden"
        }),
        AppletFailure::RateLimited(seconds) => wait_label(seconds, preview),
        AppletFailure::Conflict => tr(if preview {
            "applets.feedback.preview_conflict"
        } else {
            "applets.feedback.configure_conflict"
        }),
        _ if preview => tr_args(
            "applets.feedback.preview_failed",
            &[("error", error.display())],
        ),
        _ => error.display(),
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
    Waiting(u64),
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
            PreviewFailed(error) => failure_label(error, true),
            Waiting(seconds) => wait_label(*seconds, true),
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
    retry: Cage<RetryWindow>,
    trace_open_for: Cage<Option<(String, String)>>,
}
impl AppletPage {
    fn preview(self) {
        let retry = self.retry;
        if let Some(seconds) = retry.get().remaining(now_ms()) {
            self.install_status
                .revise(|v| *v = Some(AppletInstallFeedback::Waiting(seconds)));
            return;
        }
        let generation = self.context.session_generation.get();
        let session = self.context.active_account.get();
        let check = self.context.clone();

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
                                               if !check.session_matches(generation,&session) || !revision.is_alive() || revision.get_untracked() != started { return; }
                                               match result {
                                                   Ok((preview, intent, issuer, epoch_evidence)) => match garth::applet_configuration::approved_actions_from_plan(&preview.plan, &package) {
                                                       Ok(actions)
                                                           if preview.plan.effective_scope == effective_scope && actions == intent.approval_request.approve_actions
    =>
                                                       {
                                                           let scope_count = preview.plan.approved_scopes.len();
                                                           let digest = match preview.plan.compute_plan_digest() {
                                                               Ok(value) => value.to_string(),
                                                               Err(error) => {
                                                                   install_preview.revise(|value| *value = None);
                                                                   install_status.revise(|value| *value = Some(AppletInstallFeedback::InvalidPreview(error.to_string())));
                                                                   return;
                                                               }
                                                           };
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
                                                       retry.revise(|w|w.observe(now_ms(),failure(&err)));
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
                                                       plan_digest: snapshot.preview.plan.compute_plan_digest()?,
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
            retry: scope.cage(RetryWindow::default()),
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

    fn preview_decision_uses_status_instead_of_localized_text() {
        use super::{ApiCallError, AppletFailure, failure};
        let detail = "403 forbidden retry_after=12";
        let error =
            ApiCallError::Failed(anyhow::Error::new(crate::api_error::TransportClientError {
                status: reqwest::StatusCode::TOO_MANY_REQUESTS,
                error: arkret_sdk::Problem::new("rate_limited", 429, detail),
            }));
        assert_eq!(failure(&error), AppletFailure::RateLimited(5));
        assert_eq!(
            failure(&ApiCallError::Failed(anyhow::anyhow!(detail))),
            AppletFailure::Other
        );
    }
}

mod management;
use management::management_page;

mod inventory;
use inventory::{applet_inventory_surface, applet_service_ids, applet_services_surface};

mod service_contracts;
pub use service_contracts::classify_manifest_input;
use service_contracts::{
    applet_install_feedback, applet_registered_count, applet_value_label,
    build_formal_applet_install_events, observed_applet_body, observed_applet_event,
    registration_namespace_label,
};
