//! The independent Sidecar handshake. Realm creator transactions must
//! never be opened for a Sidecar; its accepted participant cut binds both the
//! private RFC 9420 state and the producer-signed Genesis.

pub(crate) mod device;

use anyhow::Context as _;
use arkret_models_collaboration::sidecar_operations::SidecarMlsGenesisSubmission;

use crate::runtime::input::StateStoreHandle;

#[inline(always)]
fn trace_preparation_stage(_stage: &'static str) {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(target: "sidecar", stage = _stage, "joint Sidecar preparation stage");
}

fn genesis_binding(
    view: &arkret_sdk::SidecarView,
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<arkret_sdk::MlsGovernanceBindingPayload> {
    view.validate()?;
    crate::sidecar::validate_sidecar_view(view)?;
    anyhow::ensure!(
        view.sidecar.controller_account_id == *authority
            && view.sidecar.state == arkret_sdk::SidecarState::Active,
        "Sidecar MLS requires its active exact controller Account"
    );
    arkret_sdk::MlsGovernanceBindingPayload::realm(view.sidecar.id.clone(), None, 0, 0, 0)
        .map_err(Into::into)
}

/// Persist the accepted reference only after the original submission engine
/// has verified the exact committed Genesis. The checkpoint is not ready at
/// the earlier in-memory mutation or outbound acceptance boundary.
pub(crate) async fn publish_genesis(
    state: &StateStoreHandle,
    scope: &arkret_sdk::ScopeRef,
    event_id: &arkret_sdk::EventId,
) -> anyhow::Result<()> {
    let barrier = state
        .write(|store| store.mark_mls_genesis_emitted_for_scope_with_event(scope, event_id))
        .map_err(anyhow::Error::msg)?;
    barrier.wait().await?;
    let durable = crate::mls::read_durable_checkpoint(state, scope).await?;
    anyhow::ensure!(
        durable.is_some_and(|checkpoint| {
            checkpoint.epoch == 0 && checkpoint.group_state_event_id.as_ref() == Some(event_id)
        }),
        "MLS Genesis reference has not become durable"
    );
    Ok(())
}

pub(crate) async fn activate_private_group(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    view: &arkret_sdk::SidecarView,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let guard: ReconciliationGuard = std::rc::Rc::new(move || fence.check());
    ensure_sidecar_mls_genesis(api, state, authority, device, view, &guard).await
}

async fn ensure_sidecar_mls_genesis(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::SidecarView,
    guard: &ReconciliationGuard,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    trace_preparation_stage("genesis_entered");
    guard()?;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: expected.sidecar.id.clone(),
    };
    let group_id = scope.canonical_mls_group_id()?;
    let lock_key = format!("{authority}|{device}|{group_id}");
    let lock = crate::mls::admission::mls_admission_authoring_lock(&lock_key);
    trace_preparation_stage("genesis_lock_wait");
    let _guard = lock.lock().await;
    trace_preparation_stage("genesis_lock_acquired");
    guard()?;
    // Only the journaled three-event founding unit can publish epoch zero.
    let view = garth::sidecar_query::get(
        &api.sdk_http_client()?,
        authority,
        &expected.sidecar.id,
        Some(expected.sidecar.source_realm_id.as_str()),
    )
    .await?;
    guard()?;
    anyhow::ensure!(
        view.sidecar == expected.sidecar
            && view.mls_context.genesis_event_ref == expected.mls_context.genesis_event_ref,
        "Sidecar current changed the exact handshake scope"
    );
    let context = &view.mls_context;
    anyhow::ensure!(
        context.mls_group_id == group_id,
        "private group has a different scope"
    );
    let checkpoint = state
        .read(|store| store.mls_checkpoint_for_scope_and_group(&scope, group_id.as_str()))
        .context("Sidecar requires this device's verified Welcome or recovery")?;
    anyhow::ensure!(
        checkpoint.group_state_event_id.is_some()
            && (checkpoint.epoch != 0
                || checkpoint.group_state_event_id.as_ref() == Some(&context.genesis_event_ref)),
        "private checkpoint does not match the accepted Genesis"
    );
    Ok(view)
}

type ReconciliationGuard = std::rc::Rc<dyn Fn() -> anyhow::Result<()>>;
use garth::sidecar_roster::{EndpointCut, SidecarRepairPlan, sidecar_repair_plan};

fn stage_sidecar_repair(
    owner_only: bool,
    force_rotation: bool,
    store: &crate::state::LocalStateStore,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    scope: &arkret_sdk::ScopeRef,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &EndpointCut,
    accepted: &arkret_sdk::MlsGovernanceBindingPayload,
    binding: &arkret_sdk::MlsGovernanceBindingPayload,
) -> anyhow::Result<Option<crate::mls::runtime::StagedMlsCommit>> {
    let checkpoint = store
        .mls_checkpoint_for_scope(scope)
        .ok_or_else(|| anyhow::anyhow!("Sidecar repair has no private checkpoint"))?;
    let secret = crate::mls::runtime::load_device_checkpoint_secret(secure, authority, device)?;
    let group = crate::mls::persistence::restore_envelope(&checkpoint, &secret, checkpoint.epoch)?;
    let plan = sidecar_repair_plan(
        owner_only,
        authority,
        device,
        &group.verified_leaf_bindings()?,
        expected,
        accepted,
        binding,
    )?;
    let removed = match plan {
        SidecarRepairPlan::Noop if force_rotation => Vec::new(),
        SidecarRepairPlan::Noop => return Ok(None),
        SidecarRepairPlan::Remove(indices) => indices,
        SidecarRepairPlan::Refresh => Vec::new(),
    };
    Ok(Some(
        crate::mls::runtime::build_endpoint_reconciliation_commit_with_binding(
            store, secure, scope, authority, device, &removed, binding,
        )
        .map_err(|error| anyhow::anyhow!(error.user_message()))?,
    ))
}

async fn reconcile_existing_sidecar_leaves(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    target: &arkret_sdk::SidecarView,
    force_owner_only: bool,
    guard: &ReconciliationGuard,
) -> anyhow::Result<Option<arkret_sdk::MlsGovernanceBindingPayload>> {
    let sidecar_id = &target.sidecar.id;
    guard()?;
    let request_epoch = crate::identity::device_directory::session_cache_epoch();
    let http = api.sdk_http_client()?;
    let view = garth::sidecar_query::get(&http, authority, sidecar_id, None).await?;
    guard()?;
    genesis_binding(&view, authority)?;
    anyhow::ensure!(
        view.sidecar == target.sidecar
            && view.current_permissions == target.current_permissions
            && view.mls_context.epoch == target.mls_context.epoch,
        "Sidecar transition changed before roster verification"
    );
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: sidecar_id.clone(),
    };
    let devices = crate::transport::keys::list_devices(&http).await?;
    guard()?;
    let controller_actor = arkret_sdk::ActorId::account(authority.clone());
    let mut expected: EndpointCut = devices
        .devices
        .iter()
        .filter(|d| {
            d.status == arkret_sdk::DeviceSummaryStatus::Active
                && d.verification_state == arkret_sdk::DeviceSummaryVerificationState::Verified
                && d.authorized_event_ref.is_some()
                && d.validate().is_ok()
        })
        .map(|d| {
            (
                controller_actor.clone(),
                arkret_sdk::MlsEndpointIdentity::human_device(
                    authority.principal_id.clone(),
                    d.device_id.clone(),
                ),
                d.authorized_event_ref.clone(),
            )
        })
        .collect();
    for recipient in view
        .current_permissions
        .iter()
        .flatten()
        .filter(|p| !force_owner_only && p.permission_commit_id.is_some())
    {
        anyhow::ensure!(
            recipient.agent_account_id.station_id == authority.station_id,
            "Sidecar Agent has another home Station"
        );
        let actor = arkret_sdk::ActorId::account(recipient.agent_account_id.clone());
        let endpoint = garth::agent_runtime::current_owned_agent_endpoint(
            &http,
            &actor,
            authority,
            &garth::SystemClock,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("Sidecar Agent is unavailable"))?;
        guard()?;
        expected.push((actor, endpoint, None));
    }
    trace_preparation_stage("roster_signed_current_started");
    let (current, current_source) = sidecar_snapshot_read(
        crate::realm_events_engine::verified_sidecar_mls_current(api, &scope)
            .await
            .map_err(anyhow::Error::from),
    )?;
    trace_preparation_stage("roster_signed_current_verified");
    let original_guard = &guard;
    let guard = || -> anyhow::Result<()> {
        original_guard()?;
        current_source.check_session()?;
        Ok(())
    };
    guard()?;
    // Authoring completion persists a private checkpoint before the hint
    // follower necessarily downloads its original Genesis/Commit. Repair
    // must acquire that verified native history before inspecting its binding.
    crate::realm_events_engine::refresh_sidecar_history(
        &http,
        authority,
        request_epoch,
        sidecar_id,
        state.clone(),
        || guard().is_ok(),
    )
    .await?;
    guard()?;
    // Another controller device may have advanced the accepted epoch while
    // this device was dormant. Downloaded originals do not install provider
    // state; consume the verified tail before attempting a new roster write.
    if state.read(|store| {
        store
            .mls_checkpoint_for_scope(&scope)
            .is_some_and(|checkpoint| checkpoint.epoch < current.epoch)
    }) {
        trace_preparation_stage("roster_private_tail_recovery_started");
        crate::mls::runtime::recover_remote_tail(api, state, authority, device, &scope)
            .await
            .map_err(anyhow::Error::msg)?;
        guard()?;
        trace_preparation_stage("roster_private_tail_recovery_finished");
    }
    let after = garth::sidecar_query::get(
        &http,
        authority,
        sidecar_id,
        Some(view.sidecar.source_realm_id.as_str()),
    )
    .await?;
    guard()?;
    genesis_binding(&after, authority)?;
    anyhow::ensure!(
        after.current_permissions == view.current_permissions
            && after.mls_context.epoch == current.epoch
            && after.mls_context.genesis_event_ref == current.genesis_event_ref
            && view.mls_context.genesis_event_ref == after.mls_context.genesis_event_ref,
        "Sidecar authority cut changed during roster repair"
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(secure.as_ref(), authority, device)?;
    let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(
        sidecar_id.clone(),
        Some(current.current_mls_commit_event_ref.clone()),
        current.epoch,
        current
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("MLS epoch overflow"))?,
        current.current_key_access_revision,
    )?;
    trace_preparation_stage("roster_history_check_started");
    let (staged, accepted) = state.read(|store| -> anyhow::Result<_> {
        let checkpoint = store
            .mls_checkpoint_for_scope(&scope)
            .ok_or_else(|| anyhow::anyhow!("Sidecar repair has no private checkpoint"))?;
        anyhow::ensure!(
            checkpoint.epoch == current.epoch
                && checkpoint.group_state_event_id.as_ref()
                    == Some(&current.current_mls_commit_event_ref),
            "Sidecar repair private base differs from signed current"
        );
        crate::mls::persistence::restore_envelope(&checkpoint, &secret, current.epoch)?;
        let (_, history) = store.verified_sidecar_inputs(view.sidecar.id.as_str())?;
        let full = history
            .get(sidecar_id.as_str())
            .and_then(|rows| {
                rows.iter().find(|row| {
                    row.event.event_id == current.current_mls_commit_event_ref
                        && row.event.scope_ref == scope
                })
            })
            .ok_or_else(|| {
                anyhow::anyhow!("Sidecar repair lacks the exact verified accepted MLS Event")
            })?;
        let accepted = match full.event.kind {
            arkret_sdk::EventKind::MlsGenesis => {
                serde_json::from_value::<arkret_sdk::MlsGenesisPayload>(serde_json::to_value(
                    &full.event.payload,
                )?)?
                .governance_binding
            }
            arkret_sdk::EventKind::MlsCommit => {
                serde_json::from_value::<arkret_sdk::MlsCommitPayload>(serde_json::to_value(
                    &full.event.payload,
                )?)?
                .governance_binding()
                .clone()
            }
            _ => anyhow::bail!("Sidecar current MLS Event has another kind"),
        };
        let staged = stage_sidecar_repair(
            force_owner_only
                || view
                    .current_permissions
                    .iter()
                    .flatten()
                    .all(|p| p.permission_commit_id.is_none()),
            force_owner_only,
            store,
            secure.as_ref(),
            &scope,
            authority,
            device,
            &expected,
            &accepted,
            &binding,
        )?;
        Ok((staged, accepted))
    })?;
    trace_preparation_stage("roster_history_check_finished");
    let Some(staged) = staged else {
        return Ok(Some(accepted));
    };
    guard()?;
    let operation = state
        .read(|store| {
            crate::mls::group_events::mls_commit_event_with_binding(
                store, authority, &staged, &binding,
            )
        })
        .map_err(anyhow::Error::msg)?;
    let submitter = api
        .event_submitter()?
        .with_authority(authority.clone())
        .with_state_store(state.clone());
    let authored = submitter.author_for_direct_submission(&operation).await?;
    guard()?;
    submitter
        .submit_mls_commit(
            authored,
            Vec::new(),
            device.clone(),
            Vec::new(),
            state,
            staged.public_material,
            staged.staged_checkpoint,
        )
        .await?;
    guard()?;
    Ok(None)
}

pub(crate) async fn switch_to_owner_only(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::SidecarView,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let guard: ReconciliationGuard = std::rc::Rc::new(move || fence.check());
    let id = &expected.sidecar.id;
    let group_id = expected.mls_context.mls_group_id.as_str();
    let lock = crate::mls::admission::mls_admission_authoring_lock(&format!(
        "{authority}|{device}|{group_id}"
    ));
    let _lock = lock.lock().await;
    guard()?;
    let submitter = api
        .event_submitter()?
        .with_authority(authority.clone())
        .with_state_store(state.clone());
    anyhow::ensure!(
        !submitter
            .has_pending_mls_admission_for_realm(id.as_str())
            .await?,
        "pending private MLS transition"
    );
    reconcile_existing_sidecar_leaves(api, state, authority, device, expected, true, &guard)
        .await?;
    guard()?;
    let http = api.sdk_http_client()?;
    crate::realm_events_engine::refresh_sidecar_history(
        &http,
        authority,
        crate::identity::device_directory::session_cache_epoch(),
        id,
        state.clone(),
        || guard().is_ok(),
    )
    .await?;
    let view = garth::sidecar_query::get(
        &http,
        authority,
        id,
        Some(expected.sidecar.source_realm_id.as_str()),
    )
    .await?;
    guard()?;
    anyhow::ensure!(
        view.mls_context.epoch > expected.mls_context.epoch && view.effective_endpoints.is_empty(),
        "private MLS membership has not converged"
    );
    Ok(view)
}

pub(crate) fn require_owner_roster(
    store: &crate::state::LocalStateStore,
    scope: &arkret_sdk::ScopeRef,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<()> {
    let checkpoint = store
        .mls_checkpoint_for_scope(scope)
        .context("private MLS checkpoint")?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(secure.as_ref(), authority, device)?;
    let group = crate::mls::persistence::restore_envelope(&checkpoint, &secret, checkpoint.epoch)?;
    let leaves = group.verified_leaf_bindings()?;
    anyhow::ensure!(!leaves.is_empty() && leaves.iter().all(|leaf|leaf.actor_id.as_account_id()==Some(authority)
        && matches!(&leaf.endpoint,arkret_sdk::MlsEndpointIdentity::HumanDevice{principal_id,..} if principal_id==&authority.principal_id)),
        "A private note requires a verified owner-only group");
    Ok(())
}

/// Withdraw obsolete endpoints, rotate the access cut, and add missing endpoints through the
/// existing durable atomic Commit/Welcome lane. The controller can send after
/// enqueue while Agent reads require durable consumption.
pub(crate) async fn reconcile_sidecar_mls(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::SidecarView,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    reconcile_sidecar_mls_with_guard(
        api,
        state,
        authority,
        device,
        expected,
        &[],
        std::rc::Rc::new(move || fence.check()),
    )
    .await
}

pub(crate) struct ConfirmedAgentClaim {
    pub endpoint: arkret_sdk::MlsEndpointIdentity,
    pub agent: arkret_sdk::AccountId,
    pub token: String,
    pub outcome: arkret_sdk::KeyPackagesClaimResponseBody,
}

pub(crate) async fn reconcile_sidecar_mls_with_guard(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::SidecarView,
    inline: &[ConfirmedAgentClaim],
    guard: ReconciliationGuard,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    retry_sidecar_preparation(
        &guard,
        || {
            reconcile_sidecar_mls_attempt(
                api,
                state,
                authority,
                device,
                expected,
                inline,
                guard.clone(),
            )
        },
        || crate::runtime_helpers::sleep_for(std::time::Duration::from_secs(2)),
    )
    .await
}

// A signed-current read can be temporarily unavailable while its governing
// cut moves. Retry only that typed response, never a rejected/unknown write.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
struct SidecarSnapshotReadUnavailable(anyhow::Error);

pub(crate) fn sidecar_snapshot_read<T>(result: anyhow::Result<T>) -> anyhow::Result<T> {
    result.map_err(|error| {
        let temporary = crate::api_error::api_error_status_and_envelope(&error).is_some_and(|(status, problem)|
            status.as_u16() == 503 && problem.diagnostic_code() == arkret_wire::ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE)
            || error.chain().any(|cause| matches!(cause.downcast_ref::<garth::Error>(),
                Some(garth::Error::Api { status: 503, error, .. }) if error.diagnostic_code() == arkret_wire::ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE));
        if temporary { anyhow::Error::new(SidecarSnapshotReadUnavailable(error)) } else { error }
    })
}

pub(crate) async fn retry_sidecar_preparation<T, F, Fut, W, Wait>(
    guard: &ReconciliationGuard,
    mut attempt: F,
    mut wait: W,
) -> anyhow::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
    W: FnMut() -> Wait,
    Wait: std::future::Future<Output = ()>,
{
    for cycle in 0..8 {
        guard()?;
        let result = attempt().await;
        guard()?;
        match result {
            Ok(value) => return Ok(value),
            Err(error) => {
                let temporary = error.chain().any(|cause| {
                    cause
                        .downcast_ref::<SidecarSnapshotReadUnavailable>()
                        .is_some()
                });
                if !temporary || cycle == 7 {
                    return Err(error);
                }
                wait().await;
                guard()?;
            }
        }
    }
    unreachable!("bounded preparation loop returns on its last attempt")
}

#[allow(clippy::too_many_arguments)]
async fn submit_single_add(
    submitter: &crate::event_submit::EventSubmitter,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    scope: &arkret_sdk::ScopeRef,
    binding: &arkret_sdk::MlsGovernanceBindingPayload,
    claim_id: &str,
    outcome: &arkret_sdk::KeyPackagesClaimResponseBody,
    guard: &dyn Fn() -> anyhow::Result<()>,
) -> anyhow::Result<arkret_sdk::EventId> {
    guard()?;
    let [claim] = outcome.claims.as_slice() else {
        anyhow::bail!("Expected one Sidecar endpoint")
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let draft = state
        .read(|store| {
            crate::mls::admission::build_admission_events_with_binding(
                store,
                secure.as_ref(),
                scope,
                authority,
                authority.principal_id.as_str(),
                device,
                claim,
                claim_id,
                &outcome.claim_receipt,
                Some(binding),
            )
        })
        .map_err(anyhow::Error::msg)?;
    let authored = submitter
        .author_for_direct_submission(&draft.commit)
        .await?;
    guard()?;
    let commit_id = authored.event().event_id.clone();
    trace_preparation_stage("endpoint_add_authored");
    let welcomes = (draft.welcomes)(authored.event()).map_err(anyhow::Error::msg)?;
    guard()?;
    anyhow::ensure!(
        welcomes.len() == 1
            && welcomes[0].recipient_endpoint == claim.endpoint
            && welcomes[0].recipient_actor_id == claim.actor_id
            && outcome.claim_receipt.expires_at > arkret_canonical::Timestamp::now(),
        "Sidecar Welcome target changed or claim expired"
    );
    submitter
        .submit_mls_commit(
            authored,
            welcomes,
            device.clone(),
            draft.authority_hints,
            state,
            draft.public_material,
            draft.staged_checkpoint,
        )
        .await?;
    trace_preparation_stage("endpoint_add_submitted");
    Ok(commit_id)
}

async fn reconcile_sidecar_mls_attempt(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::SidecarView,
    inline: &[ConfirmedAgentClaim],
    guard: ReconciliationGuard,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    trace_preparation_stage("reconciliation_entered");
    guard()?;
    let mut view = ensure_sidecar_mls_genesis(api, state, authority, device, expected, &guard)
        .await
        .context("Sidecar Genesis preparation failed")?;
    trace_preparation_stage("reconciliation_genesis_ready");
    guard()?;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: view.sidecar.id.clone(),
    };
    let group_id = scope.canonical_mls_group_id()?;
    let lock = crate::mls::admission::mls_admission_authoring_lock(&format!(
        "{authority}|{device}|{group_id}"
    ));
    trace_preparation_stage("reconciliation_lock_wait");
    let _guard = lock.lock().await;
    trace_preparation_stage("reconciliation_lock_acquired");
    guard()?;
    let http = api.sdk_http_client()?;
    let submitter = api
        .event_submitter()?
        .with_authority(authority.clone())
        .with_state_store(state.clone());
    trace_preparation_stage("mls_outbound_drain_started");
    submitter.drain_mls_outbound().await?;
    trace_preparation_stage("mls_outbound_drain_finished");
    guard()?;
    anyhow::ensure!(
        !submitter
            .has_pending_mls_admission_for_realm(view.sidecar.id.as_str())
            .await?,
        "an original durable MLS transition is still converging"
    );
    guard()?;
    trace_preparation_stage("roster_repair_started");
    reconcile_existing_sidecar_leaves(api, state, authority, device, &view, false, &guard).await?;
    trace_preparation_stage("roster_repair_finished");
    guard()?;
    view = garth::sidecar_query::get(
        &http,
        authority,
        &expected.sidecar.id,
        Some(expected.sidecar.source_realm_id.as_str()),
    )
    .await?;
    guard()?;
    genesis_binding(&view, authority)?;
    anyhow::ensure!(
        scope.realm_id() == Some(&view.sidecar.id)
            && view.current_permissions == expected.current_permissions,
        "Sidecar target cut changed its native scope"
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(secure.as_ref(), authority, device)
            .context("Sidecar checkpoint key is unavailable")?;
    // A device inventory proves account authorization, not consent to
    // enroll each sibling as a new reader of this private conversation.
    // Preserve existing eligible leaves in roster repair. Only the reviewed
    // Agent permissions supply targets for this Add path.
    let targets = view
        .current_permissions
        .iter()
        .flatten()
        .filter(|p| p.permission_commit_id.is_some())
        .map(|agent| agent.agent_account_id.clone())
        .collect::<Vec<_>>();
    for agent in targets {
        // Revalidate the exact scope and controller on each cut. A removed
        // Agent is never claimed from an earlier displayed desired set.
        view = garth::sidecar_query::get(
            &http,
            authority,
            &expected.sidecar.id,
            Some(expected.sidecar.source_realm_id.as_str()),
        )
        .await?;
        guard()?;
        genesis_binding(&view, authority)?;
        anyhow::ensure!(
            scope.realm_id() == Some(&view.sidecar.id)
                && view.current_permissions == expected.current_permissions,
            "Private audience or scope changed"
        );
        anyhow::ensure!(
            agent.station_id == authority.station_id
                && view
                    .current_permissions
                    .iter()
                    .flatten()
                    .any(|recipient| recipient.permission_commit_id.is_some()
                        && recipient.agent_account_id == agent),
            "Private Agent enrollment changed"
        );
        let target_actor = arkret_sdk::ActorId::account(agent.clone());
        let endpoint = garth::agent_runtime::current_owned_agent_endpoint(
            &http,
            &target_actor,
            authority,
            &garth::SystemClock,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("Sidecar Agent is unavailable"))?;
        guard()?;
        let checkpoint = state
            .read(|store| store.mls_checkpoint_for_scope_and_group(&scope, group_id.as_str()))
            .ok_or_else(|| anyhow::anyhow!("Sidecar has no local MLS checkpoint"))?;
        let group =
            crate::mls::persistence::restore_envelope(&checkpoint, &secret, checkpoint.epoch)
                .map_err(|error| anyhow::anyhow!(error.to_string()))
                .context("Sidecar private checkpoint could not be restored")?;
        if group
            .verified_leaf_bindings()
            .context("Sidecar local leaf bindings could not be verified")?
            .iter()
            .any(|leaf| leaf.actor_id == target_actor && leaf.endpoint == endpoint)
        {
            continue;
        }
        trace_preparation_stage("endpoint_signed_current_started");
        let (current, current_source) = sidecar_snapshot_read(
            crate::realm_events_engine::verified_sidecar_mls_current(api, &scope)
                .await
                .map_err(anyhow::Error::from),
        )
        .context("Sidecar signed MLS current could not be verified")?;
        trace_preparation_stage("endpoint_signed_current_verified");
        let original_guard = &guard;
        let guard = || -> anyhow::Result<()> {
            original_guard()?;
            current_source.check_session()?;
            Ok(())
        };
        guard()?;
        let after = garth::sidecar_query::get(
            &http,
            authority,
            &expected.sidecar.id,
            Some(expected.sidecar.source_realm_id.as_str()),
        )
        .await?;
        guard()?;
        genesis_binding(&after, authority)?;
        anyhow::ensure!(
            scope.realm_id() == Some(&after.sidecar.id)
                && after.current_permissions == view.current_permissions
                && after.mls_context.epoch == current.epoch
                && current.genesis_event_ref == after.mls_context.genesis_event_ref
                && checkpoint.epoch == current.epoch
                && checkpoint.group_state_event_id.as_ref()
                    == Some(&current.current_mls_commit_event_ref),
            "Sidecar participant cut or exact private base changed during MLS reconciliation"
        );
        let next_epoch = current
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Sidecar MLS epoch overflow"))?;
        let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(
            view.sidecar.id.clone(),
            Some(current.current_mls_commit_event_ref),
            current.epoch,
            next_epoch,
            current.current_key_access_revision,
        )?;
        let (claim_id, outcome) = if let Some(claim) = inline
            .iter()
            .find(|item| item.agent == agent && item.endpoint == endpoint)
        {
            anyhow::ensure!(
                claim.outcome.claim_receipt.expires_at > arkret_canonical::Timestamp::now(),
                "Sidecar claim expired"
            );
            trace_preparation_stage("endpoint_inline_claim_verified");
            (claim.token.clone(), claim.outcome.clone())
        } else {
            let claim_id = crate::mls_api_helpers::generate_mls_claim_request_token()?;
            let clients = crate::transport::EndpointClients::from_http(http.clone());
            trace_preparation_stage("endpoint_claim_started");
            let outcome = clients
                .mls()
                .claim_key_package(
                    agent.principal_id.as_str(),
                    &scope,
                    authority.principal_id.as_str(),
                    device.as_str(),
                    Some(authority.station_id.as_str()),
                    &claim_id,
                    None,
                    group_id.as_str(),
                    Some(&endpoint),
                    None,
                    None,
                    Some(&view),
                )
                .await?;
            trace_preparation_stage("endpoint_claim_finished");
            (
                outcome.claim_receipt.claim_request_token.to_string(),
                outcome,
            )
        };
        guard()?;
        anyhow::ensure!(
            outcome.claims.len() == 1,
            "Sidecar claim must return the exact requested endpoint"
        );
        let claim = &outcome.claims[0];
        anyhow::ensure!(
            crate::mls::governance_proof::claimed_actor_id(claim, &outcome.claim_receipt)
                .map_err(anyhow::Error::msg)?
                == target_actor,
            "Sidecar claim changed the complete Agent ActorId"
        );
        guard()?;
        let commit_id = submit_single_add(
            &submitter, state, authority, device, &scope, &binding, &claim_id, &outcome, &guard,
        )
        .await?;
        guard()?;
        // Roster repair must use the accepted post-Add epoch. Do not
        // substitute a concurrent writer's commit or a changed selection.
        let installed = garth::sidecar_query::get(
            &http,
            authority,
            &expected.sidecar.id,
            Some(expected.sidecar.source_realm_id.as_str()),
        )
        .await?;
        guard()?;
        genesis_binding(&installed, authority)?;
        anyhow::ensure!(
            installed.sidecar == view.sidecar
                && installed.current_permissions == expected.current_permissions
                && installed.mls_context.genesis_event_ref
                    == expected.mls_context.genesis_event_ref
                && installed.mls_context.epoch == next_epoch
                && state.read(|store| store
                    .mls_checkpoint_for_scope(&scope)
                    .is_some_and(|checkpoint| checkpoint.epoch == next_epoch
                        && checkpoint.group_state_event_id.as_ref() == Some(&commit_id))),
            "Sidecar Add or confirmed reader set changed before roster repair"
        );
        view = installed;
        trace_preparation_stage("endpoint_add_installed");
    }
    reconcile_existing_sidecar_leaves(api, state, authority, device, &view, false, &guard).await?;
    guard()?;
    // Recheck the owner audience and exact Add/Welcome delivery cut.
    garth::sidecar_query::get(
        &http,
        authority,
        &expected.sidecar.id,
        Some(expected.sidecar.source_realm_id.as_str()),
    )
    .await
    .map_err(Into::into)
}

#[cfg(test)]
pub(crate) mod tests;

/// Prepare and durably pin the creator epoch before sending the founding unit.
pub(crate) async fn prepare_founding_genesis(
    submitter: &crate::event_submit::EventSubmitter,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    create: &arkret_sdk::AuthoredEvent,
    main: &arkret_sdk::AuthoredEvent,
    fence: &crate::transport::auth::AuthoringSessionFence,
) -> anyhow::Result<SidecarMlsGenesisSubmission> {
    let id = &arkret_sdk::RealmId::from_event_id(&create.event_id);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: id.clone(),
    };
    let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(id.clone(), None, 0, 0, 0)?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        crate::mls::runtime::ensure_existing_account_mls_secret_durable(secure.as_ref(), authority)
            .await?;
    let summary = match state
        .read(|store| {
            crate::mls::runtime::initial_mls_checkpoint_summary_with_pinned_binding(
                store,
                secure.as_ref(),
                id.as_str(),
                authority,
                device,
                Some(id.clone()),
                Some(&binding),
            )
        })
        .map_err(|error| anyhow::anyhow!(error.user_message()))?
    {
        Some(summary) => summary,
        None => {
            anyhow::ensure!(
                state
                    .read(|store| store.mls_checkpoint_for_scope(&scope))
                    .is_none(),
                "Sidecar without accepted Genesis holds incompatible later private state"
            );
            // Directory notifications may fence the cached device root during
            // the earlier current/secret awaits. Resolve it before the pure
            // generation step and pin its exact accepted authorization.
            let device_authorization = submitter
                .mls_device_authorization(authority, device, None)
                .await?;
            fence.check()?;
            let (checkpoint, summary) = crate::mls::runtime::generate_creator_epoch_zero(
                &scope,
                authority,
                device,
                &binding,
                &secret,
                Some(&device_authorization),
            )
            .map_err(|error| anyhow::anyhow!(error.user_message()))?;
            let barrier = state.write(|store| {
                store
                    .save_mls_checkpoint_for_scope(&scope, checkpoint)
                    .map_err(anyhow::Error::msg)?;
                store.begin_durable_flush()
            })?;
            barrier.wait().await?;
            fence.check()?;
            summary
        }
    };
    fence.check()?;
    let operation = state.read(|store| {
        crate::mls::group_events::build_founding_sidecar_genesis(
            store, create, main, &summary, &binding,
        )
    })?;
    fence.check()?;
    trace_preparation_stage("genesis_submit_started");
    let event = submitter
        .author_independent_events(vec![operation.into_intent()])
        .await?
        .pop()
        .context("Missing signed Sidecar genesis")?
        .into_event();

    Ok(SidecarMlsGenesisSubmission {
        event,
        mls_group_state_material: summary.public_material(),
    })
}
