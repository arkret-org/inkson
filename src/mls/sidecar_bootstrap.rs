//! The independent Sidecar handshake. Realm creator transactions must
//! never be opened for a Sidecar; its accepted participant cut binds both the
//! private RFC 9420 state and the producer-signed Genesis.

use anyhow::Context as _;
use garth::OutboundQueueStore;

use crate::runtime::input::StateStoreHandle;

#[inline(always)]
fn trace_preparation_stage(_stage: &'static str) {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(target: "sidecar", stage = _stage, "joint Sidecar preparation stage");
}

pub(crate) async fn creator_device_authorization(
    submitter: &crate::event_submit::EventSubmitter,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<arkret_sdk::EventId> {
    submitter
        .event_proof_context(arkret_sdk::DigestSuite::Sha256)
        .await?;
    anyhow::ensure!(
        crate::secure_key_store::active_device_seed_scope()
            .is_some_and(|scope| { &scope.authority == authority && &scope.device_id == device }),
        "MLS creator device differs from the active authoring scope"
    );
    crate::identity::device_directory::cached_device_authorize_event_id(
        &authority.to_string(),
        device.as_str(),
    )
    .ok_or_else(|| anyhow::anyhow!("verified MLS creator device authorization is unavailable"))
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
    let digest = view.participant_authority.digest()?;
    arkret_sdk::MlsGovernanceBindingPayload::sidecar(view.sidecar.id.clone(), None, 0, 0, 0, digest)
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
    let submitter = api
        .event_submitter()?
        .with_authority(authority.clone())
        .with_state_store(state.clone());
    // A lost response must replay its original signed unit before any new
    // material is generated. No Sidecar creator-FSM record is opened here.
    trace_preparation_stage("genesis_outbound_drain_started");
    submitter.drain_outbound().await?;
    trace_preparation_stage("genesis_outbound_drain_finished");
    guard()?;
    let http = api.sdk_http_client()?;
    let view = garth::sidecar_query::get(
        &http,
        authority,
        &expected.sidecar.id,
        Some(expected.sidecar.source_realm_id.as_str()),
    )
    .await?;
    guard()?;
    anyhow::ensure!(
        view.participant_authority == expected.participant_authority,
        "Sidecar current changed the exact handshake scope"
    );
    let binding = genesis_binding(&view, authority)?;
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    trace_preparation_stage("genesis_secret_started");
    let secret =
        crate::mls::runtime::ensure_existing_account_mls_secret_durable(secure.as_ref(), authority)
            .await?;
    trace_preparation_stage("genesis_secret_finished");
    guard()?;

    if let Some(context) = &view.mls_context {
        anyhow::ensure!(
            context.mls_group_id == group_id,
            "accepted Sidecar Genesis names another scope-derived MLS group"
        );
        let accepted = context.genesis_event_ref.clone();
        let checkpoint = state
            .read(|store| store.mls_checkpoint_for_scope_and_group(&scope, group_id.as_str()))
            .ok_or_else(|| {
                anyhow::anyhow!("Sidecar requires this device's verified Welcome or recovery")
            })?;
        if checkpoint.group_state_event_id.is_some() {
            anyhow::ensure!(
                checkpoint.epoch != 0
                    || checkpoint.group_state_event_id.as_ref() == Some(&accepted),
                "local Sidecar Genesis differs from the accepted winner"
            );
            trace_preparation_stage("genesis_existing_checkpoint_ready");
            return Ok(view);
        }
        // Acceptance may have landed just before a crash interrupted local
        // publication. Recover only this vault's exact committed producer
        // unit, never bind arbitrary epoch-zero keys to a server reference.
        let vault = crate::outbound_store::InksonOutboundStore::open(
            authority,
            crate::outbound_store::OutboundLane::Standard,
        )?;
        let queued = vault
            .mutate_outbound(|queue| Ok(queue.snapshot().items))
            .await?;
        guard()?;
        let original = queued
            .iter()
            .find(|item| item.event_id() == &accepted)
            .ok_or_else(|| {
                anyhow::anyhow!("accepted Sidecar Genesis has no original local submission")
            })?;
        let event = original.submission.primary_event();
        let commit = original
            .commit()
            .ok_or_else(|| anyhow::anyhow!("Sidecar Genesis submission is not committed yet"))?;
        let transition =
            garth::mls::accepted_artifact::accepted_from_submission(event.clone(), commit.clone())
                .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            transition.effective_scope == scope
                && event.actor_id == arkret_sdk::ActorId::account(authority.clone()),
            "accepted Sidecar Genesis belongs to another scope or Account"
        );
        let payload: arkret_sdk::MlsGenesisPayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        let restored = state
            .read(|store| {
                crate::mls::runtime::initial_mls_checkpoint_summary_with_pinned_binding(
                    store,
                    secure.as_ref(),
                    view.sidecar.id.as_str(),
                    authority,
                    device,
                    Some(view.sidecar.id.clone()),
                    Some(&payload.governance_binding),
                )
            })
            .map_err(|error| anyhow::anyhow!(error.user_message()))?
            .ok_or_else(|| {
                anyhow::anyhow!("original Sidecar epoch-zero material is unavailable")
            })?;
        anyhow::ensure!(
            payload.group_info_ref.as_str()
                == format!(
                    "ak:blob:{}",
                    crate::canonical::sha256_digest(&restored.group_info_bytes)
                )
                && payload.ratchet_tree_ref.as_str()
                    == format!(
                        "ak:blob:{}",
                        crate::canonical::sha256_digest(&restored.ratchet_tree_bytes)
                    )
                && payload.creator_leaf_authority == restored.creator_leaf_authority,
            "accepted Sidecar Genesis does not bind the original private checkpoint"
        );
        trace_preparation_stage("genesis_recovery_publish_started");
        publish_genesis(state, &scope, &accepted).await?;
        trace_preparation_stage("genesis_recovery_publish_finished");
        guard()?;
        return Ok(view);
    }

    let summary = match state
        .read(|store| {
            crate::mls::runtime::initial_mls_checkpoint_summary_with_pinned_binding(
                store,
                secure.as_ref(),
                view.sidecar.id.as_str(),
                authority,
                device,
                Some(view.sidecar.id.clone()),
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
            let device_authorization =
                creator_device_authorization(&submitter, authority, device).await?;
            guard()?;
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
            guard()?;
            summary
        }
    };
    guard()?;
    let operation = state
        .write(|store| {
            crate::mls::group_events::build_creator_mls_genesis_event_for_sidecar_scope(
                store,
                view.sidecar.id.as_str(),
                &view.sidecar.id,
                authority.principal_id.as_str(),
                Some(&summary),
                &binding,
            )
        })
        .map_err(anyhow::Error::msg)?
        .ok_or_else(|| anyhow::anyhow!("Sidecar Genesis authoring returned no original unit"))?;
    guard()?;
    trace_preparation_stage("genesis_submit_started");
    let result = submitter
        .submit_genesis(&operation, summary.public_material())
        .await?;
    trace_preparation_stage("genesis_submit_finished");
    guard()?;
    let accepted = arkret_sdk::EventId::new(result.event_id)?;
    trace_preparation_stage("genesis_publish_started");
    publish_genesis(state, &scope, &accepted).await?;
    trace_preparation_stage("genesis_publish_finished");
    guard()?;
    let current = garth::sidecar_query::get(
        &http,
        authority,
        &view.sidecar.id,
        Some(view.sidecar.source_realm_id.as_str()),
    )
    .await?;
    guard()?;
    genesis_binding(&current, authority)?;
    anyhow::ensure!(
        current
            .mls_context
            .as_ref()
            .is_some_and(|c| c.genesis_event_ref == accepted),
        "Sidecar current has not converged to its accepted Genesis"
    );
    Ok(current)
}

type ReconciliationGuard = std::rc::Rc<dyn Fn() -> anyhow::Result<()>>;
use garth::sidecar_roster::{EndpointCut, SidecarRepairPlan, sidecar_repair_plan};

fn stage_sidecar_repair(
    mode: arkret_sdk::SidecarAudienceMode,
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
        mode,
        authority,
        device,
        &group.verified_leaf_bindings()?,
        expected,
        accepted,
        binding,
    )?;
    let removed = match plan {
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
    verify_only: bool,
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
        view.participant_authority == target.participant_authority
            && view.audience_state.audience_revision == target.audience_state.audience_revision,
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
    for recipient in view.participant_authority.agents() {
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
        after.participant_authority == view.participant_authority
            && after
                .mls_context
                .as_ref()
                .is_some_and(|c| c.epoch == current.epoch
                    && c.genesis_event_ref == current.genesis_event_ref
                    && view
                        .mls_context
                        .as_ref()
                        .is_some_and(|before| before.genesis_event_ref == c.genesis_event_ref)),
        "Sidecar authority cut changed during roster repair"
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(secure.as_ref(), authority, device)?;
    let binding = arkret_sdk::MlsGovernanceBindingPayload::sidecar(
        sidecar_id.clone(),
        Some(current.current_mls_commit_event_ref.clone()),
        current.epoch,
        current
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("MLS epoch overflow"))?,
        current.current_key_access_revision,
        view.participant_authority.digest()?,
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
            view.participant_authority.mode,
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
    anyhow::ensure!(
        !verify_only,
        "Solo rotation is not yet reflected in verified history"
    );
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

/// Withdraw obsolete endpoints, rotate the access cut, and add missing endpoints through the
/// existing durable atomic Commit/Welcome lane. Effective access stays pending until
/// the recipients have actually consumed their exact Welcome deliveries.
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
        std::rc::Rc::new(move || fence.check()),
    )
    .await
}

pub(crate) async fn reconcile_sidecar_mls_with_guard(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::SidecarView,
    guard: ReconciliationGuard,
) -> anyhow::Result<arkret_sdk::SidecarView> {
    retry_sidecar_preparation(
        &guard,
        || reconcile_sidecar_mls_attempt(api, state, authority, device, expected, guard.clone()),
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
            status.as_u16() == 503 && problem.code() == arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE)
            || error.chain().any(|cause| matches!(cause.downcast_ref::<garth::Error>(),
                Some(garth::Error::Api { status: 503, error, .. }) if error.code() == arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE));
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

async fn reconcile_sidecar_mls_attempt(
    api: &crate::transport::TransportClient,
    state: &StateStoreHandle,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    expected: &arkret_sdk::SidecarView,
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
    let accepted =
        reconcile_existing_sidecar_leaves(api, state, authority, device, &view, false, &guard)
            .await?;
    if view.participant_authority.mode == arkret_sdk::SidecarAudienceMode::Solo {
        // Never enter the Add lane during a solo rotation. Re-read the signed
        // current and private checkpoint after a write, including after restart.
        let accepted = match accepted {
            Some(binding) => binding,
            None => reconcile_existing_sidecar_leaves(
                api, state, authority, device, &view, true, &guard,
            )
            .await?
            .context("Solo rotation lacks a verified current binding")?,
        };
        guard()?;
        let read = || {
            garth::sidecar_query::get(
                &http,
                authority,
                &view.sidecar.id,
                Some(view.sidecar.source_realm_id.as_str()),
            )
        };
        let latest = read().await?;
        guard()?;
        anyhow::ensure!(
            latest.participant_authority == view.participant_authority
                && latest.audience_state.audience_revision == view.audience_state.audience_revision
                && latest.mls_context.as_ref().map(|m| &m.genesis_event_ref)
                    == view.mls_context.as_ref().map(|m| &m.genesis_event_ref),
            "Solo intent changed during rotation"
        );
        let Some(intent) = garth::sidecar_solo::confirmation(&latest, &accepted)? else {
            return Ok(latest);
        };
        let operation = crate::operation::LocalOperation::new(intent);
        let progress = submitter.submit_sdk_event(&operation).await?;
        guard()?;
        anyhow::ensure!(
            progress.is_committed(),
            "Solo confirmation awaiting durable acceptance"
        );
        crate::realm_events_engine::refresh_sidecar_history(
            &http,
            authority,
            crate::identity::device_directory::session_cache_epoch(),
            &view.sidecar.id,
            state.clone(),
            || guard().is_ok(),
        )
        .await?;
        guard()?;
        let confirmed = read().await?;
        guard()?;
        anyhow::ensure!(
            confirmed.participant_authority == latest.participant_authority
                && !confirmed.audience_state.confirmation_pending
                && confirmed
                    .mls_context
                    .as_ref()
                    .is_some_and(|m| m.epoch == accepted.next_epoch()),
            "Solo confirmation is not yet effective"
        );
        return Ok(confirmed);
    }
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
            && view.participant_authority == expected.participant_authority,
        "Sidecar target cut changed its native scope"
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(secure.as_ref(), authority, device)
            .context("Sidecar checkpoint key is unavailable")?;
    let devices = crate::transport::keys::list_devices(&http).await?;
    guard()?;
    state.read(|store| -> anyhow::Result<()> {
        if !view.participant_authority.agents().is_empty() {
            anyhow::ensure!(
                crate::sidecar::PersonalSidecarEnrollment::from_view(
                    &view,
                    Vec::new(),
                    String::new(),
                    store
                )?
                .is_none(),
                "Confirm the current private audience before granting key access"
            );
        }
        Ok(())
    })?;
    let mut targets = devices
        .devices
        .iter()
        .filter(|target| {
            target.device_id != *device
                && target.status == arkret_sdk::DeviceSummaryStatus::Active
                && target.verification_state == arkret_sdk::DeviceSummaryVerificationState::Verified
                && target.authorized_event_ref.is_some()
                && target.validate().is_ok()
        })
        .map(|target| {
            (
                authority.principal_id.clone(),
                Some(target.device_id.clone()),
            )
        })
        .collect::<Vec<_>>();
    targets.extend(
        view.participant_authority
            .agents()
            .iter()
            .map(|agent| (agent.agent_account_id.principal_id.clone(), None)),
    );
    for (agent, target_device) in targets {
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
                && view.participant_authority == expected.participant_authority,
            "Private audience or scope changed"
        );
        let endpoint = if let Some(target_device) = &target_device {
            // Re-check device lifecycle at this cut. A stale account inventory
            // cannot authorize a new leaf after revoke or generation fencing.
            let devices = crate::transport::keys::list_devices(&http).await?;
            guard()?;
            if !devices.devices.iter().any(|target| {
                target.device_id == *target_device
                    && target.status == arkret_sdk::DeviceSummaryStatus::Active
                    && target.verification_state
                        == arkret_sdk::DeviceSummaryVerificationState::Verified
                    && target.authorized_event_ref.is_some()
                    && target.validate().is_ok()
            }) {
                continue;
            }
            arkret_sdk::MlsEndpointIdentity::human_device(
                authority.principal_id.clone(),
                target_device.clone(),
            )
        } else {
            if !view.participant_authority.agents().iter().any(|recipient| {
                recipient.agent_account_id.principal_id == agent
                    && recipient.agent_account_id.station_id == authority.station_id
            }) {
                continue;
            }
            let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                agent.clone(),
                authority.station_id.clone(),
            ));
            let endpoint = garth::agent_runtime::current_owned_agent_endpoint(
                &http,
                &actor,
                authority,
                &garth::SystemClock,
            )
            .await?
            .ok_or_else(|| anyhow::anyhow!("Sidecar Agent is unavailable"))?;
            guard()?;
            endpoint
        };
        let checkpoint = state
            .read(|store| store.mls_checkpoint_for_scope_and_group(&scope, group_id.as_str()))
            .ok_or_else(|| anyhow::anyhow!("Sidecar has no local MLS checkpoint"))?;
        let group =
            crate::mls::persistence::restore_envelope(&checkpoint, &secret, checkpoint.epoch)
                .map_err(|error| anyhow::anyhow!(error.to_string()))
                .context("Sidecar private checkpoint could not be restored")?;
        let target_actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId {
            station_id: authority.station_id.clone(),
            principal_id: agent.clone(),
        });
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
                && after.participant_authority == view.participant_authority
                && after
                    .mls_context
                    .as_ref()
                    .is_some_and(|c| c.epoch == current.epoch)
                && current.genesis_event_ref.as_str()
                    == after
                        .mls_context
                        .as_ref()
                        .map(|c| c.genesis_event_ref.as_str())
                        .unwrap_or("")
                && checkpoint.epoch == current.epoch
                && checkpoint.group_state_event_id.as_ref()
                    == Some(&current.current_mls_commit_event_ref),
            "Sidecar participant cut or exact private base changed during MLS reconciliation"
        );
        let next_epoch = current
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Sidecar MLS epoch overflow"))?;
        let binding = arkret_sdk::MlsGovernanceBindingPayload::sidecar(
            view.sidecar.id.clone(),
            Some(current.current_mls_commit_event_ref),
            current.epoch,
            next_epoch,
            current.current_key_access_revision,
            view.participant_authority.digest()?,
        )?;
        let claim_id = crate::mls_api_helpers::generate_mls_claim_request_id()?;
        let clients = crate::transport::EndpointClients::from_http(http.clone());
        trace_preparation_stage("endpoint_claim_started");
        let outcome = clients
            .mls()
            .claim_key_package(
                agent.as_str(),
                &scope,
                authority.principal_id.as_str(),
                device.as_str(),
                Some(authority.station_id.as_str()),
                &claim_id,
                target_device.as_ref().map(|device| device.as_str()),
                group_id.as_str(),
                target_device.is_none().then_some(&endpoint),
                None,
                None,
            )
            .await?;
        trace_preparation_stage("endpoint_claim_finished");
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
        let draft = state
            .read(|store| {
                crate::mls::admission::build_admission_events_with_binding(
                    store,
                    secure.as_ref(),
                    &scope,
                    authority,
                    authority.principal_id.as_str(),
                    device,
                    claim,
                    &claim_id,
                    &outcome.claim_receipt,
                    Some(&binding),
                )
            })
            .map_err(anyhow::Error::msg)?;
        let authored = submitter
            .author_for_direct_submission(&draft.commit)
            .await?;
        guard()?;
        let welcomes = (draft.welcomes)(authored.event()).map_err(anyhow::Error::msg)?;
        guard()?;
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
        guard()?;
    }
    reconcile_existing_sidecar_leaves(api, state, authority, device, &view, false, &guard).await?;
    guard()?;
    // A controller current read reports actual recipient consume/readiness;
    // local staging or a successful Commit never substitutes for that gate.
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
pub(crate) mod tests {
    use arkret_sdk::{
        AccountId, ActorId, ArkretMlsGroup, ArkretMlsIdentity, DeviceId, DidCoreId, EventId,
        ScopeRef,
    };

    use super::*;
    use crate::secure_key_store::MemorySecureKeyStore;
    use crate::test_support as fixture;

    fn event(seed: u8) -> EventId {
        EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [seed; 32])
    }
    fn account(name: &str) -> AccountId {
        AccountId::new(
            DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )
    }
    fn agent(name: &str, seed: u8) -> ArkretMlsIdentity {
        ArkretMlsIdentity::new_test_agent(
            ActorId::account(account(name)),
            arkret_sdk::DidUrl::new(format!("did:web:{name}.example#runtime-{seed}")).unwrap(),
            event(seed),
            arkret_sdk::ArkretMlsSigner::from_ed25519_signing_key(
                ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
            ),
        )
        .unwrap()
    }
    struct RepairFixture {
        state: crate::state::LocalStateStore,
        secure: MemorySecureKeyStore,
        authority: AccountId,
        device: DeviceId,
        scope: ScopeRef,
        owner: ArkretMlsGroup,
        paused: ArkretMlsGroup,
        remaining: ArkretMlsGroup,
        revoked_device: Option<ArkretMlsGroup>,
        accepted: arkret_sdk::MlsGovernanceBindingPayload,
        base: EventId,
        genesis: EventId,
        expected: EndpointCut,
    }
    fn participant(name: &str, join: u8) -> arkret_sdk::SidecarParticipantAuthorityAgent {
        arkret_sdk::SidecarParticipantAuthorityAgent {
            agent_account_id: account(name),
            agent_join_event_ref: event(join),
            admission_generation: 1,
        }
    }
    fn binding(
        scope: &ScopeRef,
        authority: &AccountId,
        desired: &[arkret_sdk::SidecarParticipantAuthorityAgent],
        base: Option<EventId>,
        previous: u64,
        next: u64,
    ) -> arkret_sdk::MlsGovernanceBindingPayload {
        let ScopeRef::Realm {
            realm_id: sidecar_id,
        } = scope
        else {
            unreachable!()
        };
        arkret_sdk::MlsGovernanceBindingPayload::sidecar(
            sidecar_id.clone(),
            base,
            previous,
            next,
            0,
            arkret_sdk::sidecar_participant_authority_digest(
                sidecar_id,
                &arkret_sdk::RealmId::from_event_id(&event(51)),
                authority,
                &event(52),
                desired,
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn checkpoint(
        group: &ArkretMlsGroup,
        scope: &ScopeRef,
        secret: &str,
    ) -> garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
        let record = group.export_state_record().unwrap();
        garth::mls::checkpoint::encrypt_state(
            scope.realm_id().unwrap().as_str(),
            &record.group_id,
            record.epoch,
            &serde_json::to_vec(&record).unwrap(),
            secret,
            &[0x77; 16],
        )
    }
    fn fixture() -> RepairFixture {
        fixture_with_revoked_device(false)
    }
    fn fixture_with_revoked_device(add_revoked: bool) -> RepairFixture {
        let authority = account("controller");
        let device = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap();
        let scope = ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&event(60)),
        };
        let owner_identity = ArkretMlsIdentity::new_test_human_device(
            ActorId::account(authority.clone()),
            device.clone(),
        )
        .unwrap();
        let paused_identity = agent("paused", 31);
        let remaining_identity = agent("remaining", 32);
        let mut endpoints = vec![
            owner_identity.endpoint_identity(),
            paused_identity.endpoint_identity(),
            remaining_identity.endpoint_identity(),
        ];
        let desired = vec![participant("paused", 62), participant("remaining", 63)];
        let genesis = event(61);
        let mut owner = owner_identity
            .create_group_with_governance_binding(
                &scope,
                &binding(&scope, &authority, &desired, None, 0, 0),
            )
            .unwrap();
        owner
            .install_test_leaf_bindings(vec![endpoints[0].clone()])
            .unwrap();
        let first_binding = binding(&scope, &authority, &desired, Some(genesis.clone()), 0, 1);
        let first = owner
            .add_member_with_governance_binding(
                &fixture::claimed_mls_key_package(
                    paused_identity.key_package_record().unwrap(),
                    1_760_000_000_001,
                ),
                &first_binding,
            )
            .unwrap();
        let first_accepted = fixture::accepted_mls_commit_with_binding(
            ActorId::account(authority.clone()),
            &first.commit,
            (first_binding).clone(),
            63,
            owner
                .pending_public_group_state_bytes(&first.commit, &first_binding)
                .unwrap(),
        );
        owner
            .install_recovered_own_commit(&first_accepted, &genesis)
            .unwrap();
        owner
            .install_test_leaf_bindings(endpoints[..2].to_vec())
            .unwrap();
        let welcome = fixture::accepted_mls_welcome(
            &first.welcome,
            ActorId::account(account("paused")),
            &first_accepted,
            1_760_000_000_002,
        );
        let mut paused = ArkretMlsGroup::join_from_verified_welcome_delivery(
            paused_identity,
            &welcome,
            &first_accepted,
        )
        .unwrap();
        paused
            .install_test_leaf_bindings(endpoints[..2].to_vec())
            .unwrap();
        let second_binding = binding(
            &scope,
            &authority,
            &desired,
            Some(first_accepted.event.event_id.clone()),
            1,
            2,
        );
        let second = owner
            .add_member_with_governance_binding(
                &fixture::claimed_mls_key_package(
                    remaining_identity.key_package_record().unwrap(),
                    1_760_000_000_003,
                ),
                &second_binding,
            )
            .unwrap();
        let second_accepted = fixture::accepted_mls_commit_with_binding(
            ActorId::account(authority.clone()),
            &second.commit,
            (second_binding.clone()).clone(),
            64,
            owner
                .pending_public_group_state_bytes(&second.commit, &second_binding)
                .unwrap(),
        );
        let current1 = current(&scope, &genesis, &first_accepted.event.event_id, 1);
        owner
            .install_accepted_commit(&second_accepted, &current1)
            .unwrap();
        paused
            .install_accepted_commit(&second_accepted, &current1)
            .unwrap();
        paused
            .install_test_leaf_bindings(endpoints.clone())
            .unwrap();
        assert_eq!(paused.epoch(), owner.epoch());
        owner.install_test_leaf_bindings(endpoints.clone()).unwrap();
        let welcome2 = fixture::accepted_mls_welcome(
            &second.welcome,
            ActorId::account(account("remaining")),
            &second_accepted,
            1_760_000_000_004,
        );
        let mut remaining = ArkretMlsGroup::join_from_verified_welcome_delivery(
            remaining_identity,
            &welcome2,
            &second_accepted,
        )
        .unwrap();
        remaining
            .install_test_leaf_bindings(endpoints.clone())
            .unwrap();
        let mut base = second_accepted.event.event_id;
        let mut accepted_binding = second_binding;
        let mut revoked_device = None;
        if add_revoked {
            let identity = ArkretMlsIdentity::new_test_human_device(
                ActorId::account(authority.clone()),
                DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a9").unwrap(),
            )
            .unwrap();
            endpoints.push(identity.endpoint_identity());
            let next = binding(&scope, &authority, &desired, Some(base.clone()), 2, 3);
            let add = owner
                .add_member_with_governance_binding(
                    &fixture::claimed_mls_key_package(
                        identity.key_package_record().unwrap(),
                        1_760_000_000_005,
                    ),
                    &next,
                )
                .unwrap();
            let accepted = fixture::accepted_mls_commit_with_binding(
                ActorId::account(authority.clone()),
                &add.commit,
                (next.clone()).clone(),
                67,
                owner
                    .pending_public_group_state_bytes(&add.commit, &next)
                    .unwrap(),
            );
            let prior = current(&scope, &genesis, &base, 2);
            owner.install_accepted_commit(&accepted, &prior).unwrap();
            paused.install_accepted_commit(&accepted, &prior).unwrap();
            remaining
                .install_accepted_commit(&accepted, &prior)
                .unwrap();
            for group in [&mut owner, &mut paused, &mut remaining] {
                group.install_test_leaf_bindings(endpoints.clone()).unwrap();
            }
            let welcome = fixture::accepted_mls_welcome(
                &add.welcome,
                ActorId::account(authority.clone()),
                &accepted,
                1_760_000_000_006,
            );
            let mut revoked =
                ArkretMlsGroup::join_from_verified_welcome_delivery(identity, &welcome, &accepted)
                    .unwrap();
            revoked
                .install_test_leaf_bindings(endpoints.clone())
                .unwrap();
            revoked_device = Some(revoked);
            base = accepted.event.event_id;
            accepted_binding = next;
        }
        let secure = MemorySecureKeyStore::new();
        let secret =
            crate::mls::runtime::load_or_create_account_mls_secret(&secure, &authority).unwrap();
        let mut state = crate::state::isolated_store_for_tests("sidecar-roster-repair");
        state
            .install_accepted_mls_transition(&scope, checkpoint(&owner, &scope, &secret), &base)
            .unwrap();
        let expected = owner
            .verified_leaf_bindings()
            .unwrap()
            .into_iter()
            .filter(|leaf| leaf.actor_id != ActorId::account(account("paused")) &&
                !matches!(&leaf.endpoint, arkret_sdk::MlsEndpointIdentity::HumanDevice { device_id, .. }
                    if device_id.as_str().ends_with("0000000000a9")))
            .map(|leaf| (leaf.actor_id, leaf.endpoint, leaf.device_authorize_event_id))
            .collect();
        RepairFixture {
            state,
            secure,
            authority,
            device,
            scope,
            owner,
            paused,
            remaining,
            revoked_device,
            accepted: accepted_binding,
            base,
            genesis,
            expected,
        }
    }
    fn current(
        scope: &ScopeRef,
        genesis: &EventId,
        base: &EventId,
        epoch: u64,
    ) -> arkret_wire::MlsGroupValue {
        arkret_wire::MlsGroupValue {
            effective_scope: scope.clone(),
            genesis_event_ref: genesis.clone(),
            current_mls_commit_event_ref: base.clone(),
            epoch,
            cipher_suite: arkret_wire::NonEmptyString::new(
                "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            )
            .unwrap(),
            current_key_access_revision: 0,
            covered_key_access_revision: 0,
            public_tree_ref: arkret_sdk::BlobRef::new(format!(
                "ak:blob:sha256:{}",
                "33".repeat(32)
            ))
            .unwrap(),
        }
    }

    #[test]
    fn solo_rotation_removes_every_agent_and_revoked_device_without_adding_missing_devices() {
        let f = fixture_with_revoked_device(true);
        let mode = arkret_sdk::SidecarAudienceMode::Solo;
        let realm_id = f.scope.realm_id().unwrap().clone();
        let target = arkret_sdk::SidecarParticipantAuthorityPreimage {
            domain: arkret_sdk::SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.into(),
            realm_id: realm_id.clone(),
            source_realm_id: arkret_sdk::RealmId::from_event_id(&event(51)),
            controller_account_id: f.authority.clone(),
            controller_join_event_ref: None,
            desired_agents: None,
            mode,
            solo_intent_event_ref: Some(event(88)),
        };
        let next = arkret_sdk::MlsGovernanceBindingPayload::sidecar(
            realm_id,
            Some(f.base.clone()),
            3,
            4,
            0,
            target.digest().unwrap(),
        )
        .unwrap();
        let mut expected = f.expected.clone();
        let owner = ActorId::account(f.authority.clone());
        expected.retain(|(actor, ..)| actor == &owner);
        expected.push((
            owner.clone(),
            arkret_sdk::MlsEndpointIdentity::human_device(
                f.authority.principal_id.clone(),
                DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a8").unwrap(),
            ),
            Some(event(89)),
        ));
        let mut leaves = f.owner.verified_leaf_bindings().unwrap();
        let plan = |leaves: &[arkret_sdk::MlsVerifiedLeafBinding], allowed: &EndpointCut| {
            sidecar_repair_plan(
                mode,
                &f.authority,
                &f.device,
                leaves,
                allowed,
                &f.accepted,
                &next,
            )
        };
        assert!(plan(&leaves, &f.expected).is_err());
        assert_eq!(
            plan(&leaves, &expected).unwrap(),
            SidecarRepairPlan::Remove(vec![1, 2, 3])
        );
        leaves.retain(|leaf| leaf.leaf_index == 0);
        assert_eq!(
            plan(&leaves, &expected).unwrap(),
            SidecarRepairPlan::Refresh
        );
        let staged = stage_sidecar_repair(
            mode,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &expected,
            &f.accepted,
            &next,
        )
        .unwrap()
        .unwrap();
        let secret =
            crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
                .unwrap();
        let mut recovered =
            crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 3)
                .unwrap();
        let accepted = fixture::accepted_mls_commit_with_binding(
            owner.clone(),
            &staged.envelope,
            next,
            90,
            staged.public_material.clone(),
        );
        let previous = recovered.verified_leaf_bindings().unwrap();
        recovered
            .install_recovered_own_commit(&accepted, &f.base)
            .unwrap();
        crate::mls::governance_proof::install_post_transition_leaf_bindings(
            &mut recovered,
            &previous,
            &[],
        )
        .unwrap();
        assert_eq!(recovered.epoch(), 4);
        let roster = recovered.verified_leaf_bindings().unwrap();
        assert_eq!(roster.len(), 1);
        assert_eq!(roster[0].actor_id, owner);
    }

    #[test]
    pub(crate) fn sidecar_repair_actual_remove_rotates_and_excludes_paused_endpoint_after_restart()
    {
        let mut f = fixture();
        let next = binding(
            &f.scope,
            &f.authority,
            &[participant("remaining", 63)],
            Some(f.base.clone()),
            2,
            3,
        );
        let staged = stage_sidecar_repair(
            arkret_sdk::SidecarAudienceMode::Project,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &f.expected,
            &f.accepted,
            &next,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            f.state.mls_checkpoint_for_scope(&f.scope).unwrap().epoch,
            2,
            "staging is not acceptance"
        );
        let (info, tree) = f.owner.public_group_state_bytes().unwrap();
        let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            f.owner.group_id().as_str(),
            2,
        )
        .unwrap();
        tracker
            .process_public_handshake(
                &base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    staged.envelope.commit.as_str(),
                )
                .unwrap(),
            )
            .unwrap();
        let secret =
            crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
                .unwrap();
        let mut recovered =
            crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 2)
                .unwrap();
        assert_eq!(recovered.epoch(), 2);
        assert!(recovered.has_pending_commit());
        let accepted = fixture::accepted_mls_commit_with_binding(
            ActorId::account(f.authority.clone()),
            &staged.envelope,
            (next).clone(),
            66,
            staged.public_material.clone(),
        );
        recovered
            .install_recovered_own_commit(&accepted, &f.base)
            .unwrap();
        let base = current(&f.scope, &f.genesis, &f.base, 2);
        f.remaining
            .install_accepted_commit(&accepted, &base)
            .unwrap();
        let endpoints = f
            .expected
            .iter()
            .map(|(_, endpoint, _)| endpoint.clone())
            .collect::<Vec<_>>();
        recovered
            .install_test_leaf_bindings(endpoints.clone())
            .unwrap();
        f.remaining.install_test_leaf_bindings(endpoints).unwrap();
        f.remaining =
            ArkretMlsGroup::restore_test_codec_group(&f.remaining.export_state_record().unwrap())
                .unwrap();
        assert_eq!(f.paused.epoch(), 2);
        let leaves = recovered.verified_leaf_bindings().unwrap();
        assert_eq!(leaves.len(), 2);
        assert!(
            leaves
                .iter()
                .all(|leaf| leaf.actor_id != ActorId::account(account("paused")))
        );
        assert!(
            tracker
                .leaves()
                .unwrap()
                .iter()
                .all(|leaf| leaf.actor_id != ActorId::account(account("paused")))
        );
        let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
            "1.0",
            "application/json",
            arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
            f.scope.clone(),
            arkret_wire::event_kind_str::MESSAGE_CREATE,
            3,
            (accepted.event.event_id.clone()).clone(),
            recovered.local_content_sender_domain().unwrap(),
            arkret_sdk::EventContentRoutingContext::None,
            crate::test_support::content::material(
                &recovered,
                arkret_wire::event_kind_str::MESSAGE_CREATE,
                &(accepted.event.event_id.clone()),
            ),
        )
        .unwrap();
        let encrypted = recovered
            .encrypt_payload(header, b"after paused leaf removal")
            .unwrap();
        assert_eq!(
            f.remaining.decrypt_payload(&encrypted).unwrap(),
            b"after paused leaf removal"
        );
        f.paused.install_accepted_commit(&accepted, &base).unwrap();
        assert!(f.paused.decrypt_payload(&encrypted).is_err());
    }

    #[test]
    fn sidecar_repair_keeps_same_actor_active_endpoint_and_rejects_wrong_base_scope_or_author() {
        let mut f = fixture_with_revoked_device(true);
        let leaves = f.owner.verified_leaf_bindings().unwrap();
        let next = binding(
            &f.scope,
            &f.authority,
            &[participant("remaining", 63)],
            Some(f.base.clone()),
            3,
            4,
        );
        assert_eq!(
            sidecar_repair_plan(
                arkret_sdk::SidecarAudienceMode::Project,
                &f.authority,
                &f.device,
                &leaves,
                &f.expected,
                &f.accepted,
                &next
            )
            .unwrap(),
            SidecarRepairPlan::Remove(vec![1, 3])
        );
        let staged = stage_sidecar_repair(
            arkret_sdk::SidecarAudienceMode::Project,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &f.expected,
            &f.accepted,
            &next,
        )
        .unwrap()
        .unwrap();
        let (info, tree) = f.owner.public_group_state_bytes().unwrap();
        let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            f.owner.group_id().as_str(),
            3,
        )
        .unwrap();
        tracker
            .process_public_handshake(
                &base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    staged.envelope.commit.as_str(),
                )
                .unwrap(),
            )
            .unwrap();
        let accepted = fixture::accepted_mls_commit_with_binding(
            ActorId::account(f.authority.clone()),
            &staged.envelope,
            (next.clone()).clone(),
            68,
            staged.public_material.clone(),
        );
        let secret =
            crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
                .unwrap();
        let mut repaired =
            crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 3)
                .unwrap();
        repaired
            .install_recovered_own_commit(&accepted, &f.base)
            .unwrap();
        let endpoints = f
            .expected
            .iter()
            .map(|(_, endpoint, _)| endpoint.clone())
            .collect::<Vec<_>>();
        repaired
            .install_test_leaf_bindings(endpoints.clone())
            .unwrap();
        let base = current(&f.scope, &f.genesis, &f.base, 3);
        f.remaining
            .install_accepted_commit(&accepted, &base)
            .unwrap();
        f.remaining.install_test_leaf_bindings(endpoints).unwrap();
        let retained = repaired.verified_leaf_bindings().unwrap();
        assert_eq!(retained.len(), 2);
        assert!(retained.iter().any(
            |leaf| leaf.actor_id == ActorId::account(f.authority.clone())
                && leaf.endpoint
                    == arkret_sdk::MlsEndpointIdentity::human_device(
                        f.authority.principal_id.clone(),
                        f.device.clone()
                    )
        ));
        assert_eq!(
            tracker
                .leaves()
                .unwrap()
                .iter()
                .filter(|leaf| leaf.actor_id == ActorId::account(f.authority.clone()))
                .count(),
            1
        );
        let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
            "1.0",
            "application/json",
            arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
            f.scope.clone(),
            arkret_wire::event_kind_str::MESSAGE_CREATE,
            4,
            (accepted.event.event_id.clone()).clone(),
            repaired.local_content_sender_domain().unwrap(),
            arkret_sdk::EventContentRoutingContext::None,
            crate::test_support::content::material(
                &repaired,
                arkret_wire::event_kind_str::MESSAGE_CREATE,
                &(accepted.event.event_id.clone()),
            ),
        )
        .unwrap();
        let encrypted = repaired
            .encrypt_payload(header, b"exact active controller endpoint retained")
            .unwrap();
        assert_eq!(
            f.remaining.decrypt_payload(&encrypted).unwrap(),
            b"exact active controller endpoint retained"
        );
        let mut revoked = f.revoked_device.take().unwrap();
        revoked.install_accepted_commit(&accepted, &base).unwrap();
        assert!(revoked.decrypt_payload(&encrypted).is_err());
        let wrong = binding(
            &f.scope,
            &f.authority,
            &[participant("remaining", 63)],
            Some(event(90)),
            3,
            4,
        );
        assert!(
            stage_sidecar_repair(
                arkret_sdk::SidecarAudienceMode::Project,
                &f.state,
                &f.secure,
                &f.scope,
                &f.authority,
                &f.device,
                &f.expected,
                &f.accepted,
                &wrong
            )
            .is_err()
        );
        let scope = ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::from_event_id(&event(99)),
        };
        let wrong_scope = binding(
            &scope,
            &f.authority,
            &[participant("remaining", 63)],
            Some(f.base.clone()),
            3,
            4,
        );
        assert!(
            stage_sidecar_repair(
                arkret_sdk::SidecarAudienceMode::Project,
                &f.state,
                &f.secure,
                &f.scope,
                &f.authority,
                &f.device,
                &f.expected,
                &f.accepted,
                &wrong_scope
            )
            .is_err()
        );
        assert!(
            sidecar_repair_plan(
                arkret_sdk::SidecarAudienceMode::Project,
                &account("other"),
                &f.device,
                &leaves,
                &f.expected,
                &f.accepted,
                &next
            )
            .is_err()
        );
    }

    #[test]
    fn sidecar_repair_same_roster_changed_cut_authors_real_self_update() {
        let mut f = fixture();
        let expected = f
            .owner
            .verified_leaf_bindings()
            .unwrap()
            .into_iter()
            .map(|leaf| (leaf.actor_id, leaf.endpoint, leaf.device_authorize_event_id))
            .collect::<EndpointCut>();
        let old_secret = f
            .owner
            .export_secret("sidecar-repair-test", b"rotation", 32)
            .unwrap();
        let mut old_peer =
            ArkretMlsGroup::restore_test_codec_group(&f.paused.export_state_record().unwrap())
                .unwrap();
        let next = binding(
            &f.scope,
            &f.authority,
            &[participant("paused", 65), participant("remaining", 63)],
            Some(f.base.clone()),
            2,
            3,
        );
        let staged = stage_sidecar_repair(
            arkret_sdk::SidecarAudienceMode::Project,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &expected,
            &f.accepted,
            &next,
        )
        .unwrap()
        .unwrap();
        let (info, tree) = f.owner.public_group_state_bytes().unwrap();
        let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            f.owner.group_id().as_str(),
            2,
        )
        .unwrap();
        let old_leaves = tracker.leaves().unwrap();
        tracker
            .process_public_handshake(
                &base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    staged.envelope.commit.as_str(),
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(tracker.leaves().unwrap(), old_leaves);
        let accepted = fixture::accepted_mls_commit_with_binding(
            ActorId::account(f.authority.clone()),
            &staged.envelope,
            (next).clone(),
            69,
            staged.public_material.clone(),
        );
        let secret =
            crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
                .unwrap();
        let mut repaired =
            crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 2)
                .unwrap();
        repaired
            .install_recovered_own_commit(&accepted, &f.base)
            .unwrap();
        let base = current(&f.scope, &f.genesis, &f.base, 2);
        let endpoints = expected
            .iter()
            .map(|(_, endpoint, _)| endpoint.clone())
            .collect::<Vec<_>>();
        for group in [&mut repaired, &mut f.paused, &mut f.remaining] {
            if group.epoch() == 2 {
                group.install_accepted_commit(&accepted, &base).unwrap();
            }
            group.install_test_leaf_bindings(endpoints.clone()).unwrap();
            assert_eq!(group.epoch(), 3);
            assert_eq!(group.verified_leaf_bindings().unwrap().len(), 3);
        }
        let next_secret = repaired
            .export_secret("sidecar-repair-test", b"rotation", 32)
            .unwrap();
        assert!(old_secret.as_slice() != next_secret.as_slice());
        assert!(
            next_secret.as_slice()
                == f.remaining
                    .export_secret("sidecar-repair-test", b"rotation", 32)
                    .unwrap()
                    .as_slice()
        );
        let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
            "1.0",
            "application/json",
            arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
            f.scope.clone(),
            arkret_wire::event_kind_str::MESSAGE_CREATE,
            3,
            (accepted.event.event_id).clone(),
            repaired.local_content_sender_domain().unwrap(),
            arkret_sdk::EventContentRoutingContext::None,
            crate::test_support::content::material(
                &repaired,
                arkret_wire::event_kind_str::MESSAGE_CREATE,
                &(accepted.event.event_id),
            ),
        )
        .unwrap();
        let encrypted = repaired
            .encrypt_payload(header, b"same roster fresh authority cut")
            .unwrap();
        assert!(old_peer.decrypt_payload(&encrypted).is_err());
        assert_eq!(
            f.paused.decrypt_payload(&encrypted).unwrap(),
            b"same roster fresh authority cut"
        );
        assert_eq!(
            f.remaining.decrypt_payload(&encrypted).unwrap(),
            b"same roster fresh authority cut"
        );
    }

    #[test]
    fn sidecar_repair_matching_cut_is_noop_and_missing_endpoint_does_not_self_update() {
        let f = fixture();
        let leaves = f.owner.verified_leaf_bindings().unwrap();
        let mut expected = leaves
            .iter()
            .map(|leaf| {
                (
                    leaf.actor_id.clone(),
                    leaf.endpoint.clone(),
                    leaf.device_authorize_event_id.clone(),
                )
            })
            .collect::<EndpointCut>();
        assert!(
            stage_sidecar_repair(
                arkret_sdk::SidecarAudienceMode::Project,
                &f.state,
                &f.secure,
                &f.scope,
                &f.authority,
                &f.device,
                &expected,
                &f.accepted,
                &f.accepted
            )
            .unwrap()
            .is_none()
        );
        expected.push((
            ActorId::account(account("new-agent")),
            agent("new-agent", 35).endpoint_identity(),
            None,
        ));
        let next = binding(
            &f.scope,
            &f.authority,
            &[
                participant("paused", 62),
                participant("remaining", 63),
                participant("new-agent", 66),
            ],
            Some(f.base.clone()),
            2,
            3,
        );
        assert!(
            stage_sidecar_repair(
                arkret_sdk::SidecarAudienceMode::Project,
                &f.state,
                &f.secure,
                &f.scope,
                &f.authority,
                &f.device,
                &expected,
                &f.accepted,
                &next
            )
            .unwrap()
            .is_none()
        );
    }
    fn snapshot_unavailable() -> anyhow::Error {
        sidecar_snapshot_read::<()>(Err(anyhow::Error::new(garth::Error::Api {
            status: 503,
            error: Box::new(arkret_sdk::Problem::from_code(
                arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
                "temporary cut read",
            )),
            retry_after: None,
        })))
        .unwrap_err()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sidecar_prepare_typed_snapshot_retry_executes_real_add_against_fresh_cut() {
        let f = fixture();
        let mut owner = f.owner;
        let new_agent = agent("new-desired", 73);
        let key_package = fixture::claimed_mls_key_package(
            new_agent.key_package_record().unwrap(),
            1_760_000_000_007,
        );
        let next = binding(
            &f.scope,
            &f.authority,
            &[
                participant("paused", 62),
                participant("remaining", 63),
                participant("new-desired", 74),
            ],
            Some(f.base.clone()),
            2,
            3,
        );
        let mut attempts = 0;
        let mut claims = 0;
        let mut waits = 0;
        let guard: ReconciliationGuard = std::rc::Rc::new(|| Ok(()));
        let envelope = retry_sidecar_preparation(
            &guard,
            || {
                attempts += 1;
                std::future::ready(if attempts == 1 {
                    Err(snapshot_unavailable())
                } else {
                    claims += 1;
                    owner
                        .add_member_with_governance_binding(&key_package, &next)
                        .map(|result| result.commit)
                        .map_err(anyhow::Error::from)
                })
            },
            || {
                waits += 1;
                std::future::ready(())
            },
        )
        .await
        .unwrap();
        assert_eq!((attempts, claims, waits), (2, 1, 1));
        assert!(owner.has_pending_commit());
        assert_eq!(owner.epoch(), 2, "retry authoring is not acceptance");
        let (info, tree) = f.remaining.public_group_state_bytes().unwrap();
        let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            owner.group_id().as_str(),
            2,
        )
        .unwrap();
        tracker
            .process_public_handshake(
                &base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    envelope.commit.as_str(),
                )
                .unwrap(),
            )
            .unwrap();
        assert!(
            tracker
                .leaves()
                .unwrap()
                .iter()
                .any(|leaf| leaf.actor_id == ActorId::account(account("new-desired")))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sidecar_prepare_retry_is_bounded_and_never_retries_unknown_write_outcomes() {
        let guard: ReconciliationGuard = std::rc::Rc::new(|| Ok(()));
        let mut attempts = 0;
        let mut waits = 0;
        assert!(
            retry_sidecar_preparation(
                &guard,
                || {
                    attempts += 1;
                    std::future::ready(Err::<(), _>(snapshot_unavailable()))
                },
                || {
                    waits += 1;
                    std::future::ready(())
                }
            )
            .await
            .is_err()
        );
        assert_eq!((attempts, waits), (8, 7));
        for (status, code) in [
            (
                403,
                arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
            ),
            (
                503,
                arkret_sdk::error_codes::ErrorCode::TEMPORARILY_UNAVAILABLE,
            ),
        ] {
            let mut attempts = 0;
            assert!(
                retry_sidecar_preparation(
                    &guard,
                    || {
                        attempts += 1;
                        std::future::ready(sidecar_snapshot_read::<()>(Err(anyhow::Error::new(
                            garth::Error::Api {
                                status,
                                error: Box::new(arkret_sdk::Problem::from_code(
                                    code,
                                    "not a retryable snapshot read",
                                )),
                                retry_after: None,
                            },
                        ))))
                    },
                    || async {
                        panic!("must not retry non-snapshot refusal");
                    }
                )
                .await
                .is_err()
            );
            assert_eq!(attempts, 1);
        }
        let mut f = fixture();
        let pending = f
            .owner
            .self_update_commit_with_governance_binding(&binding(
                &f.scope,
                &f.authority,
                &[participant("paused", 75), participant("remaining", 63)],
                Some(f.base),
                2,
                3,
            ))
            .unwrap();
        let before = f.owner.export_state_record().unwrap();
        let mut attempts = 0;
        assert!(
            retry_sidecar_preparation(
                &guard,
                || {
                    attempts += 1;
                    std::future::ready(Err::<(), _>(anyhow::anyhow!(
                        "response lost after potential authority acceptance"
                    )))
                },
                || async {
                    panic!("unknown write must replay original unit, not retry authoring");
                }
            )
            .await
            .is_err()
        );
        assert_eq!(attempts, 1);
        assert!(f.owner.has_pending_commit());
        let mut after = f.owner.export_state_record().unwrap();
        // Export refreshes only its observation timestamp. Compare every
        // identity and exact private-snapshot byte, including pending digest,
        // ratchets and Signal nonce, without treating wall time as MLS state.
        after.updated_at = before.updated_at;
        assert!(after == before);
        assert_eq!(pending.epoch, 3);
        let mut attempts = 0;
        assert!(
            retry_sidecar_preparation(
                &guard,
                || {
                    attempts += 1;
                    std::future::ready(Err::<(), _>(anyhow::Error::new(garth::Error::Api {
                        status: 503,
                        error: Box::new(arkret_sdk::Problem::from_code(
                            arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
                            "unclassified submit outcome",
                        )),
                        retry_after: None,
                    })))
                },
                || async {
                    panic!("write-side 503 must not masquerade as read retry");
                }
            )
            .await
            .is_err()
        );
        assert_eq!(attempts, 1);
    }
}
