//! The independent Sidecar handshake. Realm creator transactions must
//! never be opened for a Sidecar; its accepted participant cut binds both the
//! private RFC 9420 state and the producer-signed Genesis.

use anyhow::Context as _;
use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureHttpBody, SidecarEnsureJournalEntry, SidecarEnsureResponseBody,
    SidecarMlsGenesisSubmission,
};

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
    let http = api.sdk_http_client()?;
    let key = format!("sidecar-genesis/{authority}/{device}/{group_id}");
    let frozen = state
        .read(|store| store.load_plain_local_data(&key))
        .map(|raw| serde_json::from_str::<SidecarEnsureJournalEntry>(&raw))
        .transpose()?;
    let forget = || {
        state.write(|store| {
            store.remove_plain_local_data(&key);
            store.begin_durable_flush()
        })
    };
    let submit = |request: SidecarEnsureJournalEntry| {
        let verified = submitter.verify_publication(request);
        let http = http.clone();
        async move {
            let verified = verified?;
            let event = &verified
                .body
                .mls_genesis_submission
                .as_ref()
                .context("Missing Sidecar MLS genesis")?
                .event;
            anyhow::ensure!(
                event.actor_id.as_account_id() == Some(authority)
                    && event.scope_ref.realm_id() == Some(&expected.sidecar.id),
                "Sidecar genesis target changed"
            );
            let current = match http.sidecar_ensure(&verified).await? {
                SidecarEnsureResponseBody::Committed { sidecar_view, .. }
                | SidecarEnsureResponseBody::Duplicate { sidecar_view, .. } => *sidecar_view,
                SidecarEnsureResponseBody::Existing { .. } => {
                    anyhow::bail!("Sidecar Genesis was not committed")
                }
            };
            anyhow::ensure!(
                current
                    .mls_context
                    .as_ref()
                    .is_some_and(|c| c.genesis_event_ref == event.event_id),
                "Sidecar Genesis acknowledgment differs from the signed original"
            );
            Ok::<_, anyhow::Error>(current)
        }
    };
    let view = if let Some(request) = &frozen {
        submit(request.clone()).await?
    } else {
        garth::sidecar_query::get(
            &http,
            authority,
            &expected.sidecar.id,
            Some(expected.sidecar.source_realm_id.as_str()),
        )
        .await?
    };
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
            if frozen.is_some() {
                forget()?.wait().await?;
            }
            trace_preparation_stage("genesis_existing_checkpoint_ready");
            return Ok(view);
        }
        let event = &frozen
            .as_ref()
            .and_then(|r| r.body.mls_genesis_submission.as_ref())
            .context("No local signed Sidecar genesis")?
            .event;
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
        forget()?.wait().await?;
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
            let device_authorization = submitter
                .mls_device_authorization(authority, device, None)
                .await?;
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
    let event = submitter
        .author_independent_events(vec![operation.into_intent()])
        .await?
        .pop()
        .context("Missing signed Sidecar genesis")?
        .into_event();
    let accepted = event.event_id.clone();
    let request = SidecarEnsureJournalEntry {
        idempotency_key: arkret_sdk::IdempotencyKey::new(crate::operation::uuid_v7())
            .map_err(anyhow::Error::msg)?,
        body: SidecarEnsureHttpBody {
            realm_id: Some(view.sidecar.id.clone()),
            mls_genesis_submission: Some(SidecarMlsGenesisSubmission {
                event,
                mls_group_state_material: summary.public_material(),
            }),
            ..Default::default()
        },
    };
    guard()?;
    let raw = serde_json::to_string(&request)?;
    let barrier = state.write(|store| {
        store.save_plain_local_data(key.clone(), raw);
        store.begin_durable_flush()
    })?;
    barrier.wait().await?;
    guard()?;
    let current = submit(request).await?;
    trace_preparation_stage("genesis_submit_finished");
    guard()?;
    genesis_binding(&current, authority)?;
    publish_genesis(state, &scope, &accepted).await?;
    forget()?.wait().await?;
    guard()?;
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
        let (claim_id, outcome) = if let Some(claim) = inline.iter().find(|item| {
            target_device.is_none()
                && Some(&item.agent) == target_actor.as_account_id()
                && item.endpoint == endpoint
        }) {
            anyhow::ensure!(
                claim.outcome.claim_receipt.expires_at > arkret_canonical::Timestamp::now(),
                "Sidecar claim expired"
            );
            (claim.token.clone(), claim.outcome.clone())
        } else {
            let claim_id = crate::mls_api_helpers::generate_mls_claim_request_token()?;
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
                    target_device.is_none().then_some(&view),
                )
                .await?;
            trace_preparation_stage("endpoint_claim_finished");
            (outcome.claim_request_token.to_string(), outcome)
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
