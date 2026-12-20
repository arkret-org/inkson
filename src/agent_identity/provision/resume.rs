//! Resume the same durable units through the normal authenticated APIs.

use super::*;
use crate::transport::auth::{
    AuthoringSessionFence, with_authed_api, with_authed_sdk_client, with_event_submitter,
};

fn ceremony_gate(authority: &AccountId) -> anyhow::Result<std::sync::Arc<tokio::sync::Mutex<()>>> {
    type Gates = std::collections::BTreeMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>;
    static GATES: std::sync::OnceLock<std::sync::Mutex<Gates>> = std::sync::OnceLock::new();
    let key = crate::secure_key_store::account_id_storage_digest(authority)?;
    let mut gates = GATES
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow::anyhow!("Agent ceremony gate lock poisoned"))?;
    gates.retain(|_, gate| gate.strong_count() > 0);
    if let Some(gate) = gates.get(&key).and_then(std::sync::Weak::upgrade) {
        return Ok(gate);
    }
    let gate = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    gates.insert(key, std::sync::Arc::downgrade(&gate));
    Ok(gate)
}

fn check_holder(record: &ProvisionCeremony, fence: &AuthoringSessionFence) -> anyhow::Result<()> {
    fence.check()?;
    let scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| anyhow::anyhow!("Agent recovery needs its original device authority"))?;
    anyhow::ensure!(
        scope.authority == record.authority && scope.device_id == record.device_id,
        "Agent recovery belongs to another complete Account or device"
    );
    record.validate()
}

async fn commit(
    record: &ProvisionCeremony,
    credential: &str,
    fence: &AuthoringSessionFence,
) -> anyhow::Result<AgentProvisionComplete> {
    check_holder(record, fence)?;
    let body = record
        .authored
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Agent ceremony has no frozen commit"))?
        .commit
        .clone();
    let owned = record.clone();
    let check = fence.clone();
    let outcome = crate::runtime::boxed_future_from(|| {
        with_authed_sdk_client(
            &record.principal_endpoint,
            credential.to_owned(),
            move |http| async move {
                check_holder(&owned, &check)?;
                let actor = arkret_sdk::ActorId::account(owned.authority.clone());
                let producer = check.signer.publication_context(&actor)?;
                let verified =
                    arkret_sdk::VerifiedSubmission::verify(body, |_| Ok(producer.clone()))?;
                Ok(http
                    .agent_provision(&verified, &owned.idempotency_key)
                    .await?)
            },
        )
    })
    .await
    .map_err(|error| error.into_inner())?;
    check_holder(record, fence)?;
    let mut accepted = record.clone();
    accepted.outcome = Some(outcome.clone());
    accepted.validate()?;
    Ok(outcome)
}

pub(crate) fn resume_ceremony(
    record: ProvisionCeremony,
    evidence: crate::state::RecoveryMaterialEvidence,
    credential: String,
) -> impl std::future::Future<Output = anyhow::Result<AgentProvisionComplete>> {
    // Keep the durable ceremony's poll frame out of every UI and retry caller.
    crate::runtime::boxed_future_from(|| resume_ceremony_inner(record, evidence, credential))
}

async fn resume_ceremony_inner(
    mut record: ProvisionCeremony,
    evidence: crate::state::RecoveryMaterialEvidence,
    credential: String,
) -> anyhow::Result<AgentProvisionComplete> {
    let gate = ceremony_gate(&record.authority)?;
    let _serial = gate.lock().await;
    let vault = crate::outbound_store::InksonOutboundStore::open(
        &record.authority,
        crate::outbound_store::OutboundLane::Standard,
    )?;
    record = vault
        .agent_provision_record(&record.authority, &record.operation_id)
        .await?;
    let fence = AuthoringSessionFence::capture()?;
    check_holder(&record, &fence)?;
    anyhow::ensure!(
        evidence.account_id == record.authority
            && evidence.device_id == record.device_id
            && evidence.principal_did == record.controller_did
            && evidence.controller_authority.as_ref() == Some(&record.authority),
        "Agent recovery lacks the original complete controller evidence"
    );
    anyhow::ensure!(
        record.authored.as_ref().is_none_or(
            |authored| authored.controller_realm_id == evidence.principal_control_realm_id
        ),
        "Agent recovery does not match the original controller PCR"
    );
    let base = record.principal_endpoint.clone();
    if let Some(failure) = &record.terminal_failure {
        anyhow::bail!(
            "Agent provision ceremony permanently stopped with {}: {}",
            failure.problem.code(),
            failure.problem.detail
        );
    }
    if let Some(outcome) = record.outcome.clone() {
        crate::runtime::boxed_future_from(|| finish_profile(record, &vault, &credential, &fence))
            .await?;
        return Ok(outcome);
    }
    if record.authored.is_none() {
        let store = crate::secure_key_store::default_secure_key_store("inkson");
        super::super::store_keys_durable(store.as_ref(), &record.inception.did, &record.keys)
            .await?;
        check_holder(&record, &fence)?;
        let did = Did::new(record.inception.did.clone())?;
        let agent_id = arkret_sdk::project_did_to_core_id(&did)?;
        let resolution = initial_resolution(&did);
        let verified = evidence.clone();
        let owned = record.clone();
        let check = fence.clone();
        crate::runtime::boxed_future_from(|| {
            with_authed_api(&base, credential.clone(), move |api| async move {
                check_holder(&owned, &check)?;
                crate::recovery_flow::verify_recovery_authority_evidence(&api, &verified).await
            })
        })
        .await
        .map_err(|error| anyhow::anyhow!(error.display()))?;
        check_holder(&record, &fence)?;
        let owned = record.clone();
        let birth_id = agent_id.clone();
        let check = fence.clone();
        let genesis = crate::runtime::boxed_future_from(|| {
            with_event_submitter(&base, credential.clone(), move |submitter| async move {
                check_holder(&owned, &check)?;
                let describe = submitter.service_describe().await?;
                check_holder(&owned, &check)?;
                let digest = arkret_signatures::agent::agent_requested_scope_digest(
                    &birth_id,
                    &owned.authority.principal_id,
                    &owned.requested_scope,
                )?;
                let key = ed25519_dalek::SigningKey::from_bytes(&*owned.keys.binding_seed()?);
                let steps = crate::event_builders::build_agent_pcr_bootstrap_steps(
                    resolution,
                    &owned.authority,
                    describe.trust_domain.clone(),
                    &digest,
                    &key,
                )?;
                submitter
                    .author_event_unit(steps)
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("frozen Agent genesis is missing"))
            })
        })
        .await
        .map_err(|error| anyhow::anyhow!(error.display()))?;
        check_holder(&record, &fence)?;
        let digest = arkret_signatures::agent::agent_requested_scope_digest(
            &agent_id,
            &record.authority.principal_id,
            &record.requested_scope,
        )?;
        let draft = arkret_event_draft::bootstrap::build_agent_provision_intent(
            &record.authority.principal_id,
            &evidence.principal_control_realm_id,
            &agent_id,
            &genesis.require_realm_id()?,
            &record.slug,
            &digest,
            arkret_models_identity::handle::HandleVisibility::Private,
            None,
            arkret_event_draft::bootstrap::AgentProvisionIntentOptions {
                controller_station_id: record.authority.station_id.clone(),
                created_at: crate::clock::now_utc(),
            },
        )?;
        let intent = arkret_event_draft::EventIntent::from_authored(&draft);
        let controller_create = evidence.pcr_genesis_unit.create().clone();
        let owned = record.clone();
        let check = fence.clone();
        let provision = crate::runtime::boxed_future_from(|| {
            with_event_submitter(&base, credential.clone(), move |submitter| async move {
                check_holder(&owned, &check)?;
                let events = submitter.author_independent_events(vec![intent]).await?;
                check_holder(&owned, &check)?;
                submitter.prepare_authority_authored_self_principal_submission(
                    events
                        .first()
                        .ok_or_else(|| anyhow::anyhow!("frozen provision is missing"))?,
                    &controller_create,
                )
            })
        })
        .await
        .map_err(|error| anyhow::anyhow!(error.display()))?;
        check_holder(&record, &fence)?;
        let mut next = record.clone();
        next.authored = Some(AuthoredProvision {
            controller_realm_id: evidence.principal_control_realm_id,
            commit: AgentProvisionRequestBody {
                agent_id,
                did: arkret_wire::DidKey::new(did.as_str()).map_err(anyhow::Error::msg)?,
                principal_control_realm_id: genesis.require_realm_id()?,
                slug: record.slug.clone(),
                requested_scope: record.requested_scope.clone(),
                provision_event: provision,
                genesis_event: arkret_wire::EventAdmissionSubmission::new(genesis.event().clone()),
            },
        });
        record = crate::runtime::boxed_future_from(|| vault.advance_agent_provision(&record, next))
            .await?;
    }
    let prior_attempts = record.attempts;
    let mut attempted = record.clone();
    attempted.attempts = attempted.attempts.saturating_add(1);
    record =
        crate::runtime::boxed_future_from(|| vault.advance_agent_provision(&record, attempted))
            .await?;
    let outcome = match crate::runtime::boxed_future_from(|| commit(&record, &credential, &fence))
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            if let Some((status, problem)) = crate::api_error::api_error_status_and_envelope(&error)
            {
                let evidence = std::collections::BTreeMap::from([(
                    "idempotency_key".to_owned(),
                    serde_json::Value::String(record.idempotency_key.as_str().to_owned()),
                )]);
                if let crate::outbound_store::OutboundOperationFailureClass::TerminalStop {
                    manual_action,
                } = crate::outbound_store::classify_outbound_operation_error(
                    arkret_wire::ServiceOperationId::SelfAgentCommandProvisionV1,
                    "session_grant",
                    Some((status.as_u16(), problem)),
                    &evidence,
                    prior_attempts,
                ) && problem.validate().is_ok()
                {
                    let mut stopped = record.clone();
                    stopped.terminal_failure = Some(super::ProvisionTerminalFailure {
                        http_status: status.as_u16(),
                        problem: problem.clone(),
                        manual_action: manual_action.map(str::to_owned),
                    });
                    let _ = crate::runtime::boxed_future_from(|| {
                        vault.advance_agent_provision(&record, stopped)
                    })
                    .await;
                }
            }
            return Err(error);
        }
    };
    check_holder(&record, &fence)?;
    let mut next = record.clone();
    next.outcome = Some(outcome.clone());
    record =
        crate::runtime::boxed_future_from(|| vault.advance_agent_provision(&record, next)).await?;
    crate::runtime::boxed_future_from(|| finish_profile(record, &vault, &credential, &fence))
        .await?;
    Ok(outcome)
}

async fn finish_profile(
    mut record: ProvisionCeremony,
    vault: &crate::outbound_store::InksonOutboundStore,
    credential: &str,
    fence: &AuthoringSessionFence,
) -> anyhow::Result<()> {
    check_holder(&record, fence)?;
    if record.avatar_blob_ref.is_none() || record.profile_commit.is_some() {
        return Ok(());
    }
    if record.profile_event.is_none() {
        let owned = record.clone();
        let check = fence.clone();
        let event = crate::runtime::boxed_future_from(|| {
            with_event_submitter(
                &record.principal_endpoint,
                credential.to_owned(),
                move |submitter| async move {
                    check_holder(&owned, &check)?;
                    let events = submitter
                        .author_independent_events(vec![owned.profile_intent()?])
                        .await?;
                    check_holder(&owned, &check)?;
                    events
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("Agent profile authoring returned no Event"))
                },
            )
        })
        .await
        .map_err(|error| anyhow::anyhow!(error.display()))?;
        check_holder(&record, fence)?;
        let mut next = record.clone();
        next.profile_event = Some(event);
        record = crate::runtime::boxed_future_from(|| vault.advance_agent_provision(&record, next))
            .await?;
    }
    let owned = record.clone();
    let check = fence.clone();
    let commit = crate::runtime::boxed_future_from(|| {
        with_event_submitter(
            &record.principal_endpoint,
            credential.to_owned(),
            move |submitter| async move {
                check_holder(&owned, &check)?;
                let event = owned
                    .profile_event
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("Agent avatar lost its signed original"))?;
                let result = submitter
                    .submit_signed_sdk_events_in_order(std::slice::from_ref(event))
                    .await?;
                check_holder(&owned, &check)?;
                let result = result
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("Agent profile returned no result"))?;
                anyhow::ensure!(
                    result.is_committed() && result.event_id == event.event_id.as_str(),
                    "Agent profile is not exactly accepted"
                );
                result
                    .commit
                    .ok_or_else(|| anyhow::anyhow!("Agent profile has no accepted Commit"))
            },
        )
    })
    .await
    .map_err(|error| anyhow::anyhow!(error.display()))?;
    check_holder(&record, fence)?;
    let mut next = record.clone();
    next.profile_commit = Some(commit);
    crate::runtime::boxed_future_from(|| vault.advance_agent_provision(&record, next)).await?;
    Ok(())
}
