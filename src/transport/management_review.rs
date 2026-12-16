//! Pure management-review candidate and ghost-producer helpers.
use arkret_sdk::{
    ActorId, AgentInteractionMode, AgentInteractionSetPayload, Event, ManagementOperation,
    ManagementReviewRequestBody, ManagementReviewTarget, RealmId, ScopeRef,
};

fn ghost_creation_realm(event: &Event) -> anyhow::Result<&RealmId> {
    let ScopeRef::RealmControl { realm_id } = &event.scope_ref else {
        anyhow::bail!("Ghost creation requires the private Realm control stream");
    };
    let payload: arkret_models_collaboration::events_payloads::realm::RealmGhostCreatePayload =
        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
    payload.validate()?;
    anyhow::ensure!(
        event.kind == arkret_sdk::EventKind::RealmGhostCreate
            && matches!(event.actor_id, ActorId::Service { .. })
            && event.executed_by.is_none()
            && event.applet_id.as_ref() == Some(&payload.applet_id)
            && event.authorization_ref.as_deref() == Some(payload.authorization_ref.as_str()),
        "Ghost creation requires an original Service event bound to its Applet and Grant"
    );
    Ok(realm_id)
}

/// An approver transports the Service's original. Authenticate its assertion
/// method at the signing instant on approval and again on durable replay.
pub(crate) async fn ghost_producer(
    http: &arkret_sdk::http_client::Client,
    event: &Event,
) -> anyhow::Result<arkret_sdk::ProducerVerificationContext> {
    ghost_creation_realm(event)?;
    let service = event.actor_id.signing_principal_id();
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Missing Bridge Service proof"))?;
    let did = arkret_sdk::identity::verification_method_did(proof.verification_method.as_str())?;
    anyhow::ensure!(
        arkret_sdk::project_did_to_core_id(&did)? == *service,
        "Bridge Service DID differs from the producer"
    );
    let resolution = http
        .resolve_service_from_did(&did, arkret_sdk::ServiceKind::AppletService)
        .await?;
    let document = arkret_sdk::identity::authenticated_service_document_at(
        &resolution,
        service,
        proof.created_at,
    )?;
    arkret_sdk::identity::validate_verification_method_relationship(
        &document,
        &proof.verification_method,
        &document.id,
        arkret_sdk::identity::DidVerificationRelationship::AssertionMethod,
    )?;
    Ok(arkret_sdk::ProducerVerificationContext {
        actor: event.actor_id.clone(),
        verification_method: proof.verification_method.clone(),
        public_key: arkret_sdk::identity::public_key_material_from_document(
            &document,
            &proof.verification_method,
        )?,
        digest_suite: event.event_id.digest_suite_code().digest_suite(),
    })
}

pub(crate) fn candidate(
    request: &ManagementReviewRequestBody,
) -> anyhow::Result<(&Event, Option<ActorId>)> {
    request.validate()?;
    let ManagementReviewTarget::Event { event } = &request.target;
    let suite = event.event_id.digest_suite_code().digest_suite();
    event.verify_event_id_matches_content_with_digest_suite(suite)?;
    event.verify_producer_proof_self_consistency(suite)?;
    if request.management_operation == ManagementOperation::MapGhost {
        // The external Ghost is an attribution, never a signing Actor.
        let creation_realm = ghost_creation_realm(event)?;
        anyhow::ensure!(
            request.requester_actor_id == event.actor_id
                && matches!(&request.effective_scope, ScopeRef::Realm { realm_id } if realm_id == creation_realm),
            "Ghost review does not bind the original Service and Realm"
        );
        return Ok((event, None));
    }
    if request.management_operation == ManagementOperation::CreateBot {
        let payload: arkret_models_integration::RealmActorCreatePayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        return Ok((event, Some(payload.actor_id)));
    }
    anyhow::ensure!(
        event.scope_ref == request.effective_scope
            && matches!(&event.scope_ref, ScopeRef::Realm { realm_id } if realm_id == &event.require_realm_id()?)
            && event.executed_by.is_none()
            && event.actor_id == request.requester_actor_id,
        "Review does not retain its exact Realm and original controller producer"
    );
    let controller = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| anyhow::anyhow!("Controller must be a complete Account"))?;
    let beneficiary =
        match request.management_operation {
            ManagementOperation::Join if event.kind == arkret_sdk::EventKind::MemberState => {
                let payload: arkret_sdk::MembershipPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                let binding = payload.agent_controller_binding.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("Original Agent controller membership is unavailable")
                })?;
                anyhow::ensure!(
                    payload.membership == arkret_sdk::MembershipPayloadState::Join
                        && payload.membership_cause.is_none()
                        && &binding.controller_account_id == controller
                        && binding.controller_terminal_event_ref.is_none(),
                    "Candidate is not an original controller Agent join"
                );
                payload.member_id.as_account_id().cloned().ok_or_else(|| {
                    anyhow::anyhow!("Agent beneficiary must be a complete Account")
                })?
            }
            ManagementOperation::Publish
                if event.kind == arkret_sdk::EventKind::AgentInteractionSet =>
            {
                let payload: AgentInteractionSetPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                anyhow::ensure!(
                    &payload.controller_account_id == controller
                        && payload.interaction_mode == AgentInteractionMode::Public,
                    "Candidate is not the controller's original public intent"
                );
                payload.agent_account_id
            }
            _ => anyhow::bail!("Management operation has no supported original candidate"),
        };
    anyhow::ensure!(
        beneficiary != *controller && beneficiary.station_id == controller.station_id,
        "Agent beneficiary does not retain complete same-Station ownership"
    );
    Ok((event, Some(ActorId::account(beneficiary))))
}
