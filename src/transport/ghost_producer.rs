//! Authenticate the Bridge Service behind a signed Ghost creation.
use arkret_sdk::{ActorId, Event, RealmId, ScopeRef};

fn ghost_creation_realm(event: &Event) -> anyhow::Result<&RealmId> {
    let ScopeRef::RealmControl { realm_id } = &event.scope_ref else {
        anyhow::bail!("Ghost creation requires the private Realm control stream");
    };
    let payload: arkret_models_kernel::events_payloads::realm::RealmGhostCreatePayload =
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
    let service = event.actor_id.require_signing_principal_id()?;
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
