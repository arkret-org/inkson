use anyhow::{Context, Result, ensure};
use arkret_canonical::Timestamp;
use arkret_identity::{AuthorityDidHistoryResolver, AuthorityHistoryUnavailable};
use arkret_sdk::contact_operations::*;
use arkret_test_kit::contact::{ContactCeremonyFixture, ContactParticipant};
use arkret_test_kit::service_identity::ServiceIdentityFixture;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Party {
    account_id: arkret_sdk::AccountId,
    realm_id: arkret_sdk::RealmId,
    verification_method: arkret_sdk::DidUrl,
    seed_b64url: String,
}

impl Party {
    fn participant<'a>(
        &self,
        authority: &'a ServiceIdentityFixture,
    ) -> Result<ContactParticipant<'a>> {
        Ok(ContactParticipant {
            account_id: self.account_id.clone(),
            realm_id: self.realm_id.clone(),
            verification_method: self.verification_method.clone(),
            signing_seed: arkret_sdk::base64url_decode(&self.seed_b64url)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("Contact producer seed must contain 32 bytes"))?,
            authority,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildInput {
    requester: Party,
    responder: Party,
    response_scopes: Option<Vec<ContactScope>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Material {
    ceremony: ContactCeremonyFixture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_variant: Option<ResponseVariant>,
    requester: ContactPeer,
    responder: ContactPeer,
    history: arkret_sdk::IdentityLogListResponseBody,
    observed_at: Timestamp,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseVariant {
    carrier: PeerContactSubmitRequestBody,
    lineage: ContactLineage,
}

// The bilateral SDK fixture also exercises narrowing grants. UI acceptance
// uses the holder's full selection and needs an independently signed response.
fn response_variant(
    fixture: &ContactCeremonyFixture,
    responder: &ContactParticipant<'_>,
    scopes: Vec<ContactScope>,
    at: Timestamp,
) -> Result<ResponseVariant> {
    let mut carrier = fixture.response.clone();
    let PeerContactSubmitRequestBody::Response {
        signed_event,
        response_receipt,
        current_proof,
        ..
    } = &mut carrier
    else {
        anyhow::bail!("missing response carrier")
    };
    let mut payload: arkret_sdk::ContactAcceptedPayload =
        serde_json::from_value(serde_json::to_value(&signed_event.payload)?)?;
    payload.granted_to_peer_scopes = scopes.clone();
    *signed_event = responder.event::<arkret_sdk::event_spec::ContactAccepted>(payload, at)?;
    let id = &signed_event.event_id;
    response_receipt.response_event_ref = id.clone();
    response_receipt.signature = responder
        .authority
        .sign_contact(&response_receipt.canonical_signing_bytes()?, at)?;
    let mut lineage = fixture.response_lineage.clone();
    lineage.event_ref = id.clone();
    lineage.granted_to_peer_scopes = scopes.clone();
    lineage.signature = responder
        .authority
        .sign_contact(&lineage.canonical_signing_bytes()?, at)?;
    *current_proof = Some(
        responder.current_in_domain(
            &fixture.round.initial_identity.trust_domain_id,
            lineage.peer.clone(),
            fixture.round.contact_round_id.clone(),
            (id.clone(), 1),
            scopes
                .into_iter()
                .map(|contact_scope| ContactScopeInstance {
                    contact_scope,
                    grant_event_ref: id.clone(),
                })
                .collect(),
            at,
        )?,
    );
    Ok(ResponseVariant { carrier, lineage })
}

impl AuthorityDidHistoryResolver for Material {
    fn resolve_complete_history(
        &self,
        did: &arkret_sdk::Did,
    ) -> std::result::Result<arkret_sdk::IdentityLogListResponseBody, AuthorityHistoryUnavailable>
    {
        if *did == self.history.did {
            Ok(self.history.clone())
        } else {
            Err(AuthorityHistoryUnavailable {
                message: "unrecognized Contact authority".into(),
            })
        }
    }
}

pub fn build(input: Value) -> Result<Value> {
    let input: BuildInput = serde_json::from_value(input)?;
    let at = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .context("fixture time")?;
    let authority = authority(at)?;
    let requester = input.requester.participant(&authority)?;
    let responder = input.responder.participant(&authority)?;
    let ceremony = ContactCeremonyFixture::normal_in_domain(
        &arkret_sdk::TrustDomainId::new("ak:trust_domain:server.local")?,
        &requester,
        &responder,
        at,
    )?;
    let response_variant = input
        .response_scopes
        .map(|scopes| response_variant(&ceremony, &responder, scopes, at))
        .transpose()?;
    let material = Material {
        response_variant,
        ceremony,
        requester: requester.peer(),
        responder: responder.peer(),
        history: authority.history,
        observed_at: at,
    };
    verify_material(&material)?;
    Ok(serde_json::to_value(material)?)
}

fn authority(at: Timestamp) -> Result<ServiceIdentityFixture> {
    ServiceIdentityFixture::webvh(
        &"https://server.local/".parse()?,
        31,
        [31; 32],
        "signing-1",
        "2026-06-01T00:00:00Z".parse()?,
        at,
    )
}

fn verify_material(material: &Material) -> Result<Value> {
    use arkret_sdk::contact_authorization::{
        authenticate_contact_event_carrier, verify_contact_current_material,
        verify_contact_founding_bundle,
    };
    let f = &material.ceremony;
    let suite = arkret_sdk::DigestSuite::Sha256;
    let domain = &f.round.initial_identity.trust_domain_id;
    verify_contact_founding_bundle(&f.round, domain, suite, material.observed_at, material)?;
    for (carrier, holder) in [
        (&f.request, &material.requester),
        (&f.response, &material.responder),
        (&f.reject, &material.responder),
        (&f.scope_update, &material.responder),
        (&f.tombstone, &material.responder),
    ] {
        authenticate_contact_event_carrier(carrier, holder, suite, material.observed_at, material)?;
    }
    let mut state = ContactPrivateState::default();
    for op in &f.round.current_operations {
        state.apply_confirmed(op.clone())?;
    }
    state.establish(f.round.basis(), f.round.round_events.clone())?;
    let verify_direction =
        |state: &ContactPrivateState, proof: &ContactCurrentProof| -> Result<_> {
            let direction = state
                .direction(&proof.holder)
                .context("original current direction")?;
            Ok(verify_contact_current_material(
                &ContactCurrentMaterial {
                    initial_identity: state.initial_identity.clone(),
                    round_evidence: state.round_basis.clone(),
                    round_events: Some(state.round_events.clone()),
                    head_operation: direction.head_operation.clone(),
                    scope_grants: direction.scope_grants.clone(),
                    historical_intervals: vec![],
                    current_proof: proof.clone(),
                },
                &proof.holder,
                &proof.peer,
                domain,
                suite,
                material.observed_at,
                material,
            )?)
        };
    let PeerContactSubmitRequestBody::ScopeUpdate {
        signed_event,
        lineage,
        current_proof,
        ..
    } = &f.scope_update
    else {
        anyhow::bail!("scope carrier")
    };
    state.apply_confirmed(ContactOperationEvidence::ScopeUpdate {
        signed_event: signed_event.clone(),
        lineage: lineage.clone(),
    })?;
    let narrowed = verify_direction(&state, current_proof)?;
    let narrowed = narrowed.direction().context("narrowed current direction")?;
    ensure!(
        narrowed.open_interval(ContactScope::Invite).is_none()
            && narrowed
                .open_interval(ContactScope::DirectMessage)
                .is_some(),
        "scope narrowing mismatch"
    );
    let PeerContactSubmitRequestBody::Tombstone {
        signed_event,
        lineage,
        current_proof,
        ..
    } = &f.tombstone
    else {
        anyhow::bail!("tombstone carrier")
    };
    state.apply_confirmed(ContactOperationEvidence::Tombstone {
        signed_event: signed_event.clone(),
        lineage: lineage.clone(),
    })?;
    let closure = current_proof
        .closed_round
        .as_deref()
        .context("original closure missing")?;
    state.close_round(closure.clone())?;
    let closed = verify_direction(&state, current_proof)?;
    let opposite = verify_direction(&state, &f.terminal_acknowledgement)?;
    ensure!(
        closed
            .direction()
            .is_none_or(|d| d.open_interval(ContactScope::DirectMessage).is_none())
            && opposite
                .direction()
                .is_none_or(|d| d.open_interval(ContactScope::DirectMessage).is_none()),
        "original closure retained a grant"
    );
    let PeerContactSubmitRequestBody::Response {
        response_receipt, ..
    } = &f.response
    else {
        anyhow::bail!("response carrier")
    };
    f.outgoing_slot_absence
        .verify_digest(&response_receipt.outgoing_slot_absence_digest)?;
    ensure!(
        f.response_lineage.event_ref == response_receipt.response_event_ref
            && f.response_lineage.contact_round_id.as_ref() == Some(&f.round.contact_round_id)
            && f.response_lineage.issuer == material.responder
            && f.response_lineage.peer == material.requester
            && f.response_lineage.version == 1
            && f.response_lineage.predecessor_event_ref.is_none()
            && f.response_lineage.producer_signer == response_receipt.producer_signer
            && f.response_lineage.granted_to_peer_scopes
                == [ContactScope::Invite, ContactScope::DirectMessage],
        "response lineage changed original Event"
    );
    let signature = &f.response_lineage.signature;
    let point = arkret_signatures::webvh::validate_webvh_history_at(
        &material.history.did,
        &material.history.entries,
        signature.created_at,
    )?;
    let document = serde_json::from_value(point.document)?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &signature.verification_method,
        &material.history.did,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )?;
    let key = arkret_identity::public_key_material_from_document(
        &document,
        &signature.verification_method,
    )?;
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
        &f.response_lineage.canonical_signing_bytes()?,
        signature.signature.as_str(),
        &key,
    )?;
    Ok(
        json!({"verified": true, "response": true, "reject": true, "scope_update": true, "tombstone": true}),
    )
}

pub fn verify(input: Value) -> Result<Value> {
    let material: Material = serde_json::from_value(input)?;
    verify_material(&material)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationInput {
    material: Material,
    operation_kind: ContactOperationKind,
    body: Value,
    previous: Option<arkret_sdk::EventId>,
}

pub fn operation(input: Value) -> Result<Value> {
    let input: OperationInput = serde_json::from_value(input)?;
    verify_material(&input.material)?;
    let m = &input.material;
    let f = &m.ceremony;
    let carrier = match input.operation_kind {
        ContactOperationKind::Response => m
            .response_variant
            .as_ref()
            .map_or(&f.response, |variant| &variant.carrier),
        ContactOperationKind::Reject => &f.reject,
        ContactOperationKind::ScopeUpdate => &f.scope_update,
        ContactOperationKind::Tombstone => &f.tombstone,
        _ => anyhow::bail!("request uses its independent signed command"),
    };
    let original = match carrier {
        PeerContactSubmitRequestBody::Response { signed_event, .. }
        | PeerContactSubmitRequestBody::Reject { signed_event, .. }
        | PeerContactSubmitRequestBody::ScopeUpdate { signed_event, .. }
        | PeerContactSubmitRequestBody::Tombstone { signed_event, .. } => signed_event,
        _ => unreachable!(),
    };
    let body: ContactAcceptRequestBody = serde_json::from_value(input.body)?;
    body.signed_event
        .verify_event_id_matches_content_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?;
    let mut expected = original.payload.clone();
    let body_predecessor = input.previous.clone();
    if let Some(previous) = input.previous {
        ensure!(
            expected.contains_key("predecessor_event_id"),
            "unexpected Contact predecessor"
        );
        expected.insert("predecessor_event_id".into(), serde_json::json!(previous));
    }
    ensure!(
        body.signed_event.payload == expected
            && original.kind == body.signed_event.kind
            && original.actor_id == body.signed_event.actor_id
            && original.scope_ref == body.signed_event.scope_ref,
        "Contact command changed exact prestate or signer"
    );
    let event_id = body.signed_event.event_id.clone();
    let mut signed_carrier = carrier.clone();
    let accepted_at = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .context("acceptance time")?;
    let producer = match carrier {
        PeerContactSubmitRequestBody::Response {
            response_receipt, ..
        } => &response_receipt.producer_signer,
        PeerContactSubmitRequestBody::Reject { reject_receipt, .. } => {
            &reject_receipt.producer_signer
        }
        PeerContactSubmitRequestBody::ScopeUpdate { lineage, .. }
        | PeerContactSubmitRequestBody::Tombstone { lineage, .. } => &lineage.producer_signer,
        _ => unreachable!(),
    };
    producer.validate_for_event(&body.signed_event, &m.responder)?;
    let proof = body
        .signed_event
        .producer_proof
        .as_ref()
        .context("Contact commit omitted producer proof")?;
    ensure!(
        proof.verification_method == *producer.verification_method()
            && proof.created_at <= accepted_at,
        "Contact producer method or time mismatch"
    );
    arkret_signatures::proof::verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &arkret_sdk::canonical::canonical_json_bytes(&body.signed_event.digest_payload()?)?,
        &body.signed_event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: producer.public_key_bytes()?.to_vec(),
        },
        arkret_sdk::DigestSuite::Sha256,
    )?;
    match &mut signed_carrier {
        PeerContactSubmitRequestBody::Response { signed_event, .. }
        | PeerContactSubmitRequestBody::Reject { signed_event, .. }
        | PeerContactSubmitRequestBody::ScopeUpdate { signed_event, .. }
        | PeerContactSubmitRequestBody::Tombstone { signed_event, .. } => {
            *signed_event = body.signed_event
        }
        _ => unreachable!(),
    }
    // Sign only after verifying the original holder proof.
    let authority = authority(accepted_at)?;
    let refresh_current = |proof: &mut ContactCurrentProof| -> Result<()> {
        for instance in &mut proof.scope_instances {
            if instance.grant_event_ref == original.event_id {
                instance.grant_event_ref = event_id.clone();
            }
        }
        proof.head_event_ref = event_id.clone();
        proof.issued_at = accepted_at;
        proof.cache_expires_at = accepted_at + jiff::SignedDuration::from_mins(15);
        proof.signature = authority.sign_contact(&proof.canonical_signing_bytes()?, accepted_at)?;
        Ok(())
    };
    match &mut signed_carrier {
        PeerContactSubmitRequestBody::Response {
            response_receipt,
            current_proof,
            ..
        } => {
            response_receipt.response_event_ref = event_id.clone();
            response_receipt.accepted_at = accepted_at;
            response_receipt.signature = authority
                .sign_contact(&response_receipt.canonical_signing_bytes()?, accepted_at)?;
            refresh_current(current_proof.as_mut().context("response current")?)?;
        }
        PeerContactSubmitRequestBody::Reject { reject_receipt, .. } => {
            reject_receipt.reject_event_ref = event_id.clone();
            reject_receipt.accepted_at = accepted_at;
            reject_receipt.signature =
                authority.sign_contact(&reject_receipt.canonical_signing_bytes()?, accepted_at)?;
        }
        PeerContactSubmitRequestBody::ScopeUpdate {
            lineage,
            current_proof,
            ..
        }
        | PeerContactSubmitRequestBody::Tombstone {
            lineage,
            current_proof,
            ..
        } => {
            lineage.event_ref = event_id.clone();
            lineage.predecessor_event_ref = body_predecessor;
            lineage.accepted_at = accepted_at;
            lineage.signature =
                authority.sign_contact(&lineage.canonical_signing_bytes()?, accepted_at)?;
            refresh_current(current_proof)?;
        }
        _ => unreachable!(),
    }
    arkret_sdk::contact_authorization::authenticate_contact_event_carrier(
        &signed_carrier,
        &m.responder,
        arkret_sdk::DigestSuite::Sha256,
        arkret_canonical::Timestamp::now(),
        m,
    )?;
    let outcome = match signed_carrier {
        PeerContactSubmitRequestBody::Response {
            response_receipt, ..
        } => ContactAcceptedResponseBody::Response {
            version: response_receipt.version,
            head_event_id: event_id,
            acceptance_receipt_digest: arkret_sdk::Hash::new(
                arkret_sdk::canonical::canonical_sha256(&response_receipt)?,
            )?,
        },
        PeerContactSubmitRequestBody::Reject { reject_receipt, .. } => {
            ContactAcceptedResponseBody::Reject {
                acceptance_receipt_digest: arkret_sdk::Hash::new(
                    arkret_sdk::canonical::canonical_sha256(&reject_receipt)?,
                )?,
            }
        }
        PeerContactSubmitRequestBody::ScopeUpdate { lineage, .. } => {
            ContactAcceptedResponseBody::ScopeUpdate {
                version: lineage.version,
                head_event_id: event_id,
            }
        }
        PeerContactSubmitRequestBody::Tombstone { lineage, .. } => {
            ContactAcceptedResponseBody::Tombstone {
                version: lineage.version,
                head_event_id: event_id,
            }
        }
        _ => unreachable!(),
    };
    Ok(serde_json::to_value(
        ContactOperationResponseBody::Accepted { outcome },
    )?)
}
