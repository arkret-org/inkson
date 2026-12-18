//! Direct-authorization (`0940`) local verification and payload builders for
//! owned Agent runtime keys.

use arkret_canonical::Timestamp;
use arkret_models_collaboration::agent_operations::KeyState;
use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyAuthorizePayloadRuntimeAttestation, AgentKeyRevokePayload,
    AgentKeyRuntimeAttestationKind, AgentKeySupersession,
};
use arkret_wire::{
    AccountId, AgentRuntimeAttestationKind, AgentRuntimeKeyClaim, AuditReasonText, DidUrl, Hash,
    NonEmptyString,
};

use crate::views::helpers::short_protocol_id;

/// Outcome of locally validating an imported [`AgentRuntimeKeyClaim`] against
/// the selected Agent's `KeyState` and active controller account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VerifiedAgentKeyClaim {
    pub(super) claim: AgentRuntimeKeyClaim,
    pub(super) public_key_digest: Hash,
    pub(super) short_fingerprint: String,
    pub(super) replaces_keys: Vec<String>,
}

/// Submission phase rendered on the Runtime Key section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum RuntimeKeyOpState {
    #[default]
    Idle,
    Submitting,
    Accepted(String),
    Rejected(String),
}

/// Parse, cryptographically verify, and target-bind an imported
/// `AgentRuntimeKeyClaim` JSON payload. Bare public keys, invalid PoPs,
/// expired claims, or mismatched Agent/controller/PCR targets all fail closed.
pub(super) fn verify_imported_agent_claim(
    raw_json: &str,
    key_state: &KeyState,
    active_controller: &AccountId,
    now: Timestamp,
) -> Result<VerifiedAgentKeyClaim, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err("Paste a complete AgentRuntimeKeyClaim JSON object.".to_owned());
    }
    let claim: AgentRuntimeKeyClaim = serde_json::from_str(trimmed).map_err(|_| {
        "Invalid AgentRuntimeKeyClaim JSON (bare public keys are not accepted).".to_owned()
    })?;
    let (_, public_key_digest) =
        arkret_signatures::agent::verify_agent_runtime_key_claim(&claim, now)
            .map_err(|error| error.to_string())?;
    let expected_agent = AccountId::new(
        key_state.agent_id.clone(),
        key_state.controller_account_id.station_id.clone(),
    );
    if claim.agent_account_id != expected_agent {
        return Err("Claim agent_account_id does not match the selected Agent.".to_owned());
    }
    if claim.controller_account_id != key_state.controller_account_id
        || claim.controller_account_id != *active_controller
    {
        return Err("Claim controller_account_id does not match the active controller.".to_owned());
    }
    if claim.principal_control_realm_id != key_state.principal_control_realm_id {
        return Err("Claim principal_control_realm_id does not match this Agent's PCR.".to_owned());
    }
    let mut replaces_keys: Vec<String> = key_state
        .active_authorizations
        .iter()
        .map(|entry| entry.key_id.as_str().to_owned())
        .collect();
    replaces_keys.sort();
    replaces_keys.dedup();
    let short_fingerprint = short_protocol_id(public_key_digest.as_str());
    Ok(VerifiedAgentKeyClaim {
        claim,
        public_key_digest,
        short_fingerprint,
        replaces_keys,
    })
}

fn resolve_agent_did(key_state: &KeyState) -> anyhow::Result<String> {
    if let Some(method) = key_state
        .active_authorizations
        .first()
        .map(|entry| &entry.verification_method)
        && let Some((did, _)) = method.as_str().split_once('#')
    {
        return Ok(did.to_owned());
    }
    if let Some(multibase) = key_state.agent_id.as_str().strip_prefix("ak:did_core:key:") {
        return Ok(format!("did:key:{multibase}"));
    }
    anyhow::bail!("Owned Agent DID could not be derived from agent_id")
}

pub(super) fn runtime_subject(
    verified: &VerifiedAgentKeyClaim,
    state: &KeyState,
    key_id: &str,
) -> anyhow::Result<arkret_wire::EndpointSubject> {
    let did = resolve_agent_did(state)?;
    Ok(arkret_wire::EndpointSubject::OwnedAgentRuntime {
        agent_id: state.agent_id.clone(),
        verification_method: DidUrl::new(format!("{did}#{key_id}")).map_err(anyhow::Error::msg)?,
        key_id: arkret_wire::AgentKeyId::new(key_id)?,
        signing_key: verified.claim.public_key.key.clone(),
        agent_key_scope_digest: Hash::new(arkret_sdk::canonical::canonical_sha256(
            &state.requested_scope,
        )?)?,
    })
}
/// Build a schema-valid `ak.agent.key.authorize` payload from a verified claim
/// and the selected Agent's authoritative `KeyState`.
pub(super) fn build_direct_authorize_payload(
    verified: &VerifiedAgentKeyClaim,
    key_state: &KeyState,
    key_id: NonEmptyString,
    certificate: arkret_wire::EndpointCapabilityCert,
) -> anyhow::Result<AgentKeyAuthorizePayload> {
    let agent_did = resolve_agent_did(key_state)?;
    let verification_method = DidUrl::new(format!("{agent_did}#{}", key_id.as_str()))
        .map_err(|error| anyhow::anyhow!("invalid verification_method: {error}"))?;
    arkret_signatures::agent::validate_agent_verification_method(
        &key_state.agent_id,
        &verification_method,
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;

    let mut supersedes: Vec<AgentKeySupersession> = key_state
        .active_authorizations
        .iter()
        .map(|entry| AgentKeySupersession {
            key_id: entry.key_id.clone(),
            authorized_event_ref: entry.authorized_event_ref.clone(),
        })
        .collect();
    supersedes.sort_by(|left, right| {
        left.key_id
            .as_str()
            .cmp(right.key_id.as_str())
            .then_with(|| {
                left.authorized_event_ref
                    .as_str()
                    .cmp(right.authorized_event_ref.as_str())
            })
    });

    let runtime_attestation = verified.claim.runtime_attestation.as_ref().map(|att| {
        AgentKeyAuthorizePayloadRuntimeAttestation {
            kind: match att.kind {
                AgentRuntimeAttestationKind::SelfAsserted => {
                    AgentKeyRuntimeAttestationKind::SelfAsserted
                }
            },
            software: att.software.clone(),
            version: att.version.clone(),
            attestation_ref: att.attestation_ref.clone(),
            recipient_hpke_key_base64url: att.recipient_hpke_key_base64url.clone(),
        }
    });

    let public_key = arkret_models_identity::agent_authority_evidence::AgentRuntimePublicKey {
        kty: NonEmptyString::new("OKP").map_err(anyhow::Error::msg)?,
        verification_method: verification_method.clone(),
        algorithm: NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?,
        key: verified.claim.public_key.key.clone(),
    };

    anyhow::ensure!(
        certificate.account_id == key_state.controller_account_id
            && certificate.endpoint_subject
                == runtime_subject(verified, key_state, key_id.as_str())?,
        "candidate proof does not match controller, Agent identity or key scope"
    );
    let issued_at = certificate.not_before;
    let expires_at = Some(certificate.expires_at);
    let payload = AgentKeyAuthorizePayload {
        endpoint_capability_cert: Some(certificate),
        agent_id: key_state.agent_id.clone(),
        key_id,
        verification_method,
        public_key,
        accountable_principal_id: key_state.controller_account_id.principal_id.clone(),
        agent_key_scope: key_state.requested_scope.clone(),
        audience: vec![key_state.controller_account_id.station_id.to_string()],
        issued_at,
        expires_at,
        supersedes,
        revocation_check_ref: None,
        runtime_attestation,
        expected_control_commit_id: key_state.control_commit_id.clone(),
    };
    payload.validate()?;
    Ok(payload)
}

/// Build a schema-valid `ak.agent.key.revoke` payload for an active runtime key.
pub(super) fn build_direct_revoke_payload(
    key_state: &KeyState,
    key_id: NonEmptyString,
    revoked_at: Timestamp,
) -> anyhow::Result<AgentKeyRevokePayload> {
    let payload = AgentKeyRevokePayload {
        agent_id: key_state.agent_id.clone(),
        key_id,
        revoked_by: key_state.controller_account_id.principal_id.clone(),
        revoked_at,
        reason: Some(AuditReasonText::new("controller_revoked").map_err(anyhow::Error::msg)?),
    };
    payload.validate()?;
    Ok(payload)
}

/// Only an existing authorization with the same key and scope may be
/// reconfirmed. A replacement key must use the separate fresh claim ceremony.
pub(super) async fn reconfirm_authorization(
    http: &arkret_sdk::http_client::Client,
    state: &KeyState,
    selected: &str,
) -> anyhow::Result<AgentKeyAuthorizePayload> {
    state.validate_signer_evidence_delivery()?;
    let event = state
        .current_key_authorization
        .as_ref()
        .and_then(|row| row.reducer_input())
        .ok_or_else(|| anyhow::anyhow!("Missing original Agent authorization"))?;
    let mut payload =
        AgentKeyAuthorizePayload::try_from(event).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let prior = payload
        .endpoint_capability_cert
        .take()
        .ok_or_else(|| anyhow::anyhow!("Missing previous endpoint certificate"))?;
    let subject = arkret_wire::EndpointSubject::OwnedAgentRuntime {
        agent_id: state.agent_id.clone(),
        key_id: arkret_wire::AgentKeyId::new(selected)?,
        verification_method: payload.verification_method.clone(),
        signing_key: payload.public_key.key.clone(),
        agent_key_scope_digest: Hash::new(arkret_sdk::canonical::canonical_sha256(
            &state.requested_scope,
        )?)?,
    };
    anyhow::ensure!(
        payload.agent_id == state.agent_id
            && payload.key_id.as_str() == selected
            && prior.account_id == state.controller_account_id
            && prior.endpoint_subject == subject
            && payload.agent_key_scope == state.requested_scope
            && state
                .active_authorizations
                .iter()
                .any(|a| a.key_id == payload.key_id
                    && a.verification_method == payload.verification_method
                    && a.authorized_event_ref == event.event_id),
        "Agent signing key, controller or requested permissions changed"
    );
    let (frozen, proof) = crate::identity::endpoint_issuance::gather_reconfirmation(
        http,
        &state.controller_account_id,
        subject.clone(),
        prior.device_generation,
    )
    .await?;
    let cert = crate::identity::endpoint_issuance::issue(
        http,
        &state.controller_account_id,
        subject,
        &frozen,
        proof,
    )
    .await?;
    payload.issued_at = cert.not_before;
    payload.expires_at = Some(cert.expires_at);
    payload.endpoint_capability_cert = Some(cert);
    payload.expected_control_commit_id = state.control_commit_id.clone();
    payload.supersedes = state
        .active_authorizations
        .iter()
        .map(|key| AgentKeySupersession {
            key_id: key.key_id.clone(),
            authorized_event_ref: key.authorized_event_ref.clone(),
        })
        .collect();
    payload.supersedes.sort_by(|a, b| {
        (a.key_id.as_str(), a.authorized_event_ref.as_str())
            .cmp(&(b.key_id.as_str(), b.authorized_event_ref.as_str()))
    });
    payload.validate()?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::events_payloads::agent::AgentKeyScope;
    use arkret_models_kernel::governance::agent_artifacts::AgentKeyAuthorizationState;
    use arkret_wire::{DidCoreId, EventId, RealmId, StreamCommitId};
    use ed25519_dalek::SigningKey;
    use jiff::SignedDuration;

    use super::*;

    fn sample_key_state() -> (AccountId, AccountId, KeyState) {
        let station: DidCoreId = "ak:did_core:web:station.example".parse().unwrap();
        let controller = AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            station.clone(),
        );
        let agent_id: DidCoreId =
            "ak:did_core:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                .parse()
                .unwrap();
        let agent_account = AccountId::new(agent_id.clone(), station);
        let pcr = RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
        let key_state = KeyState {
            agent_id,
            controller_account_id: controller.clone(),
            principal_control_realm_id: pcr,
            requested_scope: AgentKeyScope {
                actions: vec![],
                resources: vec![],
                constraints: vec![],
            },
            active_authorizations: vec![AgentKeyAuthorizationState {
                key_id: NonEmptyString::new("agent-key-old").unwrap(),
                verification_method: DidUrl::new(
                    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#agent-key-old",
                )
                .unwrap(),
                authorized_event_ref: EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [9; 32],
                ),
                expires_at: None,
            }],
            current_signer_evidence: None,
            current_key_authorization: None,
            control_commit_id: StreamCommitId::from_digest([3; 32]),
        };
        (controller, agent_account, key_state)
    }

    #[test]
    fn valid_claim_verifies_and_builds_authorize_payload_with_supersedes() {
        let (controller, agent_account, key_state) = sample_key_state();
        let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
            .ok()
            .unwrap();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account,
            controller.clone(),
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(10),
            now + SignedDuration::from_secs(300),
        )
        .unwrap();
        let raw = serde_json::to_string(&claim).unwrap();
        let verified = verify_imported_agent_claim(&raw, &key_state, &controller, now).unwrap();
        assert_eq!(verified.replaces_keys, vec!["agent-key-old"]);

        let key_id = NonEmptyString::new("agent-key-new").unwrap();
        use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
        use arkret_signatures::endpoint_auth::sign_endpoint_input;
        let proposal = EndpointCapabilityProposal {
            account_id: controller,
            device_generation: 1,
            delegation_depth: 1,
            issuer_device_id: "ak:device:01964137-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            endpoint_subject: runtime_subject(&verified, &key_state, key_id.as_str()).unwrap(),
            not_before: now,
            expires_at: now + jiff::SignedDuration::from_hours((30) * 24),
        };
        let proof = proposal
            .clone()
            .with_candidate_pop(
                sign_endpoint_input(&proposal.signing_input().unwrap(), &[7; 32]).unwrap(),
            )
            .unwrap();
        let issuer = SigningKey::from_bytes(&[9; 32]);
        let issuer_key = arkret_wire::Base64UrlString::new(arkret_sdk::base64url_encode(
            issuer.verifying_key().to_bytes(),
        ))
        .unwrap();
        let sig = sign_endpoint_input(
            &proof.issuer_signing_input(&proposal, now).unwrap(),
            &issuer.to_bytes(),
        )
        .unwrap();
        let cert = proof.finish(&proposal, now, &issuer_key, sig).unwrap();
        let payload = build_direct_authorize_payload(&verified, &key_state, key_id, cert).unwrap();
        assert_eq!(
            payload.expected_control_commit_id,
            key_state.control_commit_id
        );
        assert_eq!(payload.supersedes.len(), 1);
        assert_eq!(payload.supersedes[0].key_id.as_str(), "agent-key-old");
        assert_eq!(
            payload.public_key.verification_method.as_str(),
            payload.verification_method.as_str()
        );
    }

    #[test]
    fn bare_pubkey_wrong_target_expired_and_bad_pop_are_rejected() {
        let (controller, agent_account, key_state) = sample_key_state();
        let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
            .ok()
            .unwrap();
        let signing = SigningKey::from_bytes(&[11u8; 32]);

        // Bare public key rejected.
        assert!(
            verify_imported_agent_claim("ed25519:abcd1234", &key_state, &controller, now).is_err()
        );

        // Expired claim rejected.
        let expired = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account.clone(),
            controller.clone(),
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(600),
            now - SignedDuration::from_secs(1),
        )
        .unwrap();
        assert!(
            verify_imported_agent_claim(
                &serde_json::to_string(&expired).unwrap(),
                &key_state,
                &controller,
                now,
            )
            .is_err()
        );

        // Wrong controller account rejected.
        let other_controller = AccountId::new(
            "ak:did_core:web:mallory.example".parse().unwrap(),
            controller.station_id.clone(),
        );
        let wrong_owner = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account.clone(),
            other_controller,
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(5),
            now + SignedDuration::from_secs(300),
        )
        .unwrap();
        assert!(
            verify_imported_agent_claim(
                &serde_json::to_string(&wrong_owner).unwrap(),
                &key_state,
                &controller,
                now,
            )
            .is_err()
        );

        // Tampered PoP signature rejected.
        let mut tampered = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account,
            controller.clone(),
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(5),
            now + SignedDuration::from_secs(300),
        )
        .unwrap();
        tampered.proof_of_possession.signature =
            arkret_wire::Base64UrlString::new(arkret_sdk::base64url_encode([0u8; 64])).unwrap();
        assert!(
            verify_imported_agent_claim(
                &serde_json::to_string(&tampered).unwrap(),
                &key_state,
                &controller,
                now,
            )
            .is_err()
        );
    }

    #[test]
    fn direct_revoke_payload_validates_cleanly() {
        let (_, _, key_state) = sample_key_state();
        let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
            .ok()
            .unwrap();
        let payload = build_direct_revoke_payload(
            &key_state,
            NonEmptyString::new("agent-key-old").unwrap(),
            now,
        )
        .unwrap();
        assert_eq!(payload.key_id.as_str(), "agent-key-old");
        assert_eq!(
            payload.revoked_by,
            key_state.controller_account_id.principal_id
        );
    }
}
