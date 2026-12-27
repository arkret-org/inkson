//! Holder-private recovery of one immutable Agent provisioning ceremony.

use arkret_sdk::{
    AccountId, AgentKeyScope, AgentProvisionComplete, AgentProvisionRequestBody, DeviceId, Did,
    IdempotencyKey, LocalOperationId,
};
use serde::{Deserialize, Serialize};

use super::{AgentBirth, AgentDidKeys};

mod resume;
pub(crate) use resume::resume_ceremony;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthoredProvision {
    pub(crate) commit: AgentProvisionRequestBody,
    pub(crate) controller_realm_id: arkret_sdk::RealmId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProvisionTerminalFailure {
    pub(crate) http_status: u16,
    pub(crate) problem: arkret_wire::Problem,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) manual_action: Option<String>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// A local encrypted journal, never a protocol carrier or authorization source.
/// Optional successor material is frozen before its first external write.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProvisionCeremony {
    pub(crate) authority: AccountId,
    pub(crate) device_id: DeviceId,
    pub(crate) controller_did: Did,
    pub(crate) principal_endpoint: String,
    pub(crate) operation_id: LocalOperationId,
    pub(crate) idempotency_key: IdempotencyKey,
    pub(crate) slug: String,
    pub(crate) avatar_blob_ref: Option<arkret_sdk::BlobRef>,
    pub(crate) requested_scope: AgentKeyScope,
    pub(crate) inception: AgentBirth,
    pub(crate) keys: AgentDidKeys,
    pub(crate) authored: Option<AuthoredProvision>,
    pub(crate) outcome: Option<AgentProvisionComplete>,
    pub(crate) profile_event: Option<arkret_sdk::AuthoredEvent>,
    pub(crate) profile_commit: Option<arkret_sdk::StreamCommit>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub(crate) attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) terminal_failure: Option<ProvisionTerminalFailure>,
}

fn initial_resolution(did: &Did) -> arkret_models_identity::ResolutionCommitment {
    let head = crate::canonical::sha256_digest(did.as_str().as_bytes());
    arkret_models_identity::ResolutionCommitment {
        did: did.clone(),
        version_id: format!("synthetic-did-{head}"),
        method_history_head: head,
    }
}

impl ProvisionCeremony {
    pub(crate) fn is_complete(&self) -> bool {
        self.outcome.is_some() && (self.avatar_blob_ref.is_none() || self.profile_commit.is_some())
    }

    pub(crate) fn is_settled(&self) -> bool {
        self.is_complete() || self.terminal_failure.is_some()
    }

    pub(crate) fn profile_intent(&self) -> anyhow::Result<arkret_sdk::EventIntent> {
        let outcome = self
            .outcome
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Agent provision is not accepted"))?;
        let avatar = self
            .avatar_blob_ref
            .clone()
            .ok_or_else(|| anyhow::anyhow!("Agent intent has no avatar"))?;
        let agent = AccountId::new(outcome.agent_id.clone(), self.authority.station_id.clone());
        Ok(
            arkret_event_draft::TypedEventDraft::<arkret_sdk::event_spec::ActorProfileCreate>::new(
                arkret_sdk::ScopeRef::Realm {
                    realm_id: outcome.principal_control_realm_id.clone(),
                },
                arkret_sdk::ActorId::account(agent),
                arkret_models_kernel::events_payloads::actor_profile::ActorProfileCreatePayload {
                    object: arkret_sdk::ActorProfileDefinition {
                        principal_id: Some(outcome.agent_id.clone()),
                        actor_id: None,
                        actor_kind: arkret_sdk::ActorKind::Agent,
                        display_name: self.slug.clone(),
                        handle: None,
                        agent_slug: Some(self.slug.clone()),
                        avatar_blob_ref: Some(avatar),
                        accountable_principal_ids: Some(vec![self.authority.principal_id.clone()]),
                        profile_fields: Default::default(),
                    },
                },
            )?
            .with_executed_by(arkret_sdk::ActorId::account(self.authority.clone()))
            .with_authorization_ref(arkret_sdk::AuthorizationRef::from(
                outcome.principal_control_realm_id.event_id(),
            ))
            .into_intent(crate::clock::now_utc())?,
        )
    }

    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        self.authority.validate()?;
        let did = Did::new(self.inception.did.clone())?;
        let controller = arkret_sdk::project_did_to_core_id(&self.controller_did)?;
        anyhow::ensure!(
            controller == self.authority.principal_id,
            "ceremony controller Account mismatch"
        );
        anyhow::ensure!(
            self.keys.local_id == self.inception.local_id,
            "ceremony inception coordinates mismatch"
        );
        let binding_seed = self.keys.binding_seed()?;
        anyhow::ensure!(
            arkret_sdk::ed25519_pubkey_to_did_key_multibase(
                ed25519_dalek::SigningKey::from_bytes(&binding_seed)
                    .verifying_key()
                    .as_bytes()
            ) == did.as_str().strip_prefix("did:key:").unwrap_or_default(),
            "birth key does not match Agent DID"
        );
        anyhow::ensure!(
            url::Url::parse(&self.principal_endpoint)?.scheme() == "https",
            "Agent ceremony requires the authenticated HTTPS endpoint"
        );
        let sidecar_locked_realm =
            garth::agent_scope::validate_agent_key_scope_sidecar_isolation(&self.requested_scope)
                .map_err(anyhow::Error::msg)?;
        if let (Some(locked_realm), Some(authored)) = (&sidecar_locked_realm, &self.authored) {
            anyhow::ensure!(
                locked_realm != &authored.commit.principal_control_realm_id()
                    && locked_realm != &authored.controller_realm_id,
                "Sidecar runtime key requested_scope cannot target a principal control Realm"
            );
        }
        if let Some(authored) = &self.authored {
            let commit = &authored.commit;
            // The SDK binds both original Events to each other and verifies the
            // Agent birth proof. The journal also binds them to local intent.
            arkret_signatures::agent::verify_agent_provision(commit)?;
            let provision = &commit.provision_event.event;
            let genesis = &commit.genesis_event.event;
            let birth: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
                serde_json::from_value(serde_json::to_value(&genesis.payload)?)?;
            let initial_scope = arkret_signatures::agent::agent_requested_scope_digest(
                commit.agent_id()?,
                &self.authority.principal_id,
                &self.requested_scope,
            )?;
            anyhow::ensure!(
                birth
                    .birth_anchor_assertion
                    .as_ref()
                    .is_some_and(|assertion| assertion.requested_scope_digest == initial_scope)
                    && commit.did.as_str() == did.as_str()
                    && commit.slug == self.slug
                    && crate::canonical::canonical_json_bytes(&commit.requested_scope)?
                        == crate::canonical::canonical_json_bytes(&self.requested_scope)?
                    && provision.actor_id.as_account_id() == Some(&self.authority)
                    && provision.require_realm_id()? == authored.controller_realm_id
                    && provision.producer_proof.is_some()
                    && birth.object.initial_resolution == Some(initial_resolution(&did))
                    && genesis.producer_proof.is_some(),
                "ceremony lost its exact authored Agent/PCR/provision binding"
            );
        }
        if let Some(outcome) = &self.outcome {
            let authored = self
                .authored
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("complete ceremony lost its original provision"))?;
            // A restored receipt must bind to precisely the same two signed
            // originals as a fresh response from the dedicated operation.
            outcome.validate_for_request(&authored.commit)?;
            anyhow::ensure!(
                outcome.controller_account_id == self.authority
                    && outcome.agent_account_id.principal_id == outcome.agent_id
                    && outcome.agent_account_id.station_id == self.authority.station_id
                    && outcome.initial_resolution == initial_resolution(&did)
                    && &outcome.agent_id == authored.commit.agent_id()?
                    && outcome.principal_control_realm_id
                        == authored.commit.principal_control_realm_id(),
                "complete ceremony changed its immutable coordinates"
            );
        }
        if let Some(profile) = &self.profile_event {
            let intent = self.profile_intent()?;
            let event = profile.event();
            anyhow::ensure!(
                event.kind == *intent.kind()
                    && &event.scope_ref == intent.scope_ref()
                    && &event.actor_id == intent.actor_id()
                    && event.executed_by.as_ref() == intent.executed_by()
                    && event.authorization_ref.as_ref() == intent.authorization_ref()
                    && crate::canonical::canonical_json_bytes(&event.payload)?
                        == crate::canonical::canonical_json_bytes(intent.payload())?
                    && event.producer_proof.is_some(),
                "Agent profile substituted its frozen avatar, Account, PCR or controller delegation"
            );
        }
        if let Some(commit) = &self.profile_commit {
            let event = self
                .profile_event
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Agent profile commit lost its signed original"))?;
            anyhow::ensure!(
                commit.event_ref == event.event_id
                    && event.stream_ref().as_ref().ok() == Some(&commit.stream_ref),
                "Agent profile result does not cover its exact signed original"
            );
        }
        if let Some(failure) = &self.terminal_failure {
            anyhow::ensure!(
                self.outcome.is_none() && failure.problem.validate().is_ok(),
                "terminal Agent ceremony failure conflicts with accepted outcome or invalid Problem"
            );
        }
        Ok(())
    }

    pub(crate) fn exact_bytes(&self) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.validate()?;
        Ok(zeroize::Zeroizing::new(
            crate::canonical::canonical_json_bytes(self)?,
        ))
    }

    /// Recovery may append frozen successor units, never replace one already saved.
    pub(crate) fn check_successor(&self, next: &Self) -> anyhow::Result<()> {
        self.validate()?;
        next.validate()?;
        let base = |record: &Self| -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
            Ok(zeroize::Zeroizing::new(
                crate::canonical::canonical_json_bytes(&(
                    &record.authority,
                    &record.device_id,
                    &record.controller_did,
                    &record.principal_endpoint,
                    &record.operation_id,
                    &record.idempotency_key,
                    &record.slug,
                    &record.avatar_blob_ref,
                    &record.requested_scope,
                    &record.inception,
                    &record.keys,
                ))?,
            ))
        };
        anyhow::ensure!(
            base(self)?.as_slice() == base(next)?.as_slice(),
            "ceremony retry substituted immutable original bytes"
        );
        macro_rules! preserve {
            ($field:ident) => {
                if let Some(original) = &self.$field {
                    let successor = next.$field.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("ceremony lost frozen {}", stringify!($field))
                    })?;
                    anyhow::ensure!(
                        zeroize::Zeroizing::new(crate::canonical::canonical_json_bytes(original)?)
                            .as_slice()
                            == zeroize::Zeroizing::new(crate::canonical::canonical_json_bytes(
                                successor
                            )?)
                            .as_slice(),
                        "ceremony substituted frozen {}",
                        stringify!($field)
                    );
                }
            };
        }
        preserve!(authored);
        preserve!(outcome);
        preserve!(profile_event);
        preserve!(profile_commit);
        preserve!(terminal_failure);
        anyhow::ensure!(
            next.attempts >= self.attempts,
            "ceremony retry budget cannot move backwards across restart"
        );
        Ok(())
    }
}
