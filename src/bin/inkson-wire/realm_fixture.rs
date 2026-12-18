//! Restricted native fixtures for the ordinary own-Station read contract.
//! Every protocol carrier is an SDK type. These fixtures are not live admission.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail, ensure};
use arkret_models_collaboration::sync_frames::account_subscribe::{
    NotificationData, NotificationDelta, NotificationDeltaAction,
};
use arkret_sdk::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ServiceIdentityFixture, mock_service_authority};
use crate::watch_observation::{StrandWatchObservation, StrandWatchTarget};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildInput {
    salt: u8,
    title: String,
    #[serde(default = "default_seed")]
    seed_b64url: String,
    #[serde(default = "default_device")]
    device_id: String,
    #[serde(default)]
    board: bool,
    #[serde(default)]
    empty_board: bool,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    demo_notification: bool,
    #[serde(default)]
    demo_event_redaction: bool,
    #[serde(default)]
    demo_search_policy: Option<arkret_models_collaboration::governance::operation_wire::Policy>,
    #[serde(default)]
    directed_invite: bool,
    #[serde(default)]
    plaintext_visible_services: Option<PlaintextVisibleServicesPayload>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    snapshot: RealmStateSnapshot,
    committed_events: Vec<CommittedEventFullView>,
    signer_facts:
        Vec<arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact>,
    source_create: CommittedEventFullView,
    source_authorization: CommittedEventFullView,
    identity: FixtureIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invite_recipient: Option<FixturePrincipalSource>,
    account_entry: arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    ids: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    public_blobs: BTreeMap<String, Base64UrlString>,
    managed_agent: ManagedAgentFixture,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    notification_deltas: Vec<NotificationDelta>,
}

const DEMO_NOTIFICATION_BODY: &str = "Alice sent a message in Demo Realm";

fn notification_deltas(
    events: &[CommittedEventFullView],
    recipient: &AccountId,
) -> Result<Vec<NotificationDelta>> {
    let mut deltas = Vec::new();
    for full in events {
        if full.event.kind != EventKind::MessageCreate {
            continue;
        }
        let message = full.event.typed_payload::<event_spec::MessageCreate>()?;
        if message.content.is_none() || message.plain_body()? != DEMO_NOTIFICATION_BODY {
            continue;
        }
        ensure!(
            !events
                .iter()
                .any(|source| source.event.kind == EventKind::MlsGenesis),
            "plaintext demo notification is unavailable in an encrypted fixture"
        );
        let content = OrdinaryProjectionContent {
            scope_ref: full.event.scope_ref.clone(),
            source_event_id: full.event.event_id.clone(),
            source_ref: Some(NotificationSourceRef::Message(MessageId::from_event_id(
                &full.event.event_id,
            ))),
            strand_id: message.strand_id,
            track_name: message.track_name,
            notification_kind: OrdinaryNotificationKind::Message,
            priority: NotificationPriority::Normal,
            preview: Some(BTreeMap::from([
                ("title".to_owned(), Value::String("New message".to_owned())),
                (
                    "body".to_owned(),
                    Value::String(DEMO_NOTIFICATION_BODY.to_owned()),
                ),
                (
                    "event_kind".to_owned(),
                    Value::String(event_spec::MessageCreate::KIND_STR.to_owned()),
                ),
            ])),
            created_at: full.event.created_at,
            updated_at: None,
        };
        let id = content.derive_id(recipient)?;
        content.verify_id(recipient, &id)?;
        deltas.push(NotificationDelta::try_new(
            NotificationIdentity::Projection(id),
            NotificationDeltaAction::Upsert,
            Some(NotificationData::OrdinaryProjection(Box::new(content))),
        )?);
    }
    Ok(deltas)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedAgentFixture {
    did: Did,
    account_id: AccountId,
    principal_control_realm_id: RealmId,
    provision: CommittedEventFullView,
    genesis: CommittedEventFullView,
    runtime_authorization: CommittedEventFullView,
    runtime_proof: arkret_models_collaboration::agent_scope::AgentRuntimeKeyPossessionProof,
    requested_scope: AgentKeyScope,
}

fn default_seed() -> String {
    base64url_encode([1; 32])
}
fn default_device() -> String {
    "ak:device:01964137-0000-7000-8000-0000000000a1".to_owned()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureIdentity {
    endpoint_auth_bundle: arkret_wire::EndpointAuthBundleEntry,
    did: Did,
    account_id: AccountId,
    principal_control_realm_id: RealmId,
    document: Value,
    inception_log_entry: Value,
    resolution: PrincipalResolutionProjection,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixturePrincipalSource {
    identity: FixtureIdentity,
    source_create: CommittedEventFullView,
    source_authorization: CommittedEventFullView,
}

struct Builder {
    authority: ServiceIdentityFixture,
    actor: ActorId,
    signer: Ed25519PayloadSigner,
    key: arkret_models_identity::signer_key_operations::ResolvedSignerKey,
    source_create: CommittedEventFullView,
    source_authorization: CommittedEventFullView,
    identity: FixtureIdentity,
    events: Vec<CommittedEventFullView>,
    facts: Vec<arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact>,
    rows: Vec<CurrentState>,
    ids: BTreeMap<String, String>,
    public_blobs: BTreeMap<String, Base64UrlString>,
    managed_agent: Option<ManagedAgentFixture>,
    invite_recipient: Option<Box<Builder>>,
    directed_invite: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("watch expected_value differs from the complete current value")]
struct FixtureWatchConflict;

// WebVH records whole seconds. Keep identity versions and Realm commits on one ordered clock.
fn at(position: usize) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339("2026-09-19T00:00:00.000Z")
        .expect("fixed fixture timestamp")
        .with_timezone(&chrono::Utc)
        + chrono::Duration::seconds(position as i64)
}

fn unsigned<T: Serialize>(value: &T, excluded: &[&str]) -> Result<Value> {
    let mut value = serde_json::to_value(value)?;
    for key in excluded {
        value.as_object_mut().expect("closed object").remove(*key);
    }
    Ok(value)
}

use arkret_test_kit::authority_objects::signed_commit as commit;

impl Builder {
    fn new(input: &BuildInput) -> Result<Self> {
        let authority = mock_service_authority()?;
        use arkret_identity::DidResolver as _;
        let seed: [u8; 32] = base64url_decode(&input.seed_b64url)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("fixture producer seed must contain 32 bytes"))?;
        let endpoint = url::Url::parse(if input.directed_invite {
            "https://bob.example/"
        } else {
            "https://alice.example/"
        })?;
        let root_seed = if input.directed_invite {
            [81; 32]
        } else {
            [82; 32]
        };
        let root_multibase = ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .as_bytes(),
        );
        let next = ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&[83; 32])
                .verifying_key()
                .as_bytes(),
        );
        let inception = arkret_signatures::webvh::prepare_principal_inception(
            &arkret_signatures::webvh::PrincipalInceptionInput {
                principal_endpoint: &endpoint,
                provider_endpoint: &endpoint,
                local_id: if input.directed_invite {
                    "bob"
                } else {
                    "alice"
                },
                also_known_as: &[],
                version_created_at: at(0),
                root_seed: &root_seed,
                next_root_public_key_multibase: &next,
                witness_policy: None,
            },
        )?;
        let did = Did::new(inception.did.clone())?;
        let mut resolver = arkret_identity::DidWebvhResolver::new();
        resolver.insert_from_https_response(
            &did,
            arkret_identity::DidWebvhDocumentHttpResponse {
                url: arkret_identity::DidWebvhResolver::document_url(&did)?,
                content_type: "application/json".into(),
                body: serde_json::to_vec(&inception.log_entry["state"])?,
            },
        )?;
        resolver.ingest_log(
            &did,
            arkret_identity::DidWebvhLogHttpResponse {
                url: arkret_identity::DidWebvhResolver::log_url(&did)?,
                content_type: "application/jsonl".into(),
                body: serde_json::to_vec(&inception.log_entry)?,
            },
        )?;
        resolver.resolve_did(&did)?;
        let principal = arkret_wire::project_did_to_core_id(&did)?;
        let producer_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let device_id = DeviceId::new(input.device_id.clone())?;
        let device_signer = inkson::event_signer::build_ed25519_device_signer(
            seed,
            did.as_str(),
            device_id.as_str(),
        );
        let signer = Ed25519PayloadSigner::from_did_key_seed(
            seed,
            did.clone(),
            DidUrl::new(format!("{did}#{device_id}")).map_err(anyhow::Error::msg)?,
        );
        let actor = ActorId::account(AccountId::new(
            principal.clone(),
            authority.service_id.clone(),
        ));
        let multibase =
            ed25519_pubkey_to_did_key_multibase(producer_key.verifying_key().as_bytes());
        let root_method = DidUrl::new(format!("did:key:{root_multibase}#{root_multibase}"))
            .map_err(anyhow::Error::msg)?;
        let cert = arkret_test_kit::endpoint_auth::generation_cert_with_hpke(
            actor.as_account_id().unwrap().clone(),
            device_id.clone(),
            root_method.clone(),
            root_seed,
            seed,
            at(0),
            [17; 32],
        )?;
        let bundle = arkret_wire::EndpointAuthBundle {
            service_resolutions: Vec::new(),
            account_id: actor.as_account_id().unwrap().clone(),
            did_webvh_control_proof: arkret_identity::build_webvh_method_history_evidence(
                &serde_json::from_value(inception.log_entry["state"].clone())?,
                vec![inception.log_entry.clone()],
                vec![],
            )?,
            generation_entries: vec![arkret_wire::EndpointGenerationEntry {
                certificate: cert.clone(),
                policy_updates: Vec::new(),
            }],
            capability_certificates: Vec::new(),
        };
        let endpoint_auth_bundle = arkret_wire::EndpointAuthBundleEntry {
            endpoint_auth_bundle_id: bundle.content_id()?,
            bundle,
        };
        let mut authorize = DeviceAuthorizePayload {
            account_generation_cert: Some(cert),
            endpoint_capability_cert: None,
            expected_control_commit_id: None,
            expected_device_commit_id: None,
            device_id: device_id.clone(),
            device_public_key_did: arkret_wire::DidKey::new(format!("did:key:{multibase}"))
                .map_err(anyhow::Error::msg)?,
            hpke_key: NonEmptyString::new(arkret_sdk::encode_multibase_base58btc(
                [vec![0xec, 0x01], vec![17; 32]].concat(),
            ))
            .map_err(anyhow::Error::msg)?,
            algorithms: ["Ed25519", "HPKE-X25519-HKDF-SHA256-AES128GCM"]
                .into_iter()
                .map(|s| NonEmptyString::new(s).map_err(anyhow::Error::msg))
                .collect::<Result<_>>()?,
            device_key_algorithm: NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?,
            authorized_by: DeviceOrPrincipalRef::Principal(principal.clone()),
            scopes: None,
            not_before: at(0),
            expires_at: None,
            authorization_binding_kind: DeviceAuthorizationBindingKind::RegistrationAnchor,
            authorized_generation_ref: 1,
            device_signature: SignatureMaterial::NonEmptyString(
                NonEmptyString::new("pending").map_err(anyhow::Error::msg)?,
            ),
            recovery_session_id: None,
            pairing_challenge_transcript_digest: None,
            pairing_proof_context: None,
            applet_id: None,
        };
        let possession = device_signer
            .sign_raw(&authorize.device_possession_signature_input(actor.as_account_id().unwrap())?)
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        authorize.device_signature = SignatureMaterial::NonEmptyString(
            NonEmptyString::new(base64url_encode(possession)).map_err(anyhow::Error::msg)?,
        );
        let descriptor = FoundingDeviceDescriptor {
            descriptor_version: 1,
            device_id,
            device_public_key_did: authorize.device_public_key_did.clone(),
            device_key_algorithm: FoundingDeviceKeyAlgorithm::Ed25519,
            device_key_purpose: FoundingDeviceKeyPurpose::EventSigningAndMlsIdentity,
            hpke_key: authorize.hpke_key.clone(),
            hpke_key_algorithm: FoundingDeviceHpkeKeyAlgorithm::X25519,
            algorithms: authorize.algorithms.clone(),
            founding_authorize_payload_digest: device_authorize_payload_digest(
                &serde_json::to_value(&authorize)?,
                DigestSuite::Sha256,
            )?,
        };
        let version = inception.log_entry["versionId"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("principal inception version missing"))?
            .to_owned();
        let mut create = arkret_event_draft::bootstrap::build_self_principal_pcr_create(
            arkret_event_draft::bootstrap::SelfPrincipalPcrCreateInput {
                principal_id: principal,
                governance_station_id: authority.service_id.clone(),
                principal_did: did.clone(),
                genesis_salt: GenesisSalt::new(base64url_encode([33; 32]))?,
                trust_domain: TrustDomainId::new("ak:trust_domain:server.local")?,
                initial_resolution: ResolutionCommitment {
                    did: did.clone(),
                    method_history_head: version.clone(),
                    version_id: version.clone(),
                },
                founding_device_descriptor: descriptor,
                initial_join_rule: JoinRule::Closed,
                initial_history_access: HistoryAccess::SinceJoin,
                initial_discoverability: Discoverability::Secret,
                created_at: at(0),
            },
        )?;
        let root = Ed25519PayloadSigner::from_did_key_seed(
            root_seed,
            Did::new(format!("did:key:{root_multibase}"))?,
            root_method,
        );
        arkret_sdk::signatures::sign_event(
            &mut create,
            &root,
            arkret_sdk::signatures::SignEventOptions::new().with_created_at(at(0)),
        )?;
        let source_create = commit(
            &authority.verification_method,
            &authority.signing_key,
            &create,
            0,
            None,
            create.event_id.clone(),
            None,
        )?;
        let mut authorization = TypedEventDraft::<event_spec::DeviceAuthorize>::new(
            ScopeRef::Realm {
                realm_id: RealmId::from_event_id(&create.event_id),
            },
            actor.clone(),
            authorize,
        )?
        .author_with_digest_suite(at(1), DigestSuite::Sha256)?;
        arkret_sdk::signatures::sign_event(
            &mut authorization,
            &signer,
            arkret_sdk::signatures::SignEventOptions::new().with_created_at(at(1)),
        )?;
        arkret_event_draft::bootstrap::build_pcr_genesis_unit(
            create.event().clone(),
            authorization.event().clone(),
        )?;
        let resolution = PrincipalResolutionProjection {
            did: did.clone(),
            method_history_head: version.clone(),
            version_id: version,
            resolution_event_ref: source_create.event_ref.to_string(),
            updated_at: at(0),
        };
        let source_commit = commit(
            &authority.verification_method,
            &authority.signing_key,
            &authorization,
            1,
            Some(source_create.commit_id.clone()),
            source_create.event_ref.clone(),
            None,
        )?;
        let source_authorization = CommittedEventFullView {
            commit: source_commit,
            event: authorization.into_event(),
        };
        let source_create = CommittedEventFullView {
            commit: source_create,
            event: create.into_event(),
        };
        let key = arkret_models_identity::signer_key_operations::ResolvedSignerKey {
            public_key_base64url: Base64UrlString::new(base64url_encode(
                producer_key.verifying_key().as_bytes(),
            ))
            .map_err(anyhow::Error::msg)?,
            authorization_ref: CommittedEventRef {
                event_id: source_authorization.event.event_id.clone(),
                commit_id: source_authorization.commit.commit_id.clone(),
                stream_ref: source_authorization.commit.stream_ref.clone(),
                stream_position: 1,
            },
            revision: CurrentRevision {
                commit_id: source_authorization.commit.commit_id.clone(),
                stream_position: 1,
            },
            governance_generation: 0,
        };
        key.validate()?;
        let identity = FixtureIdentity {
            endpoint_auth_bundle,
            did,
            account_id: actor.as_account_id().unwrap().clone(),
            principal_control_realm_id: source_authorization
                .event
                .require_realm_id()
                .unwrap()
                .clone(),
            document: inception.log_entry["state"].clone(),
            inception_log_entry: inception.log_entry.clone(),
            resolution,
        };
        let mut result = Self {
            authority,
            actor,
            signer,
            key,
            source_create,
            source_authorization,
            identity,
            events: vec![],
            facts: vec![],
            rows: vec![],
            ids: BTreeMap::new(),
            public_blobs: BTreeMap::new(),
            managed_agent: None,
            invite_recipient: None,
            directed_invite: input.directed_invite,
        };
        result.managed_agent = Some(result.build_managed_agent(&seed, &input.device_id)?);
        if input.directed_invite {
            let recipient = BuildInput {
                salt: 10,
                title: String::new(),
                seed_b64url: default_seed(),
                device_id: default_device(),
                board: false,
                empty_board: true,
                encrypted: false,
                demo_notification: false,
                demo_event_redaction: false,
                demo_search_policy: None,
                directed_invite: false,
                plaintext_visible_services: None,
            };
            result.invite_recipient = Some(Box::new(Self::new(&recipient)?));
        }
        Ok(result)
    }

    fn source_commit(
        &self,
        event: Event,
        position: u64,
        previous: Option<StreamCommitId>,
        genesis: EventId,
    ) -> Result<CommittedEventFullView> {
        event.verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)?;
        ensure!(
            event.actual_signer() == &self.actor,
            "managed source must be executed by its real controller"
        );
        arkret_sdk::validate_event_payload(&event.kind, &serde_json::to_value(&event.payload)?)?;
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("managed source proof missing"))?;
        arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
            proof,
            &canonical::canonical_json_bytes(&event.digest_payload()?)?,
            &event.actor_id,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: base64url_decode(self.key.public_key_base64url.as_str())?,
            },
            DigestSuite::Sha256,
        )?;
        let fact =
            arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact {
                endpoint_auth_bundle_id: self
                    .identity
                    .endpoint_auth_bundle
                    .endpoint_auth_bundle_id
                    .clone(),
                event_id: event.event_id.clone(),
                actor: self.actor.clone(),
                device_id: self.source_authorization.event.payload["device_id"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("controller device missing"))?
                    .parse()?,
                verification_method: proof.verification_method.clone(),
                key: self.key.clone(),
                accepted_at: event.created_at,
            };
        fact.validate_event_binding(&event, DigestSuite::Sha256)?;
        let accepted = commit(
            &self.authority.verification_method,
            &self.authority.signing_key,
            &event,
            position,
            previous,
            genesis,
            Some(fact.digest()?),
        )?;
        let full = CommittedEventFullView {
            event,
            commit: accepted,
        };
        fact.validate_commit_binding(&full, DigestSuite::Sha256)?;
        Ok(full)
    }

    fn verify_provision(
        &self,
        request: AgentProvisionRequestBody,
        device_seed: &[u8; 32],
        device_id: &str,
    ) -> Result<()> {
        arkret_signatures::agent::verify_agent_provision(&request)?;
        ensure!(
            request.provision_event.event.require_realm_id()?
                == self.identity.principal_control_realm_id
        );
        let key = ed25519_dalek::SigningKey::from_bytes(device_seed);
        let context = ProducerVerificationContext {
            actor: self.actor.clone(),
            verification_method: DidUrl::new(format!("{}#{device_id}", self.identity.did))
                .map_err(anyhow::Error::msg)?,
            public_key: arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
            digest_suite: DigestSuite::Sha256,
        };
        VerifiedSubmission::verify(request, |_| Ok(context.clone()))?;
        Ok(())
    }

    fn build_managed_agent(
        &self,
        device_seed: &[u8; 32],
        device_id: &str,
    ) -> Result<ManagedAgentFixture> {
        use arkret_models_collaboration::agent_operations::{
            AgentPairingBootstrap, AgentPairingRuntimeIdentity,
        };
        use arkret_models_collaboration::agent_scope::agent_runtime_key_binding_digest;
        use arkret_models_identity::handle::HandleVisibility;
        let controller = self
            .actor
            .as_account_id()
            .ok_or_else(|| anyhow::anyhow!("controller Account missing"))?;
        let seed = if self.directed_invite {
            [42; 32]
        } else {
            [41; 32]
        };
        let birth = ed25519_dalek::SigningKey::from_bytes(&seed);
        let did = Did::new(format!(
            "did:key:{}",
            ed25519_pubkey_to_did_key_multibase(birth.verifying_key().as_bytes())
        ))?;
        let head = canonical::sha256_digest(did.as_str().as_bytes());
        let agent_id = project_did_to_core_id(&did)?;
        let account_id = AccountId::new(agent_id.clone(), controller.station_id.clone());
        let requested_scope: AgentKeyScope = serde_json::from_value(json!({
            "actions":[arkret_wire::CapabilityActionId::EVENT_READ], "resources":[{"kind":"operation","operation":arkret_wire::CapabilityActionId::SELF_COMMITTED_EVENT_READ_SCAN_V1}]
        }))?;
        let digest = arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
            &agent_id,
            &controller.principal_id,
            &requested_scope,
        )?;
        let salt = GenesisSalt::new(base64url_encode([34; 32]))?;
        let assertion = arkret_signatures::agent::sign_agent_birth_anchor(
            &birth, &agent_id, controller, &salt, &digest,
        )?;
        let create = arkret_event_draft::bootstrap::build_owned_agent_genesis(
            arkret_event_draft::bootstrap::AgentPcrCreateEventInput {
                payload: arkret_event_draft::bootstrap::AgentPcrCreatePayloadInput {
                    agent_id: agent_id.clone(),
                    governance_station_id: controller.station_id.clone(),
                    initial_resolution: arkret_models_identity::ResolutionCommitment {
                        did: did.clone(),
                        version_id: format!("synthetic-did-{head}"),
                        method_history_head: head,
                    },
                    genesis_salt: salt,
                    trust_domain: TrustDomainId::new("ak:trust_domain:server.local")?,
                    initial_join_rule: JoinRule::Closed,
                    initial_history_access: HistoryAccess::SinceJoin,
                    initial_discoverability: Discoverability::Secret,
                },
                executed_by: self.actor.clone(),
                created_at: at(3),
            },
            assertion,
        )?;
        let sign = |mut authored: AuthoredEvent| -> Result<Event> {
            let created_at = authored.created_at;
            arkret_sdk::signatures::sign_event(
                &mut authored,
                &self.signer,
                arkret_sdk::signatures::SignEventOptions::new().with_created_at(created_at),
            )?;
            Ok(authored.into_event())
        };
        let genesis_event = sign(create)?;
        let pcr = genesis_event.require_realm_id().unwrap().clone();
        let provision_event = sign(arkret_event_draft::bootstrap::build_agent_provision_intent(
            &controller.principal_id,
            &self.identity.principal_control_realm_id,
            &agent_id,
            &pcr,
            "assistant",
            &digest,
            HandleVisibility::Private,
            None,
            arkret_event_draft::bootstrap::AgentProvisionIntentOptions {
                controller_station_id: controller.station_id.clone(),
                created_at: at(3),
            },
        )?)?;
        let source_genesis = match &self.source_authorization.commit.authority_ref {
            StreamCommitAuthorityRef::GenesisOrChangeEvent(event) => event.clone(),
            _ => bail!("fixture controller source unexpectedly uses authority handoff"),
        };
        let provision = self.source_commit(
            provision_event,
            2,
            Some(self.source_authorization.commit.commit_id.clone()),
            source_genesis,
        )?;
        let genesis = self.source_commit(
            genesis_event.clone(),
            0,
            None,
            genesis_event.event_id.clone(),
        )?;
        let request = AgentProvisionRequestBody {
            agent_id: agent_id.clone(),
            did: arkret_wire::DidKey::new(did.as_str()).map_err(anyhow::Error::msg)?,
            principal_control_realm_id: pcr.clone(),
            slug: "assistant".to_owned(),
            requested_scope: requested_scope.clone(),
            provision_event: arkret_wire::EventAdmissionSubmission::new(provision.event.clone()),
            genesis_event: arkret_wire::EventAdmissionSubmission::new(genesis.event.clone()),
        };
        self.verify_provision(request, device_seed, device_id)?;
        let method = DidUrl::new(format!("{did}#runtime-key-1")).map_err(anyhow::Error::msg)?;
        let pairing_id =
            OpaqueLocalId::new("fixture-assistant-pairing").map_err(anyhow::Error::msg)?;
        let expires_at = at(65);
        let bootstrap = AgentPairingBootstrap {
            arkret_base_url: "https://server.local".into(),
            service_id: controller.station_id.clone(),
            agent_id: agent_id.clone(),
            pairing_request_id: pairing_id.clone(),
            pairing_code: "12345678".into(),
            pairing_expires_at: expires_at,
            runtime_identity: Some(AgentPairingRuntimeIdentity {
                controller_account_id: controller.clone(),
                verification_method: method.clone(),
            }),
        };
        let runtime_key = ed25519_dalek::SigningKey::from_bytes(&[44; 32]);
        let candidate =
            arkret_signatures::agent::RuntimeKeyRequestBuilder::new_with_verification_method(
                &runtime_key,
                bootstrap,
                &method,
            )
            .proof_created_at(at(5))
            .proof_expires_at(at(60))
            .build_approval_request()?
            .body;
        let runtime_digest = agent_runtime_key_binding_digest(
            &agent_id,
            &pairing_id,
            &method,
            &candidate.public_key,
            None,
        )?;
        let transcript = candidate.proof_of_possession.validate_shape(
            &agent_id,
            &pairing_id,
            &method,
            &candidate.public_key,
            &runtime_digest,
            "12345678",
            expires_at,
            at(5),
        )?;
        ensure!(
            arkret_signatures::verify_detached_ed25519_signature(
                &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: runtime_key.verifying_key().to_bytes().to_vec()
                },
                &transcript,
                candidate.proof_of_possession.signature.as_str()
            ),
            "runtime candidate possession signature is invalid"
        );
        use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
        use arkret_signatures::endpoint_auth::sign_endpoint_input;
        let anchor = &self.identity.endpoint_auth_bundle.bundle.generation_entries[0].certificate;
        let proposal = EndpointCapabilityProposal {
            account_id: controller.clone(),
            device_generation: 1,
            delegation_depth: 1,
            issuer_device_id: anchor.anchor_device_id.clone(),
            endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
                agent_id: agent_id.clone(),
                key_id: arkret_wire::AgentKeyId::new("runtime-key-1")?,
                verification_method: method.clone(),
                signing_key: candidate.public_key.key.clone(),
                agent_key_scope_digest: arkret_wire::Hash::new(canonical::canonical_sha256(
                    &requested_scope,
                )?)?,
            },
            not_before: at(5),
            expires_at: at(5) + chrono::Duration::days(30),
        };
        let proof = proposal.clone().with_candidate_pop(sign_endpoint_input(
            &proposal.signing_input()?,
            &runtime_key.to_bytes(),
        )?)?;
        let input = proof.issuer_signing_input(&proposal, at(5))?;
        let certificate = proof.finish(
            &proposal,
            at(5),
            &anchor.anchor_signing_key,
            sign_endpoint_input(&input, device_seed)?,
        )?;
        let authorize_payload = AgentKeyAuthorizePayload {
            endpoint_capability_cert: Some(certificate),
            agent_id: agent_id.clone(),
            key_id: NonEmptyString::new("runtime-key-1").map_err(anyhow::Error::msg)?,
            verification_method: method,
            public_key: candidate.public_key,
            accountable_principal_id: controller.principal_id.clone(),
            agent_key_scope: requested_scope.clone(),
            audience: vec![controller.station_id.to_string()],
            issued_at: at(5),
            expires_at: Some(proposal.expires_at),
            expected_control_commit_id: genesis.commit.commit_id.clone(),
            supersedes: vec![],
            revocation_check_ref: None,
            runtime_attestation: None,
        };
        let authorize = arkret_event_draft::build_agent_key_authorize_intent(
            &authorize_payload,
            ScopeRef::Realm {
                realm_id: pcr.clone(),
            },
            ActorId::account(account_id.clone()),
            self.actor.clone(),
            pcr.event_id(),
            at(5),
        )?
        .author_with_digest_suite(DigestSuite::Sha256)?;
        let runtime_authorization = self.source_commit(
            sign(authorize)?,
            1,
            Some(genesis.commit.commit_id.clone()),
            genesis.event.event_id.clone(),
        )?;
        Ok(ManagedAgentFixture {
            did,
            account_id,
            principal_control_realm_id: pcr,
            provision,
            genesis,
            runtime_authorization,
            runtime_proof: candidate.proof_of_possession,
            requested_scope,
        })
    }

    fn validate_mls_genesis(&self, payload: &MlsGenesisPayload) -> Result<()> {
        payload.validate()?;
        ensure!(
            payload.creator_leaf_authority.authorization_event_ref
                == self.source_authorization.event.event_id,
            "MLS creator authorization differs from the fixture device source"
        );
        let device: DeviceId = self.source_authorization.event.payload["device_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("fixture source device missing"))?
            .parse()?;
        ensure!(
            payload.creator_leaf_authority.endpoint == EndpointId::Device { device_id: device },
            "MLS creator endpoint differs from the fixture device"
        );
        let bytes = |reference: &BlobRef| -> Result<Vec<u8>> {
            let encoded = self
                .public_blobs
                .get(reference.as_str())
                .ok_or_else(|| anyhow::anyhow!("MLS public material missing"))?;
            let bytes = base64url_decode(encoded.as_str())?;
            ensure!(
                format!("ak:blob:{}", canonical::sha256_digest(&bytes)) == reference.as_str(),
                "MLS public material content address differs"
            );
            Ok(bytes)
        };
        let tracker = MlsPublicGroupTracker::from_external(
            &bytes(&payload.group_info_ref)?,
            &bytes(&payload.ratchet_tree_ref)?,
            payload.mls_group_id()?.as_str(),
            0,
        )?;
        ensure!(
            tracker.governance_binding()? == payload.governance_binding,
            "MLS public group governance binding differs from Genesis"
        );
        ensure!(
            tracker.ciphersuite_canonical_id()? == payload.cipher_suite.as_str(),
            "MLS public group suite differs from Genesis"
        );
        let leaves = tracker.leaves()?;
        ensure!(
            leaves.len() == 1
                && leaves[0].leaf_index == 0
                && leaves[0].actor_id == self.actor
                && leaves[0].signature_key
                    == payload.creator_leaf_authority.leaf_signature_key_base64url
                && leaves[0].signature_key == self.key.public_key_base64url,
            "MLS Genesis creator leaf differs from the authorized fixture actor/key"
        );
        Ok(())
    }

    fn append(&mut self, mut authored: AuthoredEvent) -> Result<Event> {
        let accepted_at = authored.created_at;
        arkret_sdk::signatures::sign_event(
            &mut authored,
            &self.signer,
            arkret_sdk::signatures::SignEventOptions::new().with_created_at(accepted_at),
        )?;
        self.append_signed(authored.into_event())
    }

    fn append_signed(&mut self, event: Event) -> Result<Event> {
        let accepted_at = event.created_at;
        let producer = if event.actor_id == self.actor {
            &*self
        } else {
            let recipient = self
                .invite_recipient
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("fixture Event belongs to another Account actor"))?;
            ensure!(
                matches!(
                    event.kind,
                    EventKind::InviteAccept | EventKind::InviteCancel | EventKind::StrandWatchSet
                ) && event.actor_id == recipient.actor,
                "fixture secondary producer must use its own directed Invite or watch cell"
            );
            recipient
        };
        event.verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)?;
        arkret_sdk::validate_event_payload(&event.kind, &serde_json::to_value(&event.payload)?)?;
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("fixture Event omits its producer proof"))?;
        let fact =
            arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact {
                endpoint_auth_bundle_id: producer
                    .identity
                    .endpoint_auth_bundle
                    .endpoint_auth_bundle_id
                    .clone(),
                event_id: event.event_id.clone(),
                actor: event.actor_id.clone(),
                device_id: producer.source_authorization.event.payload["device_id"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("authorization device missing"))?
                    .parse()?,
                verification_method: proof.verification_method.clone(),
                key: producer.key.clone(),
                accepted_at,
            };
        fact.validate_event_binding(&event, DigestSuite::Sha256)?;
        let predecessor = self.events.last().map(|view| view.commit.commit_id.clone());
        let genesis = self
            .events
            .first()
            .map(|view| view.event.event_id.clone())
            .unwrap_or_else(|| event.event_id.clone());
        let accepted = commit(
            &self.authority.verification_method,
            &self.authority.signing_key,
            &event,
            self.events.len() as u64,
            predecessor,
            genesis,
            Some(fact.digest()?),
        )?;
        let full = CommittedEventFullView {
            commit: accepted,
            event: event.clone(),
        };
        fact.validate_commit_binding(&full, DigestSuite::Sha256)?;
        arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
            proof,
            &arkret_sdk::canonical::canonical_json_bytes(&event.digest_payload()?)?,
            &event.actor_id,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: producer.signer.verifying_key().to_bytes().to_vec(),
            },
            DigestSuite::Sha256,
        )?;
        self.project(&full)?;
        self.events.push(full);
        self.facts.push(fact);
        Ok(event)
    }

    fn row<T: Serialize>(
        &mut self,
        full: &CommittedEventFullView,
        selector: CurrentSelector,
        value: T,
    ) -> Result<()> {
        self.rows.retain(
            |row| !matches!(row, CurrentState::Value { selector: old, .. } if old == &selector),
        );
        self.rows.push(CurrentState::Value {
            selector,
            revision: CurrentRevision {
                commit_id: full.commit.commit_id.clone(),
                stream_position: full.commit.stream_position,
            },
            value: serde_json::to_value(value)?,
        });
        Ok(())
    }

    fn project(&mut self, full: &CommittedEventFullView) -> Result<()> {
        match full.event.kind {
            EventKind::RealmCreate => {
                let payload = full.event.typed_payload::<event_spec::RealmCreate>()?;
                self.row(full, CurrentSelector::RealmGenesis, payload.object)?;
                self.row(
                    full,
                    CurrentSelector::RealmAuthorityRoot,
                    arkret_wire::RealmAuthorityRootValue {
                        controller_actor_id: full.event.actor_id.clone(),
                        controller_epoch: 0,
                        authority_generation: 0,
                        authority_event_ref: full.event.event_id.clone(),
                    },
                )?;
            }
            EventKind::RealmProfile => self.row(
                full,
                CurrentSelector::RealmProfile,
                full.event.typed_payload::<event_spec::RealmProfile>()?,
            )?,
            EventKind::RealmPolicyBundle => self.row(
                full,
                CurrentSelector::RealmPolicyBundle,
                full.event
                    .typed_payload::<event_spec::RealmPolicyBundle>()?,
            )?,
            EventKind::RealmPlaintextVisibleServices => self.row(
                full,
                CurrentSelector::RealmPlaintextVisibleServices,
                full.event
                    .typed_payload::<event_spec::RealmPlaintextVisibleServices>()?,
            )?,
            EventKind::RealmJoinRule => {
                let payload = full.event.typed_payload::<event_spec::RealmJoinRule>()?;
                self.row(full, CurrentSelector::RealmJoinRule, payload.value)?;
            }
            EventKind::RealmHistoryAccess => {
                let payload = full
                    .event
                    .typed_payload::<event_spec::RealmHistoryAccess>()?;
                self.row(full, CurrentSelector::RealmHistoryAccess, payload.to)?;
            }
            EventKind::RealmDiscovery => {
                let payload = full.event.typed_payload::<event_spec::RealmDiscovery>()?;
                self.row(full, CurrentSelector::RealmDiscovery, payload.value)?;
            }
            EventKind::MemberState => {
                let payload = full.event.typed_payload::<event_spec::MemberState>()?;
                if let Some(binding) = &payload.agent_controller_binding {
                    let agent = self
                        .managed_agent
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("Agent membership source missing"))?;
                    ensure!(
                        payload.member_id == ActorId::account(agent.account_id.clone())
                            && binding.controller_account_id == self.identity.account_id
                            && binding.controller_terminal_event_ref.is_none()
                            && full.event.created_at
                                >= agent.runtime_authorization.commit.committed_at
                            && self.events.iter().any(|row| row.event.kind
                                == EventKind::MemberState
                                && row.event.event_id
                                    == binding.controller_membership_generation_ref
                                && row
                                    .event
                                    .as_member_state()
                                    .is_ok_and(|controller| controller.member_id == self.actor
                                        && controller.membership == MembershipPayloadState::Join)),
                        "Agent membership lacks its exact current controller and accepted managed source"
                    );
                }
                self.row(
                    full,
                    CurrentSelector::MemberState {
                        actor_id: payload.member_id,
                    },
                    arkret_wire::MemberStateValue {
                        membership: match payload.membership {
                            MembershipPayloadState::Join => arkret_wire::MembershipState::Join,
                            MembershipPayloadState::Knock => arkret_wire::MembershipState::Knock,
                            MembershipPayloadState::Leave => arkret_wire::MembershipState::Leave,
                            MembershipPayloadState::Ban => arkret_wire::MembershipState::Ban,
                        },
                    },
                )?;
            }
            EventKind::MlsGenesis => {
                let payload = full.event.typed_payload::<event_spec::MlsGenesis>()?;
                self.validate_mls_genesis(&payload)?;
                ensure!(
                    !self
                        .events
                        .iter()
                        .any(|row| row.event.kind == EventKind::MlsGenesis),
                    "fixture scope already has MLS Genesis"
                );
                self.row(
                    full,
                    CurrentSelector::MlsGroup {
                        scope_ref: payload.effective_scope().clone(),
                    },
                    arkret_wire::MlsGroupValue {
                        effective_scope: payload.effective_scope().clone(),
                        genesis_event_ref: full.event.event_id.clone(),
                        cipher_suite: payload.cipher_suite,
                        current_mls_commit_event_ref: full.event.event_id.clone(),
                        epoch: 0,
                        current_key_access_revision: 0,
                        covered_key_access_revision: 0,
                        public_tree_ref: payload.ratchet_tree_ref,
                    },
                )?;
            }
            EventKind::SpaceCreate => {
                let payload = full.event.typed_payload::<event_spec::SpaceCreate>()?;
                let mut space = payload.object;
                let id = SpaceId::from_event_id(&full.event.event_id);
                let parent = space.parent_space_id.take();
                space.id = Some(id.clone());
                self.row(
                    full,
                    CurrentSelector::Space {
                        space_id: id.clone(),
                    },
                    space,
                )?;
                self.row(
                    full,
                    CurrentSelector::SpaceParent {
                        space_id: id.clone(),
                    },
                    json!({"parent_space_id": parent}),
                )?;
            }
            EventKind::SpaceUpdate => {
                let update = full.event.typed_payload::<event_spec::SpaceUpdate>()?;
                let patch = &update.patch;
                let selector = CurrentSelector::Space {
                    space_id: update.space_id.clone(),
                };
                let prior = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: key,
                            value,
                            ..
                        } if key == &selector => Some(value),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("fixture Space update requires its current value")
                    })?;
                let mut post = patch.apply_for_typed_target(prior, update.space_id.as_str())?;
                post["updated_by"] = serde_json::to_value(&full.event.actor_id)?;
                post["updated_at"] = json!(arkret_sdk::canonical::format_timestamp_canonical(
                    full.event.created_at.max(full.commit.committed_at),
                ));
                self.row(full, selector, serde_json::from_value::<Space>(post)?)?;
            }
            EventKind::StrandCreate => {
                let payload = full.event.typed_payload::<event_spec::StrandCreate>()?;
                let mut strand = payload.object;
                let id = StrandId::from_event_id(&full.event.event_id);
                strand.id = Some(id.clone());
                // Lifecycle is reducer-derived. Real create drafts omit it;
                // only the accepted fixture projector stamps the initial state.
                strand.state = Some(ObjectState::Active);
                self.row(full, CurrentSelector::Strand { strand_id: id }, strand)?;
            }
            EventKind::StrandUpdate => {
                let update = full.event.typed_payload::<event_spec::StrandUpdate>()?;
                let patch = &update.patch;
                let selector = CurrentSelector::Strand {
                    strand_id: update.strand_id.clone(),
                };
                let prior = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: key,
                            value,
                            ..
                        } if key == &selector => Some(value),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("fixture Strand update requires its current value")
                    })?;
                update.validate_chat_rank_update(prior)?;
                let mut post = patch.apply_for_typed_target(prior, update.strand_id.as_str())?;
                post["updated_by"] = serde_json::to_value(&full.event.actor_id)?;
                post["updated_at"] = json!(arkret_sdk::canonical::format_timestamp_canonical(
                    full.event.created_at.max(full.commit.committed_at),
                ));
                self.row(full, selector, serde_json::from_value::<Strand>(post)?)?;
            }
            EventKind::StrandWatchSet => {
                let watch = full.event.typed_payload::<event_spec::StrandWatchSet>()?;
                ensure!(
                    full.event.actor_id.as_account_id().is_some()
                        && full.event.executed_by.is_none(),
                    "fixture watch must belong to its complete authenticated Actor"
                );
                let strand = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: CurrentSelector::Strand { strand_id },
                            value,
                            ..
                        } if strand_id == &watch.strand_id => Some(value),
                        _ => None,
                    })
                    .ok_or_else(|| anyhow::anyhow!("fixture watch requires its original Strand"))?;
                let strand: Strand = serde_json::from_value(strand.clone())?;
                ensure!(
                    strand.state == Some(ObjectState::Active)
                        && full.event.scope_ref
                            == (ScopeRef::Realm {
                                realm_id: full.event.require_realm_id().unwrap().clone()
                            }),
                    "fixture watch requires the active Realm-default Strand namespace"
                );
                let selector = CurrentSelector::StrandWatch {
                    strand_id: watch.strand_id,
                    watcher_actor_id: full.event.actor_id.clone(),
                };
                let current = self
                    .rows
                    .iter()
                    .find_map(|row| match row {
                        CurrentState::Value {
                            selector: existing,
                            value,
                            ..
                        } if existing == &selector => Some(value.clone()),
                        _ => None,
                    })
                    .map(serde_json::from_value::<StrandWatchValue>)
                    .transpose()?;
                if current != watch.expected_value {
                    return Err(FixtureWatchConflict.into());
                }
                let value = match watch.level {
                    Some(level) => StrandWatchValue::Set(StrandWatchExpectedValue {
                        level,
                        level_public: watch.level_public,
                    }),
                    None => StrandWatchValue::Cleared(()),
                };
                self.row(full, selector, value)?;
            }
            EventKind::MessageCreate => {
                let message = full.event.typed_payload::<event_spec::MessageCreate>()?;
                ensure!(
                    self.rows.iter().any(|row| matches!(row,
                                            CurrentState::Value {
                                                selector: CurrentSelector::Strand { strand_id }, ..
                    } if Some(strand_id)==message.strand_id.as_ref()
                                        )),
                    "fixture Message requires its exact existing Strand"
                );
                self.row(
                    full,
                    CurrentSelector::MessageRevision {
                        message_id: MessageId::from_event_id(&full.event.event_id),
                    },
                    message,
                )?;
            }
            EventKind::MessageRevise => {
                let revision = full.event.typed_payload::<event_spec::MessageRevise>()?;
                ensure!(
                    self.events.iter().any(|original| original.event.kind
                        == EventKind::MessageCreate
                        && MessageId::from_event_id(&original.event.event_id)
                            == revision.message_id
                        && original.event.require_realm_id().unwrap()
                            == full.event.require_realm_id().unwrap()
                        && original.event.scope_ref == full.event.scope_ref
                        && original.event.actor_id == full.event.actor_id),
                    "fixture edit requires the author's original Message in the same scope"
                );
                self.row(
                    full,
                    CurrentSelector::MessageRevision {
                        message_id: revision.message_id.clone(),
                    },
                    revision,
                )?;
            }
            EventKind::PolicySet => {
                let policy = full.event.typed_payload::<event_spec::PolicySet>()?;
                policy.validate()?;
                let arkret_sdk::PolicySetValue::Governance(value) = policy.value else {
                    anyhow::bail!("fixture Policy must be a governance document");
                };
                ensure!(
                    value.realm_id.as_ref() == Some(&full.event.require_realm_id().unwrap()),
                    "fixture Policy Realm differs"
                );
                self.row(
                    full,
                    CurrentSelector::Policy {
                        policy_id: policy.policy_id,
                    },
                    value,
                )?;
            }
            EventKind::Redaction => {
                let redaction = full.event.typed_payload::<event_spec::Redaction>()?;
                ensure!(
                    redaction.target_ref.as_str().starts_with("ak:event:"),
                    "fixture supports exact Event cropping only"
                );
                let mut value: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue = serde_json::from_value(json!({"assertions":[{
                    "tag_id":format!("{}:0",full.event.event_id),"value":redaction
                }]}))?;
                let selector = CurrentSelector::ObjectRedaction {
                    target_ref: redaction.target_ref.to_string(),
                };
                if let Some(CurrentState::Value {
                    value: previous, ..
                }) = self.rows.iter().find(|row| {
                    matches!(row,
                        CurrentState::Value { selector: held, .. } if held == &selector
                    )
                }) {
                    let previous: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue = serde_json::from_value(previous.clone())?;
                    value.assertions.extend(previous.assertions);
                    value.assertions.sort_by(|a, b| a.tag_id.cmp(&b.tag_id));
                }
                value.validate_for_subject(redaction.target_ref.as_str())?;
                self.row(full, selector, value)?;
            }
            EventKind::StrandMove | EventKind::StrandReorder => {
                let (board_space_id, strand_id, list_space_id, rank) =
                    if full.event.kind == EventKind::StrandMove {
                        let p = full.event.typed_payload::<event_spec::StrandMove>()?;
                        (p.board_space_id, p.strand_id, p.target_space_id, p.rank)
                    } else {
                        let p = full.event.typed_payload::<event_spec::StrandReorder>()?;
                        (
                            p.board_space_id,
                            p.strand_id,
                            Some(p.space_id),
                            Some(p.rank),
                        )
                    };
                self.row(
                    full,
                    CurrentSelector::StrandPosition {
                        board_space_id,
                        strand_id,
                    },
                    match (list_space_id, rank) {
                        (Some(list_space_id), Some(rank)) => Some(
                            arkret_models_collaboration::objects::strand::StrandPositionCurrent {
                                list_space_id,
                                rank,
                            },
                        ),
                        (None, None) => None,
                        _ => anyhow::bail!("invalid Strand move destination"),
                    },
                )?;
            }
            EventKind::RealmSetDefaultStrand => {
                let payload = full
                    .event
                    .typed_payload::<event_spec::RealmSetDefaultStrand>()?;
                self.row(
                    full,
                    CurrentSelector::RealmSetDefaultStrand,
                    json!({"default_strand_id": payload.strand_id}),
                )?;
            }
            EventKind::InviteCreate => {
                use arkret_models_collaboration::governance::membership_invite::{
                    InviteDirectedInviteeValue, InviteLiveTargetOccupant,
                };
                let payload = full.event.typed_payload::<event_spec::InviteCreate>()?;
                let invite_id = InviteId::from_event_id(&full.event.event_id);
                self.row(
                    full,
                    CurrentSelector::InviteLifecycle {
                        invite_id: invite_id.clone(),
                    },
                    InviteState::Pending,
                )?;
                self.row(
                    full,
                    CurrentSelector::InviteDirectedInvitee { invite_id },
                    InviteDirectedInviteeValue {
                        invitee_account_id: payload.invitee_account_id.clone(),
                    },
                )?;
                self.row(
                    full,
                    CurrentSelector::InviteLiveTarget {
                        invitee_account_id: payload.invitee_account_id,
                    },
                    Some(InviteLiveTargetOccupant {
                        create_event_id: full.event.event_id.clone(),
                    }),
                )?;
            }
            EventKind::InviteAccept | EventKind::InviteCancel => {
                use arkret_models_collaboration::governance::membership_invite::{
                    InviteCancelTargetState, InviteCreatePayload, InviteDirectedInviteeValue,
                    InviteExpectedState, InviteLiveTargetOccupant,
                };
                let (invite_id, invitee, expected_state, next_state) =
                    if full.event.kind == EventKind::InviteAccept {
                        let accept = full.event.typed_payload::<event_spec::InviteAccept>()?;
                        accept.validate_actor(&full.event.actor_id)?;
                        (
                            accept.invite_id,
                            full.event
                                .actor_id
                                .as_account_id()
                                .cloned()
                                .ok_or_else(|| {
                                    anyhow::anyhow!("Invite accept requires a complete Account")
                                })?,
                            accept.expected_state,
                            InviteState::Accepted,
                        )
                    } else {
                        let decline = full.event.typed_payload::<event_spec::InviteCancel>()?;
                        ensure!(
                            decline.target_state == InviteCancelTargetState::Rejected,
                            "only the invitee's decline is supported by this fixture"
                        );
                        (
                            decline.invite_id,
                            decline.invitee_account_id,
                            decline.expected_state,
                            InviteState::Rejected,
                        )
                    };
                let recipient = self.invite_recipient.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("fixture has no registered directed Invite recipient")
                })?;
                ensure!(
                    full.event.actor_id == recipient.actor
                        && full.event.scope_ref
                            == (ScopeRef::Realm {
                                realm_id: full.event.require_realm_id().unwrap().clone()
                            })
                        && invitee == recipient.identity.account_id
                        && expected_state == InviteExpectedState::Pending,
                    "directed Invite response differs from its registered recipient/prestate"
                );
                let source = self
                    .events
                    .iter()
                    .find(|source| {
                        source.event.kind == EventKind::InviteCreate
                            && InviteId::from_event_id(&source.event.event_id) == invite_id
                            && source.event.require_realm_id().unwrap()
                                == full.event.require_realm_id().unwrap()
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("directed Invite response has no accepted Create")
                    })?;
                let create: InviteCreatePayload =
                    source.event.typed_payload::<event_spec::InviteCreate>()?;
                ensure!(
                    create.invitee_account_id == recipient.identity.account_id
                        && full.event.created_at < create.expires_at,
                    "directed Invite create recipient or expiry differs"
                );
                let expected = [
                    (
                        CurrentSelector::InviteLifecycle {
                            invite_id: invite_id.clone(),
                        },
                        serde_json::to_value(InviteState::Pending)?,
                    ),
                    (
                        CurrentSelector::InviteDirectedInvitee {
                            invite_id: invite_id.clone(),
                        },
                        serde_json::to_value(InviteDirectedInviteeValue {
                            invitee_account_id: create.invitee_account_id.clone(),
                        })?,
                    ),
                    (
                        CurrentSelector::InviteLiveTarget {
                            invitee_account_id: create.invitee_account_id.clone(),
                        },
                        serde_json::to_value(Some(InviteLiveTargetOccupant {
                            create_event_id: source.event.event_id.clone(),
                        }))?,
                    ),
                ];
                for (selector, expected_value) in expected {
                    ensure!(
                        self.rows.iter().any(|row| matches!(row,
                        CurrentState::Value { selector: actual, value, .. }
                            if actual == &selector && value == &expected_value)),
                        "directed Invite response does not match its locked current prestate"
                    );
                }
                let member = CurrentSelector::MemberState {
                    actor_id: full.event.actor_id.clone(),
                };
                let joined = next_state == InviteState::Accepted;
                if joined {
                    ensure!(self.rows.iter().any(|row| matches!(row,
                        CurrentState::Value { selector, value, .. }
                            if selector == &member && value.get("membership").and_then(Value::as_str) == Some("leave"))),
                        "directed Invite acceptance requires an accepted leave prestate");
                }
                self.row(
                    full,
                    CurrentSelector::InviteLifecycle { invite_id },
                    next_state,
                )?;
                if joined {
                    self.row(
                        full,
                        member,
                        arkret_wire::MemberStateValue {
                            membership: arkret_wire::MembershipState::Join,
                        },
                    )?;
                }
                self.row(
                    full,
                    CurrentSelector::InviteLiveTarget {
                        invitee_account_id: create.invitee_account_id,
                    },
                    Option::<InviteLiveTargetOccupant>::None,
                )?;
            }
            EventKind::RealmArchive | EventKind::RealmRestore => {
                let archived = if full.event.kind == EventKind::RealmArchive {
                    full.event.as_realm_archive()?;
                    true
                } else {
                    full.event.as_realm_restore()?;
                    false
                };
                // The registered lifecycle current value is the closed archived
                // boolean object; this bounded projection has no raw-row input.
                self.row(
                    full,
                    CurrentSelector::RealmArchive,
                    json!({ "archived": archived }),
                )?;
            }
            _ => bail!(
                "fixture cannot project unregistered fixture kind {}",
                full.event.kind
            ),
        }
        Ok(())
    }

    fn author<K: EventSpec>(&mut self, realm: &RealmId, payload: K::Payload) -> Result<Event> {
        let authored = TypedEventDraft::<K>::new(
            ScopeRef::Realm {
                realm_id: realm.clone(),
            },
            self.actor.clone(),
            payload,
        )?
        .author_with_digest_suite(at(self.events.len() + 10), DigestSuite::Sha256)?;
        self.append(authored)
    }

    fn finish(self) -> Result<Fixture> {
        let notification_deltas = notification_deltas(&self.events, &self.identity.account_id)?;
        let last = self
            .events
            .last()
            .ok_or_else(|| anyhow::anyhow!("fixture cannot be empty"))?;
        let mut snapshot = RealmStateSnapshot {
            purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
            history_basis: None,
            snapshot_id: RealmSnapshotId::from_digest([0; 32]),
            realm_id: Some(last.event.require_realm_id().unwrap().clone()),
            governance_generation: 0,
            visible_stream_heads: vec![CommitStreamHead {
                stream_ref: last.commit.stream_ref.clone(),
                stream_position: last.commit.stream_position,
                commit_id: last.commit.commit_id.clone(),
            }],
            current_state_entries: self.rows,
            retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
                history_access: self
                    .events
                    .iter()
                    .rev()
                    .find(|full| full.event.kind == EventKind::RealmHistoryAccess)
                    .map(|full| {
                        serde_json::to_value(&full.event.payload)
                            .and_then(serde_json::from_value::<HistoryAccessPayload>)
                            .map(|payload| payload.to)
                    })
                    .transpose()?
                    .unwrap_or(HistoryAccess::AllHistoryForCurrentMembers),
                stream_floors: vec![arkret_wire::StreamHistoryFloor {
                    stream_ref: last.commit.stream_ref.clone(),
                    oldest_position: 0,
                }],
            },
            created_at: last.event.created_at,
            // Replaced below after computing the snapshot ID over the unsigned fields.
            signature: last.commit.signature.clone(),
        };
        snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_sdk::canonical::sha256_bytes(
            &arkret_sdk::canonical::canonical_json_bytes(&unsigned(
                &snapshot,
                &["snapshot_id", "signature"],
            )?)?,
        ));
        snapshot.signature = arkret_signatures::detached_object::sign_detached_object(
            &unsigned(&snapshot, &["signature"])?,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            self.authority.verification_method.clone(),
            snapshot.created_at,
            &self.authority.signing_key,
        )?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &snapshot.signature,
            &unsigned(&snapshot, &["signature"])?,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: self
                    .authority
                    .signing_key
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
        )?;
        use arkret_test_kit::commit_log::AuthorityCommitStore as _;
        let store = arkret_test_kit::commit_log::MemoryAuthorityCommitStore::default();
        for full in &self.events {
            store.append(&full.event, full.commit.clone())?;
        }
        use arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry;
        use arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow;
        let current = AccountStateView {
            realm_id: snapshot.realm_id.as_ref().unwrap().clone(),
            governance_generation: snapshot.governance_generation,
            stream_heads: snapshot.visible_stream_heads.clone(),
            entries: snapshot.current_state_entries.clone(),
        };
        current.validate()?;
        // Garth stages shape/cut validation only here. Content IDs and real
        // signatures above are independent checks; live authentication occurs
        // when the browser consumes these through its bound own-Station client.
        garth::replica::RealmReplica::new(snapshot.realm_id.as_ref().unwrap().clone())
            .install_snapshot(snapshot.clone())?;
        ensure!(
            snapshot.snapshot_id
                == RealmSnapshotId::from_digest(arkret_sdk::canonical::sha256_bytes(
                    &arkret_sdk::canonical::canonical_json_bytes(&unsigned(
                        &snapshot,
                        &["snapshot_id", "signature"]
                    )?)?
                )),
            "snapshot content ID mismatch"
        );
        let account_entry = RealmSyncEntry {
            baseline: Some(
                arkret_models_collaboration::sync_frames::account_subscribe::RealmDetailBaseline {
                    snapshot_cursor: format!(
                        "ak:cursor:{}",
                        base64url_encode(arkret_sdk::canonical::sha256_bytes(
                            &arkret_sdk::canonical::canonical_json_bytes(&snapshot)?
                        ))
                    ),
                    cut_revision: snapshot
                        .visible_stream_heads
                        .iter()
                        .map(|head| head.stream_position)
                        .max()
                        .unwrap_or(0),
                    coverage: AccountCurrentCoverage {
                        realm_id: snapshot.realm_id.as_ref().unwrap().clone(),
                        stream_heads: snapshot.visible_stream_heads.clone(),
                        complete_for_authorized_streams: true,
                    },
                    complete: true,
                },
            ),
            streams: Some(
                snapshot
                    .visible_stream_heads
                    .iter()
                    .map(|head| RealmStreamWindow {
                        stream_ref: head.stream_ref.clone(),
                        head_commit_ref: head.commit_id.clone(),
                        next_position: head.stream_position + 1,
                        limited: false,
                        max_window_event_count: 100,
                        complete: true,
                        preview_only: None,
                        window_start_basis: None,
                        e2ee_epoch: None,
                    })
                    .collect(),
            ),
            current: Some(current),
            committed_events: Some(
                self.events
                    .iter()
                    .cloned()
                    .map(CommittedEventView::Full)
                    .collect(),
            ),
            ..Default::default()
        };
        Ok(Fixture {
            snapshot,
            committed_events: self.events,
            signer_facts: self.facts,
            source_create: self.source_create,
            source_authorization: self.source_authorization,
            identity: self.identity,
            invite_recipient: self
                .invite_recipient
                .map(|recipient| FixturePrincipalSource {
                    identity: recipient.identity,
                    source_create: recipient.source_create,
                    source_authorization: recipient.source_authorization,
                }),
            account_entry,
            ids: self.ids,
            public_blobs: self.public_blobs,
            managed_agent: self
                .managed_agent
                .ok_or_else(|| anyhow::anyhow!("managed Agent source missing"))?,
            notification_deltas,
        })
    }
}

pub(super) fn realm_list(input: Value) -> Result<Value> {
    use arkret_models_collaboration::sync_frames::demand_sync::{
        AccountRealmView, RealmListMembership, RealmListPage,
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        fixtures: Vec<Fixture>,
    }
    let input: Input = serde_json::from_value(input)?;
    let mut items = Vec::new();
    for (index, fixture) in input.fixtures.into_iter().enumerate() {
        let title = fixture
            .snapshot
            .current_state_entries
            .iter()
            .find_map(|row| {
                let CurrentState::Value {
                    selector, value, ..
                } = row;
                matches!(selector, CurrentSelector::RealmProfile)
                    .then(|| serde_json::from_value::<RealmProfile>(value.clone()))
            })
            .transpose()?
            .map(|profile| profile.title);
        items.push(AccountRealmView {
            realm_id: fixture.snapshot.realm_id.as_ref().unwrap().clone(),
            revision: fixture.committed_events.len() as u64,
            activity_position: index as u64,
            membership: RealmListMembership::Join,
            title,
            default_strand_id: None,
        });
    }
    let snapshot_cursor = format!(
        "ak:cursor:{}",
        base64url_encode(arkret_sdk::canonical::sha256_bytes(
            &arkret_sdk::canonical::canonical_json_bytes(&items)?
        ))
    );
    let page = RealmListPage {
        snapshot_cursor,
        snapshot_revision: items.iter().map(|row| row.revision).sum(),
        has_more: false,
        items,
        next_cursor: None,
    };
    page.validate()?;
    Ok(serde_json::to_value(page)?)
}

pub(super) fn build(input: Value) -> Result<Value> {
    let mut input: BuildInput = serde_json::from_value(input)?;
    ensure!(
        !input.demo_event_redaction || input.demo_notification,
        "Event crop requires its demo Message"
    );
    ensure!(
        input.demo_search_policy.is_none()
            || (input.demo_notification && !input.demo_event_redaction),
        "Search Policy requires its independent demo Message fixture"
    );
    ensure!(
        [9, 10, 11, 12, 13].contains(&input.salt),
        "fixture salt is not registered"
    );
    ensure!(
        !input.demo_notification || (input.salt == 9 && !input.encrypted),
        "demo notification requires the registered unencrypted Demo Realm"
    );
    if input.directed_invite {
        ensure!(
            input.salt == 10 && !input.board && !input.encrypted && !input.demo_notification,
            "directed Invite requires the registered plaintext invited Realm"
        );
        input.seed_b64url = base64url_encode([2; 32]);
        input.device_id = "ak:device:01964137-0000-7000-8000-0000000000b1".to_owned();
    }
    let mut builder = Builder::new(&input)?;
    inkson::operation::set_authoring_station_id(Some(builder.authority.service_id.clone()));
    let did = builder.identity.did.to_string();
    let create = inkson::event_builders::build_realm_create_event(
        GenesisSalt::new(base64url_encode([input.salt; 32]))?,
        &did,
        "listed",
        "invite",
        if input.encrypted {
            "since_join"
        } else {
            "all_history_for_current_members"
        },
        "standard",
        "ak:trust_domain:server.local",
    )?
    .into_intent()
    .with_created_at(at(10))
    .author_with_digest_suite(DigestSuite::Sha256)?;
    let genesis = builder.append(create)?;
    let realm = genesis.require_realm_id()?;
    let facets = inkson::event_builders::RealmBootstrapFacets {
        station_id: builder.authority.service_id.clone(),
        actor_id: did,
        notary_did: String::new(),
        notary_service_origin: "https://server.local".to_owned(),
        title: input.title,
        summary: Some(
            match input.salt {
                9 => "Shared demo Realm served by mocked server",
                11 => "Board and discussion scope",
                12 => "Related scope fixture",
                13 => "Mocks the live first-account PCR floor advisory condition",
                _ => "SDK typed fixture Realm",
            }
            .to_owned(),
        ),
        discoverability: "listed".to_owned(),
        join_rule: "invite".to_owned(),
        history_access: if input.encrypted {
            "since_join"
        } else {
            "all_history_for_current_members"
        }
        .to_owned(),
        federation_policy: "open".to_owned(),
        alias: None,
        plaintext_visible_services: vec![],
    };
    for intent in inkson::event_builders::build_realm_bootstrap_facet_intents(
        &facets,
        realm.as_str(),
        DigestSuite::Sha256,
    )? {
        builder.append(
            intent
                .with_created_at(at(builder.events.len() + 10))
                .author_with_digest_suite(DigestSuite::Sha256)?,
        )?;
    }
    if let Some(services) = input.plaintext_visible_services.clone() {
        builder.author::<event_spec::RealmPlaintextVisibleServices>(&realm, services)?;
    }
    let member =
        inkson::event_builders::build_realm_bootstrap_membership_intent(&facets, realm.as_str())?;
    builder.append(
        member
            .with_created_at(at(builder.events.len() + 10))
            .author_with_digest_suite(DigestSuite::Sha256)?,
    )?;
    // The creator's join and position zero belong to this registered atomic
    // unit, so since_join uses the stream-start floor (history-visibility 3.1).
    arkret_models_collaboration::authority_commit::OrdinaryRealmBootstrapUnitSubmission {
        unit_kind: arkret_models_collaboration::authority_commit::OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        idempotency_key: serde_json::from_value::<UuidV7>(json!("01904100-0000-7000-8000-000000000009"))?,
        events: builder.events.iter().map(|full| EventAdmissionSubmission::new(full.event.clone())).collect(),
    }.validate()?;
    if input.board && !input.empty_board {
        let mut spaces: Vec<SpaceId> = Vec::new();
        for (key, title, kind, parent, rank) in [
            ("board", "Persisted demo board", "board", None, "U"),
            (
                "second_board",
                "Secondary planning board",
                "board",
                None,
                "V",
            ),
            ("todo", "To Do", "list", Some(0), "U"),
            ("progress", "In Progress", "list", Some(0), "f"),
            ("done", "Done", "list", Some(0), "p"),
            ("second_list", "Selected Backlog", "list", Some(1), "U"),
        ] {
            let mut space = Space::create_object(realm.clone(), kind, title, builder.actor.clone());
            space.created_at = at(builder.events.len() + 10);
            space.state = Some(SpaceState::Active);
            space.rank = Some(rank.to_owned());
            space.parent_space_id = parent.map(|index| spaces[index].clone());
            let event = builder
                .author::<event_spec::SpaceCreate>(&realm, SpaceCreatePayload::new(space))?;
            let id = SpaceId::from_event_id(&event.event_id);
            builder.ids.insert(key.to_owned(), id.to_string());
            spaces.push(id);
        }
        for (index, key, title, board, list, rank) in [
            (0, "review", "Legal review for public beta", 0, 2, "U"),
            (1, "scope", "Onboarding copy", 0, 3, "U"),
            (2, "security", "Security sign-off", 0, 4, "U"),
            (3, "secondary", "Secondary board card", 1, 5, "U"),
        ] {
            let mut strand = Strand::new_create(realm.clone(), title, builder.actor.clone());
            strand.created_at = at(builder.events.len() + 10);
            strand.state = Some(ObjectState::Active);
            strand.tracks = serde_json::from_value(json!({
                "synthesis": {"primary": true, "profile": "kanban_card"},
                "discussion": {"profile": "discussion"}
            }))?;
            if let Some(metadata) = strand.metadata.as_mut() {
                metadata
                    .fields
                    .insert("strand_kind".to_owned(), json!("card"));
                metadata.summary = Some(
                    [
                        "Finalize external processor wording before launch checklist can move.",
                        "Waiting on discussion-scoped feedback from support and docs reviewers.",
                        "Projection detected a stale column head after an offline move.",
                        "Only visible after the Board selector switches projection scope.",
                    ][index]
                        .to_owned(),
                );
                metadata.fields.insert(
                    "labels".to_owned(),
                    [
                        json!(["legal", "beta"]),
                        json!(["copy", "support"]),
                        json!(["security", "reviewed"]),
                        json!(["planning"]),
                    ][index]
                        .clone(),
                );
                metadata.fields.insert(
                    "due_at".to_owned(),
                    json!(["May 08", "May 10", "May 01", "May 12"][index]),
                );
                if index == 0 {
                    metadata
                        .fields
                        .insert("discussion_visibility".to_owned(), json!("locked"));
                    metadata.fields.insert("locked_reason".to_owned(), json!("You can see that a restricted discussion is linked, but not its name or members."));
                }
            }
            let event = builder.author::<event_spec::StrandCreate>(
                &realm,
                StrandCreatePayload {
                    object: strand,
                    participant_authority_digest: None,
                    audience_revision: None,
                },
            )?;
            let id = StrandId::from_event_id(&event.event_id);
            builder.ids.insert(key.to_owned(), id.to_string());
            builder.author::<event_spec::StrandMove>(
                &realm,
                StrandMovePayload::new(
                    spaces[board].clone(),
                    id.clone(),
                    spaces[list].clone(),
                    rank,
                )
                .with_expected_absence(),
            )?;
        }
        // Navigation tests need actual standalone Chats, separately from Cards'
        // embedded discussion tracks. All rows still come from native admission.
        for (index, key, title) in [
            (0, "chat_general", "Team discussion"),
            (1, "chat_operations", "Operations"),
            (2, "chat_planning", "Planning"),
        ] {
            let mut strand = Strand::new_create(realm.clone(), title, builder.actor.clone());
            strand.chat_rank = Some(["H", "O", "U"][index].into());
            strand.created_at = at(builder.events.len() + 10);
            strand.tracks = serde_json::from_value(
                json!({"discussion":{"primary":true,"profile":"discussion"}}),
            )?;
            let event = builder.author::<event_spec::StrandCreate>(
                &realm,
                StrandCreatePayload {
                    object: strand,
                    participant_authority_digest: None,
                    audience_revision: None,
                },
            )?;
            let id = StrandId::from_event_id(&event.event_id);
            builder.ids.insert(key.to_owned(), id.to_string());
            if index == 0 {
                builder.author::<event_spec::RealmSetDefaultStrand>(
                    &realm,
                    RealmSetDefaultStrandPayload::new(id),
                )?;
            }
        }
    }
    let agent = builder
        .managed_agent
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("managed Agent source missing"))?
        .clone();
    let controller_join = builder
        .events
        .iter()
        .find(|full| full.event.kind == EventKind::MemberState)
        .ok_or_else(|| anyhow::anyhow!("creator membership missing"))?
        .event
        .event_id
        .clone();
    let mut agent_join =
        arkret_models_collaboration::governance::membership_invite::MembershipPayload::join(
            realm.clone(),
            ActorId::account(agent.account_id.clone()),
            "Controller joins its provisioned Assistant",
        );
    agent_join.agent_controller_binding = Some(arkret_models_collaboration::governance::agent_membership_cascade::AgentControllerMembershipBinding {
        controller_account_id: builder.identity.account_id.clone(), controller_membership_generation_ref: controller_join,
        controller_terminal_event_ref: None,
    });
    let joined = TypedEventDraft::<event_spec::MemberState>::new(
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        builder.actor.clone(),
        agent_join,
    )?
    .author_with_digest_suite(at(builder.events.len() + 10), DigestSuite::Sha256)?;
    builder.append(joined)?;
    if input.encrypted {
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
        let seed: [u8; 32] = base64url_decode(&input.seed_b64url)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("MLS signer seed must contain 32 bytes"))?;
        let device: DeviceId = input.device_id.parse()?;
        let identity = ArkretMlsIdentity::new_human_device(
            builder.actor.clone(),
            device.clone(),
            ArkretMlsSigner::from_ed25519_signing_key(ed25519_dalek::SigningKey::from_bytes(&seed)),
        )?;
        let mut group = identity
            .with_endpoint_auth_bundle(builder.identity.endpoint_auth_bundle.clone())?
            .create_group_with_governance_binding(&scope, &binding)?;
        group.install_local_creator_binding(
            builder.actor.clone(),
            Some(builder.source_authorization.event.event_id.clone()),
        )?;
        let leaves = group.verified_leaf_bindings()?;
        ensure!(
            leaves.len() == 1 && leaves[0].leaf_index == 0 && leaves[0].actor_id == builder.actor,
            "MLS fixture must have one actual creator leaf"
        );
        let (info, tree) = group.public_group_state_bytes()?;
        let mut save_blob = |bytes: Vec<u8>| -> Result<BlobRef> {
            let reference = BlobRef::new(format!("ak:blob:{}", canonical::sha256_digest(&bytes)))?;
            builder.public_blobs.insert(
                reference.to_string(),
                Base64UrlString::new(base64url_encode(bytes)).map_err(anyhow::Error::msg)?,
            );
            Ok(reference)
        };
        let info_ref = save_blob(info)?;
        let tree_ref = save_blob(tree)?;
        let created_at = at(builder.events.len() + 10);
        let payload = MlsGenesisPayload {
            cipher_suite: NonEmptyString::new("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
                .map_err(anyhow::Error::msg)?,
            group_info_ref: info_ref,
            ratchet_tree_ref: tree_ref,
            creator_leaf_authority: MlsGenesisCreatorLeafAuthority {
                leaf_signature_key_base64url: leaves[0].signature_key.clone(),
                endpoint: EndpointId::Device { device_id: device },
                authorization_event_ref: builder.source_authorization.event.event_id.clone(),
            },
            governance_binding: binding,
        };
        let event =
            TypedEventDraft::<event_spec::MlsGenesis>::new(scope, builder.actor.clone(), payload)?
                .author_with_digest_suite(created_at, DigestSuite::Sha256)?;
        builder.append(event)?;
    }
    if input.demo_notification {
        let strand_id = match builder.ids.get("review") {
            Some(id) => StrandId::new(id.clone())?,
            None => {
                let mut strand = Strand::new_create(
                    realm.clone(),
                    "Notification discussion",
                    builder.actor.clone(),
                );
                strand.created_at = at(builder.events.len() + 10);
                strand.state = Some(ObjectState::Active);
                strand.tracks = serde_json::from_value(json!({"discussion":{}}))?;
                let source = builder.author::<event_spec::StrandCreate>(
                    &realm,
                    StrandCreatePayload {
                        object: strand,
                        participant_authority_digest: None,
                        audience_revision: None,
                    },
                )?;
                StrandId::from_event_id(&source.event_id)
            }
        };
        let message = builder.author::<event_spec::MessageCreate>(
            &realm,
            MessageCreatePayload::with_content(
                strand_id,
                "discussion",
                ContentBlock::text(DEMO_NOTIFICATION_BODY),
            ),
        )?;
        if input.demo_event_redaction {
            builder.author::<event_spec::Redaction>(
                &realm,
                arkret_models_collaboration::events_payloads::redaction::CrossObjectRedactionPayload {
                    target_ref: message.event_id.to_string().parse()?, reason: None,
                    preserve: Some(vec!["kind".into(), "actor_id".into(), "created_at".into()]),
                },
            )?;
            let payload = message.typed_payload::<event_spec::MessageCreate>()?;
            // This new source proves the consumer installed the newer cut and
            // stayed authorized, rather than hiding everything after an error.
            builder.author::<event_spec::MessageCreate>(
                &realm,
                MessageCreatePayload::with_content(
                    payload
                        .strand_id
                        .ok_or_else(|| anyhow::anyhow!("Shared message lacks Strand"))?,
                    "discussion",
                    ContentBlock::text("Independent current control needle"),
                ),
            )?;
        }
        if let Some(policy) = input.demo_search_policy.as_ref() {
            policy.validate()?;
            ensure!(
                policy.realm_id.as_ref() == Some(&realm) && policy.created_by == builder.actor,
                "search Policy differs from its accepted Realm/creator"
            );
            builder.author::<event_spec::PolicySet>(
                &realm,
                arkret_sdk::PolicySetStatePayload {
                    policy_id: policy.id.clone(),
                    expected_commit_id: None,
                    value: arkret_sdk::PolicySetValue::Governance(Box::new(policy.clone())),
                },
            )?;
            let mut strand =
                Strand::new_create(realm.clone(), "Policy control", builder.actor.clone());
            strand.created_at = at(builder.events.len() + 10);
            strand.state = Some(ObjectState::Active);
            strand.tracks = serde_json::from_value(json!({"discussion":{}}))?;
            let source = builder.author::<event_spec::StrandCreate>(
                &realm,
                StrandCreatePayload {
                    object: strand,
                    participant_authority_digest: None,
                    audience_revision: None,
                },
            )?;
            builder.author::<event_spec::MessageCreate>(
                &realm,
                MessageCreatePayload::with_content(
                    StrandId::from_event_id(&source.event_id),
                    "discussion",
                    ContentBlock::text("Independent policy control needle"),
                ),
            )?;
        }
    }
    if let Some(recipient) = builder.invite_recipient.as_deref() {
        let account = recipient.identity.account_id.clone();
        let actor = recipient.actor.clone();
        let digest = Hash::new(canonical::sha256_digest(&canonical::canonical_json_bytes(
            &serde_json::to_value(arkret_models_collaboration::governance::invite_addressing::IntroductionEvidence::ExplicitAddress)?,
        )?))?;
        builder.author::<event_spec::MemberState>(&realm,
            arkret_models_collaboration::governance::membership_invite::MembershipPayload::transition(
                arkret_models_collaboration::governance::membership_invite::MembershipPayloadState::Leave,
                actor, "Directed Invite recipient is not a member",
            ).with_realm_id(realm.clone()))?;
        let create = builder.author::<event_spec::InviteCreate>(
            &realm,
            arkret_models_collaboration::governance::membership_invite::InviteCreatePayload::new(
                account,
                digest,
                chrono::DateTime::parse_from_rfc3339("2099-09-27T00:00:00.000Z")?
                    .with_timezone(&chrono::Utc),
            ),
        )?;
        builder.ids.insert(
            "invite".to_owned(),
            InviteId::from_event_id(&create.event_id).to_string(),
        );
    }
    let fixture = builder.finish()?;
    super::validate_mock_response(json!({
        "schema_ref": "schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView",
        "value": fixture.source_create,
    }))?;
    serde_json::to_value(fixture).map_err(Into::into)
}

fn validate_fixture(fixture: &Fixture) -> Result<Fixture> {
    super::validate_mock_response(json!({
        "schema_ref": "schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView",
        "value": fixture.source_create,
    }))?;

    let mut expected_blobs = BTreeSet::new();
    for full in &fixture.committed_events {
        if full.event.kind == EventKind::MlsGenesis {
            let payload: MlsGenesisPayload =
                serde_json::from_value(serde_json::to_value(&full.event.payload)?)?;
            expected_blobs.insert(payload.group_info_ref.to_string());
            expected_blobs.insert(payload.ratchet_tree_ref.to_string());
        }
    }
    ensure!(
        fixture.public_blobs.keys().eq(expected_blobs.iter()),
        "fixture public material is missing or unreferenced"
    );
    let device_id = fixture.source_authorization.event.payload["device_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("fixture source Device authorization is absent"))?
        .to_owned();
    let configuration = BuildInput {
        salt: 9,
        title: String::new(),
        seed_b64url: if fixture.invite_recipient.is_some() {
            base64url_encode([2; 32])
        } else {
            default_seed()
        },
        device_id,
        board: false,
        empty_board: true,
        encrypted: false,
        demo_notification: false,
        demo_event_redaction: false,
        demo_search_policy: None,
        directed_invite: fixture.invite_recipient.is_some(),
        plaintext_visible_services: None,
    };
    let mut builder = Builder::new(&configuration)?;
    builder.public_blobs = fixture.public_blobs.clone();
    ensure!(
        serde_json::to_value(&fixture.identity)? == serde_json::to_value(&builder.identity)?,
        "fixture principal inception or Account binding changed"
    );
    ensure!(
        fixture.source_create == builder.source_create,
        "fixture source Realm creation changed"
    );
    ensure!(
        fixture.source_authorization == builder.source_authorization,
        "fixture source authorization changed"
    );
    for full in &fixture.committed_events {
        builder.append_signed(full.event.clone())?;
        ensure!(
            builder.events.last().unwrap() == full,
            "fixture original Commit changed"
        );
    }
    builder.ids = fixture.ids.clone();
    let verified = builder.finish()?;
    ensure!(
        serde_json::to_value(fixture)? == serde_json::to_value(&verified)?,
        "fixture snapshot, historical facts, or current cut changed"
    );
    Ok(verified)
}

pub(super) fn verify(input: Value) -> Result<Value> {
    let fixture: Fixture = serde_json::from_value(input)?;
    validate_fixture(&fixture)?;
    Ok(json!({ "verified": true }))
}

fn require_fixture_readable(fixture: &Fixture) -> Result<()> {
    if let Some(recipient) = &fixture.invite_recipient {
        let member = CurrentSelector::MemberState {
            actor_id: ActorId::account(recipient.identity.account_id.clone()),
        };
        ensure!(fixture.snapshot.current_state_entries.iter().any(|row| matches!(row,
            CurrentState::Value { selector, value, .. }
                if selector == &member && value.get("membership").and_then(Value::as_str) == Some("join"))),
            "directed Invite fixture is not ordinarily readable before accepted join");
    }
    Ok(())
}

pub(super) fn authority_bundle(input: Value) -> Result<Value> {
    authority_bundle_with_nonce(
        input,
        Base64UrlString::new(base64url_encode([1; 32])).map_err(anyhow::Error::msg)?,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityBundleInput {
    fixture: Fixture,
    request: arkret_wire::RealmAuthorityBundleRequestBody,
}

pub(super) fn authority_bundle_for_request(input: Value) -> Result<Value> {
    let input: AuthorityBundleInput = serde_json::from_value(input)?;
    input.request.validate()?;
    ensure!(
        input.fixture.snapshot.realm_id.as_ref().unwrap().clone() == input.request.realm_id,
        "authority bundle Realm mismatch"
    );
    ensure!(
        input
            .fixture
            .committed_events
            .first()
            .ok_or_else(|| anyhow::anyhow!("fixture has no genesis"))?
            .event
            .typed_payload::<event_spec::RealmCreate>()?
            .object
            .purpose
            != arkret_sdk::RealmPurpose::PrincipalControl,
        "fixture does not prove public PCR disclosure eligibility"
    );
    authority_bundle_with_nonce(serde_json::to_value(input.fixture)?, input.request.nonce)
}

fn authority_bundle_with_nonce(input: Value, nonce: Base64UrlString) -> Result<Value> {
    let fixture: Fixture = serde_json::from_value(input)?;
    let fixture = validate_fixture(&fixture)?;
    let authority = mock_service_authority()?;
    let genesis = fixture
        .committed_events
        .first()
        .ok_or_else(|| anyhow::anyhow!("authority fixture has no accepted Genesis"))?;
    let head = fixture
        .snapshot
        .visible_stream_heads
        .first()
        .ok_or_else(|| anyhow::anyhow!("authority fixture has no accepted Head"))?
        .clone();
    let issued_at = chrono::Utc::now();
    let mut assertion = arkret_wire::RealmAuthorityCurrentAssertion {
        realm_id: fixture.snapshot.realm_id.as_ref().unwrap().clone(),
        current_generation: 0,
        current_service_id: authority.service_id.clone(),
        last_handoff_ref: None,
        realm_stream_head: head.clone(),
        nonce,
        expires_at: issued_at + chrono::Duration::minutes(5),
        // Replaced below after freezing all assertion fields.
        signature: genesis.commit.signature.clone(),
    };
    assertion.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned(&assertion, &["signature"])?,
        arkret_wire::DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        authority.verification_method.clone(),
        issued_at,
        &authority.signing_key,
    )?;
    let bundle = arkret_wire::RealmAuthorityBundle {
        realm_id: fixture.snapshot.realm_id.as_ref().unwrap().clone(),
        genesis_event: genesis.event.clone(),
        genesis_commit: genesis.commit.clone(),
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: serde_json::to_value(authority.resolution)?,
        current_assertion: assertion,
    };
    bundle.validate_shape()?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &bundle.current_assertion.signature,
        &unsigned(&bundle.current_assertion, &["signature"])?,
        arkret_wire::DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: authority.signing_key.verifying_key().to_bytes().to_vec(),
        },
    )?;
    serde_json::to_value(bundle).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamsInput {
    fixture: Fixture,
    limit: u16,
}

pub(super) fn streams(input: Value) -> Result<Value> {
    use arkret_test_kit::commit_log::AuthorityCommitStore as _;
    let input: StreamsInput = serde_json::from_value(input)?;
    ensure!(
        (1..=500).contains(&input.limit),
        "invalid stream enumeration limit"
    );
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    let store = arkret_test_kit::commit_log::MemoryAuthorityCommitStore::default();
    for full in &fixture.committed_events {
        store.append(&full.event, full.commit.clone())?;
    }
    let mut rows = Vec::new();
    for head in &fixture.snapshot.visible_stream_heads {
        let scan = store.scan(&StreamScanRequestBody {
            stream_ref: head.stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::After(None),
            limit: 1,
        })?;
        let row = arkret_wire::RealmStreamView {
            stream_kind: match &head.stream_ref {
                arkret_wire::StreamRef::Realm { .. } => arkret_wire::RealmStreamKind::Realm,
                arkret_wire::StreamRef::RealmControl { .. } => {
                    arkret_wire::RealmStreamKind::RealmControl
                }
                _ => anyhow::bail!("fixture encountered unregistered stream"),
            },
            head_commit_ref: head.commit_id.clone(),
            next_position: head
                .stream_position
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("fixture stream position exhausted"))?,
            readable_floor: scan.readable_floor,
        };
        rows.push((
            arkret_sdk::canonical::canonical_json_bytes(&head.stream_ref)?,
            row,
        ));
    }
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    ensure!(
        rows.len() <= usize::from(input.limit),
        "fixture requires paginated stream enumeration"
    );
    let page = arkret_wire::RealmStreamPage {
        streams: rows.into_iter().map(|(_, row)| row).collect(),
        next_cursor: None,
        has_more: false,
    };
    page.validate(fixture.snapshot.realm_id.as_ref().unwrap())?;
    serde_json::to_value(page).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanInput {
    fixture: Fixture,
    request: StreamScanRequestBody,
}

pub(super) fn scan(input: Value) -> Result<Value> {
    let input: ScanInput = serde_json::from_value(input)?;
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    let request = input.request;
    request.validate()?;
    ensure!(
        request.stream_ref.realm_id() == fixture.snapshot.realm_id.as_ref(),
        "scan fixture Realm mismatch"
    );
    use arkret_test_kit::commit_log::AuthorityCommitStore as _;
    let store = arkret_test_kit::commit_log::MemoryAuthorityCommitStore::default();
    for row in fixture.committed_events {
        store.append(&row.event, row.commit)?;
    }
    let outcome = store.scan(&request)?;
    outcome.validate_for_request(&request)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerInput {
    fixture: Fixture,
    request: arkret_models_identity::signer_key_operations::SignerKeysQueryRequestBody,
}

pub(super) fn signer_keys(input: Value) -> Result<Value> {
    use arkret_models_identity::signer_key_operations::*;
    let mut input: SignerInput = serde_json::from_value(input)?;
    let fixture = validate_fixture(&input.fixture)?;
    let realm_readable = require_fixture_readable(&fixture).is_ok();
    input.request.recipient_account_id = Some(
        fixture
            .invite_recipient
            .as_ref()
            .map_or(&fixture.identity.account_id, |source| {
                &source.identity.account_id
            })
            .clone(),
    );
    input.request.validate()?;
    ensure!(
        input.request.stream_ref.realm_id() == fixture.snapshot.realm_id.as_ref(),
        "signer query fixture Realm mismatch"
    );
    ensure!(
        input.request.recipient_account_id.as_ref()
            == Some(
                fixture
                    .invite_recipient
                    .as_ref()
                    .map_or(&fixture.identity.account_id, |source| &source
                        .identity
                        .account_id)
            ),
        "signer query fixture recipient Account mismatch"
    );
    let mut results = Vec::new();
    for selector in &input.request.queries {
        let fact = input
            .fixture
            .signer_facts
            .iter()
            .find(|fact| match selector {
                SignerKeyQuerySelector::HistoricalEvent {
                    sender:
                        HistoricalSignerKeyQuerySender::AccountDevice {
                            actor,
                            device_id,
                            verification_method,
                            committed_event_ref,
                        },
                } => {
                    fact.actor == *actor
                        && fact.device_id == *device_id
                        && fact.verification_method == *verification_method
                        && fact.event_id == committed_event_ref.event_id
                        && fixture.committed_events.iter().any(|full| {
                            let own_decline = full.event.kind == EventKind::InviteCancel
                                && fixture.invite_recipient.as_ref().is_some_and(|recipient| {
                                    full.event.actor_id
                                        == ActorId::account(recipient.identity.account_id.clone())
                                        && &full.event.actor_id == actor
                                });
                            (realm_readable || own_decline)
                                && full.commit.commit_id == committed_event_ref.commit_id
                                && full.commit.stream_position
                                    == committed_event_ref.stream_position
                                && full.commit.stream_ref == input.request.stream_ref
                                && full.event.event_id == committed_event_ref.event_id
                                && full.commit.event_ref == full.event.event_id
                        })
                }
                _ => false,
            });
        ensure!(
            realm_readable || fact.is_some(),
            "signer query is outside the submitted Invite decline receipt"
        );
        results.push(match fact {
            Some(fact) => SignerKeyResolution::HistoricalResolved {
                endpoint_auth_bundle_id: fact.endpoint_auth_bundle_id.clone(),
                selector: selector.clone(),
                key: fact.key.clone(),
                accepted_at: fact.accepted_at,
            },
            None => SignerKeyResolution::Unavailable {
                selector: selector.clone(),
            },
        });
    }
    let required = results
        .iter()
        .filter_map(SignerKeyResolution::endpoint_auth_bundle_id)
        .filter(|id| !input.request.known_endpoint_bundle_ids.contains(id))
        .collect::<std::collections::BTreeSet<_>>();
    let endpoint_auth_bundles = required
        .into_iter()
        .map(|id| {
            std::iter::once(&fixture.identity)
                .chain(fixture.invite_recipient.iter().map(|p| &p.identity))
                .map(|i| &i.endpoint_auth_bundle)
                .find(|e| &e.endpoint_auth_bundle_id == id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("fixture endpoint authorization missing"))
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = SignerKeyQueryResponseBody {
        endpoint_auth_bundles,
        recipient_actor_id: input.request.recipient_actor_id.clone(),
        request_id: input.request.request_id.clone(),
        stream_ref: input.request.stream_ref.clone(),
        recipient_account_id: input.request.recipient_account_id.clone(),
        resolutions: results,
    };
    outcome.validate_for_request(&input.request)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactCurrentInput {
    fixture: Fixture,
    request: arkret_models_collaboration::exact_current_state::ExactCurrentStateReadRequestBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrandWatchCurrentInput {
    fixture: Fixture,
    request: StrandWatchTarget,
}

pub(super) fn strand_watch_current(input: Value) -> Result<Value> {
    let input: StrandWatchCurrentInput = serde_json::from_value(input)?;
    input.request.watcher_actor_id.validate()?;
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    let account = fixture
        .invite_recipient
        .as_ref()
        .map_or(&fixture.identity.account_id, |recipient| {
            &recipient.identity.account_id
        });
    ensure!(
        input.request.realm_id == fixture.snapshot.realm_id.as_ref().unwrap().clone()
            && input.request.watcher_actor_id == ActorId::account(account.clone()),
        "watch-current request does not name its complete authenticated Account and Realm"
    );
    ensure!(
        fixture
            .snapshot
            .current_state_entries
            .iter()
            .any(|row| matches!(row,
        CurrentState::Value { selector: CurrentSelector::Strand { strand_id }, value, .. }
            if strand_id == &input.request.strand_id
                && value.get("state").and_then(Value::as_str) == Some("active")
                && value.get("scope_circle_id").is_none_or(Value::is_null))),
        "watch-current requires an active Realm-default Strand"
    );
    let selector = StrandWatchCurrentSelector {
        kind: StrandWatchSelectorKind::StrandWatch,
        strand_id: input.request.strand_id.clone(),
        watcher_actor_id: input.request.watcher_actor_id.clone(),
    };
    let stream = StreamRef::Realm {
        realm_id: input.request.realm_id.clone(),
    };
    let head = fixture
        .snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| anyhow::anyhow!("watch-current requires its complete Realm stream head"))?
        .clone();
    let current = fixture
        .snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            CurrentState::Value {
                selector:
                    CurrentSelector::StrandWatch {
                        strand_id,
                        watcher_actor_id,
                    },
                revision,
                value,
            } if strand_id == &input.request.strand_id
                && watcher_actor_id == &input.request.watcher_actor_id =>
            {
                Some((revision, value))
            }
            _ => None,
        });
    let outcome = match current {
        Some((revision, value)) => StrandWatchObservation::Current {
            realm_id: input.request.realm_id.clone(),
            governance_generation: fixture.snapshot.governance_generation,
            stream_head: head,
            current_state: CurrentStrandWatch {
                selector,
                revision: revision.clone(),
                value: serde_json::from_value(value.clone())?,
            },
        },
        None => {
            // The entire signed accepted history has been replayed above;
            // absence in an arbitrary snapshot alone cannot prove this branch.
            ensure!(
                !fixture.committed_events.iter().any(|full| full.event.kind
                    == EventKind::StrandWatchSet
                    && full.event.payload.get("strand_id")
                        == Some(&json!(input.request.strand_id))
                    && full.event.actor_id == input.request.watcher_actor_id),
                "accepted watch history cannot become never_written"
            );
            StrandWatchObservation::NeverWritten {
                realm_id: input.request.realm_id.clone(),
                governance_generation: fixture.snapshot.governance_generation,
                stream_head: head,
                selector,
            }
        }
    };
    outcome
        .validate_for_request(&input.request)
        .map_err(anyhow::Error::msg)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

pub(super) fn exact_current(input: Value) -> Result<Value> {
    use arkret_models_collaboration::exact_current_state::{
        ExactCurrentStateReadResponseBody, ExactCurrentStateSelector,
        NeverWrittenExactCurrentSelector,
    };
    let input: ExactCurrentInput = serde_json::from_value(input)?;
    input.request.validate()?;
    let fixture = validate_fixture(&input.fixture)?;
    require_fixture_readable(&fixture)?;
    ensure!(
        input.request.stream_ref.realm_id() == fixture.snapshot.realm_id.as_ref(),
        "exact current request belongs to another Realm"
    );
    if let ExactCurrentStateSelector::StrandWatch(selector) = &input.request.selector {
        use arkret_models_collaboration::exact_current_state::ExactCurrentState;
        let observation: StrandWatchObservation =
            serde_json::from_value(strand_watch_current(json!({
                "fixture": input.fixture,
                "request": StrandWatchTarget {
                    realm_id: input.request.stream_ref.require_realm_id()?.clone(),
                    strand_id: selector.strand_id.clone(),
                    watcher_actor_id: selector.watcher_actor_id.clone(),
                },
            }))?)?;
        let response = match observation {
            StrandWatchObservation::Current {
                governance_generation,
                stream_head,
                current_state,
                ..
            } => ExactCurrentStateReadResponseBody::Present {
                governance_generation,
                effective_stream_head: stream_head,
                attribution: None,
                current_state: ExactCurrentState::StrandWatch(current_state),
            },
            StrandWatchObservation::NeverWritten {
                governance_generation,
                stream_head,
                selector,
                ..
            } => ExactCurrentStateReadResponseBody::NeverWritten {
                governance_generation,
                effective_stream_head: stream_head,
                selector: NeverWrittenExactCurrentSelector::StrandWatch(selector),
            },
        };
        response.validate_for_request(&input.request, fixture.snapshot.governance_generation)?;
        return Ok(serde_json::to_value(response)?);
    }
    let ExactCurrentStateSelector::AgentInteraction(selector) = &input.request.selector else {
        bail!("restricted fixture only reads its managed Agent interaction selector");
    };
    ensure!(
        selector.agent_account_id == fixture.managed_agent.account_id,
        "exact current request belongs to another Agent Account"
    );
    ensure!(
        !fixture
            .committed_events
            .iter()
            .any(|full| full.event.kind == EventKind::AgentInteractionSet),
        "fixture has an Agent interaction write; never_written is forbidden"
    );
    let stream = input.request.stream_ref.clone();

    let head = fixture
        .snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| anyhow::anyhow!("fixture lacks the complete Realm stream head"))?
        .clone();
    let outcome = ExactCurrentStateReadResponseBody::NeverWritten {
        governance_generation: fixture.snapshot.governance_generation,
        effective_stream_head: head,
        selector: NeverWrittenExactCurrentSelector::AgentInteraction(selector.clone()),
    };
    outcome.validate_for_request(&input.request, fixture.snapshot.governance_generation)?;
    // This read consumes the same immutable, fully verified cut. It cannot
    // manufacture a mode value, append Events, or advance a snapshot/current.
    ensure!(
        fixture.snapshot.snapshot_id == input.fixture.snapshot.snapshot_id,
        "exact current read changed the verified snapshot"
    );
    serde_json::to_value(outcome).map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitInput {
    #[serde(default)]
    agent_previous: Option<StreamCommit>,
    fixture: Option<Fixture>,
    request: arkret_models_collaboration::authority_commit::SelfAuthoritySubmitRequestBody,
    #[serde(default = "default_seed")]
    seed_b64url: String,
    #[serde(default = "default_device")]
    device_id: String,
}

pub(super) fn submit(input: Value) -> Result<Value> {
    use arkret_models_collaboration::authority_commit::*;
    let input: SubmitInput = serde_json::from_value(input)?;
    input.request.validate()?;
    let configuration = BuildInput {
        salt: 9,
        title: String::new(),
        seed_b64url: input.seed_b64url,
        device_id: input.device_id,
        board: false,
        empty_board: true,
        encrypted: false,
        demo_notification: false,
        demo_event_redaction: false,
        demo_search_policy: None,
        directed_invite: false,
        plaintext_visible_services: None,
    };
    let mut builder = Builder::new(&configuration)?;
    if let Some(previous) = input.agent_previous {
        let SelfAuthoritySubmitRequestBody::Event(submission) = input.request else {
            bail!("Agent lifecycle requires one signed Event");
        };
        let event = submission.event;
        let agent = builder
            .managed_agent
            .as_ref()
            .expect("managed Agent fixture");
        ensure!(
            matches!(
                event.kind,
                EventKind::SelfAgentPause
                    | EventKind::SelfAgentResume
                    | EventKind::SelfAgentDeactivate
            ) && event.actor_id == ActorId::account(agent.account_id.clone())
                && event.require_realm_id().unwrap() == agent.principal_control_realm_id
                && previous.stream_ref == event.stream_ref()?
                && event.authorization_ref.as_deref()
                    == Some(agent.principal_control_realm_id.event_id().as_str()),
            "Agent lifecycle fixture scope or delegation mismatch"
        );
        let full = builder.source_commit(
            event,
            previous.stream_position + 1,
            Some(previous.commit_id),
            agent.genesis.event.event_id.clone(),
        )?;
        return Ok(json!({"status":"committed","commit":full.commit}));
    }
    if let Some(fixture) = input.fixture {
        let fixture = validate_fixture(&fixture)?;
        if let Some(recipient) = &fixture.invite_recipient {
            ensure!(
                recipient.identity.account_id == builder.identity.account_id,
                "submit directed Invite recipient Account mismatch"
            );
            let inviter = BuildInput {
                salt: 10,
                title: String::new(),
                seed_b64url: base64url_encode([2; 32]),
                device_id: "ak:device:01964137-0000-7000-8000-0000000000b1".to_owned(),
                board: false,
                empty_board: true,
                encrypted: false,
                demo_notification: false,
                demo_event_redaction: false,
                demo_search_policy: None,
                directed_invite: true,
                plaintext_visible_services: None,
            };
            builder = Builder::new(&inviter)?;
        }
        builder.public_blobs = fixture.public_blobs.clone();
        ensure!(
            fixture.identity.account_id == builder.identity.account_id,
            "submit fixture Account mismatch"
        );
        for full in fixture.committed_events {
            builder.append_signed(full.event)?;
            ensure!(
                builder.events.last().unwrap().commit == full.commit,
                "fixture original Commit changed"
            );
        }
        builder.ids = fixture.ids;
    }
    let submissions = match &input.request {
        SelfAuthoritySubmitRequestBody::Event(submission) => vec![submission.clone()],
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => unit.events.clone(),
        _ => bail!("fixture does not implement this registered atomic unit"),
    };
    let mut commits = Vec::new();
    let mut duplicate = true;
    for submission in submissions {
        if let Some(full) = builder
            .events
            .iter()
            .find(|full| full.event.event_id == submission.event.event_id)
        {
            ensure!(
                full.event == submission.event,
                "fixture Event replay changes signed bytes"
            );
            commits.push(full.commit.clone());
            continue;
        }
        duplicate = false;
        if let Err(error) = builder.append_signed(submission.event) {
            if error.is::<FixtureWatchConflict>() {
                let problem = Problem::from_code("failed_precondition", error.to_string());
                return Ok(json!({ "fixture": builder.finish()?, "problem": problem }));
            }
            return Err(error);
        }
        commits.push(builder.events.last().unwrap().commit.clone());
    }
    let outcome = match &input.request {
        SelfAuthoritySubmitRequestBody::Event(_) => {
            SelfAuthoritySubmitResponseBody::Ordinary(AuthoritySubmitResponseBody::Accepted {
                status: if duplicate {
                    AuthorityCommitStatus::Duplicate
                } else {
                    AuthorityCommitStatus::Committed
                },
                commit: commits.remove(0),
            })
        }
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(_) => {
            SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                OrdinaryRealmBootstrapAcceptanceOutcome {
                    unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
                    status: if duplicate {
                        AggregateAcceptanceStatus::Duplicate
                    } else {
                        AggregateAcceptanceStatus::Committed
                    },
                    commits,
                },
            )
        }
        _ => unreachable!(),
    };
    outcome.validate_for_request(&input.request)?;
    Ok(json!({ "fixture": builder.finish()?, "outcome": outcome }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentPrincipalInput {
    fixture: Fixture,
}

pub(super) fn current_principal(input: Value) -> Result<Value> {
    let input: CurrentPrincipalInput = serde_json::from_value(input)?;
    let fixture = validate_fixture(&input.fixture)?;
    let account = fixture.identity.account_id.clone();
    let outcome = CurrentPrincipalResponseBody {
        principal_control_realm_id: fixture.identity.principal_control_realm_id,
        resolution_projection: fixture.identity.resolution,
    };
    outcome.validate_for_request(&account)?;
    serde_json::to_value(outcome).map_err(Into::into)
}

/// Produce a new target's signed request for the browser contract probe.
/// Actual issuance, consent and code replay are checked by the native gate.
pub(super) fn verify_agent_provision(input: Value) -> Result<Value> {
    let request: AgentProvisionRequestBody = serde_json::from_value(input)?;
    let fixture = Builder::new(&serde_json::from_value(
        json!({"salt":9,"title":"Arkret Demo Realm"}),
    )?)?;
    fixture.verify_provision(request, &[1; 32], &default_device())?;
    Ok(json!({"controller_account_id":fixture.identity.account_id}))
}

pub(super) fn pairing_create(input: Value) -> Result<Value> {
    use arkret_sdk::{
        DevicePairingNonce, NonEmptyString, PairingProofContext, SignatureMaterial,
        UnsignedDevicePairingTargetProof,
    };
    use ed25519_dalek::Signer as _;
    let account = serde_json::from_value(input)?;
    let device: arkret_wire::DeviceId = "ak:device:01964137-0000-7000-8000-0000000000b2".parse()?;
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x84; 32]);
    let public = key.verifying_key().to_bytes();
    let x = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x85; 32]));
    let mut hpke = vec![0xec, 1];
    hpke.extend_from_slice(x.as_bytes());
    let nonce = DevicePairingNonce::new(arkret_sdk::base64url_encode([0x86; 32]))
        .map_err(anyhow::Error::msg)?;
    let unsigned = UnsignedDevicePairingTargetProof::new(
        account,
        device.clone(),
        arkret_sdk::DidKey::new(format!(
            "did:key:{}",
            arkret_sdk::ed25519_pubkey_to_did_key_multibase(&public)
        ))
        .map_err(anyhow::Error::msg)?,
        NonEmptyString::new(arkret_sdk::canonical::encode_multibase_base58btc(hpke))
            .map_err(anyhow::Error::msg)?,
        vec![
            NonEmptyString::new(arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1.to_owned())
                .map_err(anyhow::Error::msg)?,
            NonEmptyString::new(arkret_sdk::mls::ARKRET_MLS_ALGORITHM.to_owned())
                .map_err(anyhow::Error::msg)?,
        ],
        PairingProofContext {
            gate_audience_uri: "https://local.host".to_owned(),
            client_nonce: nonce.clone(),
            issued_at: arkret_sdk::canonical::normalize_timestamp_canonical(chrono::Utc::now()),
        },
    )?;
    let signature = key.sign(&unsigned.signing_input()?);
    let proof = unsigned.attach_signature(SignatureMaterial::NonEmptyString(
        NonEmptyString::new(arkret_sdk::base64url_encode(signature.to_bytes()))
            .map_err(anyhow::Error::msg)?,
    ));
    arkret_signatures::device_pairing::verify_device_pairing_target_proof(&proof)?;
    Ok(serde_json::to_value(
        arkret_sdk::DevicePairingCreateRequestBody {
            device_id: device.clone(),
            hpke_key: proof.hpke_key.clone(),
            algorithms: proof.algorithms.clone(),
            target_proof: proof,
            new_device_public_key: arkret_sdk::PublicKey {
                kty: NonEmptyString::new("OKP".to_owned()).map_err(anyhow::Error::msg)?,
                device_id: device,
                algorithm: NonEmptyString::new("Ed25519".to_owned()).map_err(anyhow::Error::msg)?,
                key: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(public))
                    .map_err(anyhow::Error::msg)?,
                key_digest: None,
            },
            client_nonce: nonce,
            display_name: None,
            device_metadata: None,
        },
    )?)
}

/// Release probes reuse the same stable gateway route as registration.
pub(super) fn push_command(unregister: bool) -> Result<Value> {
    use arkret_push::models_push::{
        PushRegisterDeviceIntent, PushUnregisterDeviceIntent,
    };
    let config: BuildInput = serde_json::from_value(json!({"salt":9,"title":"Arkret Demo Realm"}))?;
    let owner = Builder::new(&config)?;
    let registration: PushRegisterDeviceIntent = serde_json::from_value(json!({
        "request_id":"ak:request:01964137-0000-7000-8000-000000000001",
        "device_id":config.device_id,
        "push_gateway_url":"https://push.example",
        "push_key":"provider-token"
    }))?;
    let revoke: PushUnregisterDeviceIntent =
        serde_json::from_value(json!({"registration_id":"push_e2e_registration_0001"}))?;
    let push_gateway_id = DidCoreId::new("ak:did_core:web:push.example".to_owned())?;
    let push_route = registration.push_route_id(&push_gateway_id)?;
    let account_id = owner.identity.account_id;
    let device_id = registration.device_id.clone();
    let route = if unregister {
        DevicePushRoutePayload::Revoked(DevicePushRouteRevokedPayload {
            account_id,
            device_id,
            push_route,
            expected_server_revision: 1,
            registration_intent_digest: revoke.registration_intent_digest()?,
            revoked: PushRouteRevokedMarker,
            updated_at: None,
        })
    } else {
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x89; 32]));
        DevicePushRoutePayload::Active(DevicePushRouteActivePayload {
            account_id,
            device_id,
            push_route,
            expected_server_revision: 0,
            registration_intent_digest: registration.registration_intent_digest()?,
            push_gateway_id,
            encryption_key: encode_multibase_base58btc(
                [vec![0xec, 1], public.as_bytes().to_vec()].concat(),
            ),
            capabilities: vec!["blind_wakeup".to_owned()],
            expires_at: None,
            updated_at: None,
        })
    };
    let timestamp = at(if unregister { 3 } else { 2 });
    let mut event = TypedEventDraft::<event_spec::DevicePushRoute>::new(
        ScopeRef::Realm {
            realm_id: owner.identity.principal_control_realm_id,
        },
        owner.actor,
        route,
    )?
    .author_with_digest_suite(timestamp, DigestSuite::Sha256)?;
    arkret_sdk::signatures::sign_event(
        &mut event,
        &owner.signer,
        arkret_sdk::signatures::SignEventOptions::new().with_created_at(timestamp),
    )?;
    if unregister {
        let body = revoke.with_event(event.into_event());
        body.validate()?;
        Ok(serde_json::to_value(body)?)
    } else {
        let body = registration.with_event(event.into_event());
        ensure!(
            body.expected_response_revision()? == 1,
            "registration revision"
        );
        Ok(serde_json::to_value(body)?)
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::governance::membership_invite::{
        InviteAcceptPayload, InviteExpectedState,
    };

    use super::*;

    fn watch_builder(fixture: &Fixture) -> Result<Builder> {
        let configuration: BuildInput = serde_json::from_value(json!({
            "salt": 9, "title": "", "device_id": default_device(),
        }))?;
        let mut builder = Builder::new(&configuration)?;
        for full in &fixture.committed_events {
            builder.append_signed(full.event.clone())?;
            assert_eq!(builder.events.last(), Some(full));
        }
        builder.ids = fixture.ids.clone();
        Ok(builder)
    }

    #[test]
    fn watch_current_keeps_original_cas_null_and_exact_retry_without_new_commits() -> Result<()> {
        let initial: Fixture = serde_json::from_value(build(json!({
            "salt": 9, "title": "Watch Realm", "board": true,
        }))?)?;
        let request = StrandWatchTarget {
            realm_id: initial.snapshot.realm_id.as_ref().unwrap().clone(),
            strand_id: initial.ids["review"].parse()?,
            watcher_actor_id: ActorId::account(initial.identity.account_id.clone()),
        };
        let read = |fixture: &Fixture| -> Result<StrandWatchObservation> {
            Ok(serde_json::from_value(strand_watch_current(
                json!({"fixture":fixture,"request":request}),
            )?)?)
        };
        assert!(matches!(
            read(&initial)?,
            StrandWatchObservation::NeverWritten { .. }
        ));
        let mut builder = watch_builder(&initial)?;
        let first = builder.author::<event_spec::StrandWatchSet>(
            &request.realm_id,
            StrandWatchSetPayload::set(
                request.strand_id.clone(),
                StrandWatchLevel::All,
                Some(true),
            ),
        )?;
        let first_fixture = builder.finish()?;
        validate_fixture(&first_fixture)?;
        let StrandWatchObservation::Current {
            current_state: result,
            ..
        } = read(&first_fixture)?
        else {
            bail!("accepted watch is not current");
        };
        assert_eq!(
            result.revision.commit_id,
            first_fixture
                .committed_events
                .last()
                .unwrap()
                .commit
                .commit_id
        );
        assert_eq!(
            result.value,
            StrandWatchValue::Set(StrandWatchExpectedValue {
                level: StrandWatchLevel::All,
                level_public: Some(true)
            })
        );
        let mut builder = watch_builder(&first_fixture)?;
        let before = serde_json::to_value((&builder.events, &builder.rows, &builder.facts))?;
        let conflict = builder.author::<event_spec::StrandWatchSet>(
            &request.realm_id,
            StrandWatchSetPayload::clear(request.strand_id.clone()),
        );
        assert!(conflict.unwrap_err().is::<FixtureWatchConflict>());
        assert_eq!(
            serde_json::to_value((&builder.events, &builder.rows, &builder.facts))?,
            before
        );
        builder.author::<event_spec::StrandWatchSet>(
            &request.realm_id,
            StrandWatchSetPayload::clear(request.strand_id.clone())
                .with_expected_value(result.value),
        )?;
        let cleared = builder.finish()?;
        validate_fixture(&cleared)?;
        let StrandWatchObservation::Current {
            current_state: result,
            ..
        } = read(&cleared)?
        else {
            bail!("cleared watch became never_written");
        };
        assert_eq!(result.value, StrandWatchValue::Cleared(()));
        let mut builder = watch_builder(&cleared)?;
        let second = builder.author::<event_spec::StrandWatchSet>(
            &request.realm_id,
            StrandWatchSetPayload::set(request.strand_id.clone(), StrandWatchLevel::Muted, None)
                .with_expected_value(result.value),
        )?;
        let finished = builder.finish()?;
        validate_fixture(&finished)?;
        let replay = submit(json!({"fixture":finished,"request":{"event":first}}))?;
        assert_eq!(replay["outcome"]["status"], "duplicate");
        assert_eq!(replay["fixture"], serde_json::to_value(&finished)?);
        let current = read(&finished)?;
        let StrandWatchObservation::Current {
            current_state: result,
            ..
        } = &current
        else {
            bail!("watch disappeared");
        };
        assert_eq!(
            result.value,
            StrandWatchValue::Set(StrandWatchExpectedValue {
                level: StrandWatchLevel::Muted,
                level_public: None
            })
        );
        assert_eq!(finished.committed_events.last().unwrap().event, second);
        let mut forged = finished.clone();
        let row = forged
            .snapshot
            .current_state_entries
            .iter_mut()
            .find(|row| {
                matches!(
                    row,
                    CurrentState::Value {
                        selector: CurrentSelector::StrandWatch { .. },
                        ..
                    }
                )
            })
            .unwrap();
        let CurrentState::Value { value, .. } = row;
        *value = json!({"level":"all"});
        assert!(validate_fixture(&forged).is_err());
        let mut foreign = request.clone();
        let mut other = initial.identity.account_id.clone();
        other.station_id = "ak:did_core:web:other.example".parse()?;
        foreign.watcher_actor_id = ActorId::account(other);
        assert!(strand_watch_current(json!({"fixture":finished,"request":foreign})).is_err());
        Ok(())
    }

    #[test]
    fn discovery_uses_the_accepted_head_and_the_same_floor_as_scan() -> Result<()> {
        let fixture: Fixture = serde_json::from_value(build(json!({
            "salt": 9, "title": "Discovery Realm", "board": true,
        }))?)?;
        let page: arkret_wire::RealmStreamPage = serde_json::from_value(streams(json!({
            "fixture": fixture, "limit": 1,
        }))?)?;
        let realm = fixture.snapshot.realm_id.as_ref().unwrap();
        page.validate(realm)?;
        assert_eq!(page.streams.len(), 1);
        let row = &page.streams[0];
        let head = &fixture.snapshot.visible_stream_heads[0];
        assert_eq!(row.stream_ref(realm), head.stream_ref);
        assert_eq!(row.head_commit_ref, head.commit_id);
        assert_eq!(row.next_position, head.stream_position + 1);
        let floor = row
            .readable_floor
            .as_ref()
            .expect("the fixture admits its readable prefix");
        assert_eq!(floor.oldest_position, 0);
        assert_eq!(
            floor.floor_commit_id,
            fixture.committed_events[0].commit.commit_id
        );
        assert_eq!(
            floor.floor_reason,
            arkret_wire::ReadableFloorReason::StreamStart
        );
        assert!(!page.has_more);
        assert_eq!(page.next_cursor, None);
        Ok(())
    }

    #[test]
    fn discovery_does_not_disclose_a_directed_realm_before_join() -> Result<()> {
        let fixture = build(json!({
            "salt": 10, "title": "Invited Realm", "directed_invite": true,
        }))?;
        assert!(streams(json!({ "fixture": fixture, "limit": 500 })).is_err());
        Ok(())
    }

    #[test]
    fn message_fixture_delivers_exact_current_revision_carrier() -> Result<()> {
        let fixture: Fixture = serde_json::from_value(build(json!({
            "salt": 9, "title": "Demo Realm", "demo_notification": true,
        }))?)?;
        validate_fixture(&fixture)?;
        let original = fixture
            .committed_events
            .iter()
            .find(|full| full.event.kind == EventKind::MessageCreate)
            .expect("message original");
        let message_id = MessageId::from_event_id(&original.event.event_id);
        let current = fixture.snapshot.current_state_entries.iter().find(|row| matches!(row,
            CurrentState::Value { selector: CurrentSelector::MessageRevision { message_id: key }, .. } if key == &message_id
        )).expect("message current");
        let CurrentState::Value {
            revision, value, ..
        } = current;
        assert_eq!(revision.commit_id, original.commit.commit_id);
        assert_eq!(revision.stream_position, original.commit.stream_position);
        assert_eq!(value, &serde_json::to_value(&original.event.payload)?);
        Ok(())
    }

    fn invited_builder() -> Result<Builder> {
        let fixture: Fixture = serde_json::from_value(build(json!({
            "salt": 10, "title": "Invited Realm", "directed_invite": true,
        }))?)?;
        validate_fixture(&fixture)?;
        assert!(require_fixture_readable(&fixture).is_err());
        let configuration: BuildInput = serde_json::from_value(json!({
            "salt": 10, "title": "", "directed_invite": true,
            "seed_b64url": base64url_encode([2; 32]),
            "device_id": "ak:device:01964137-0000-7000-8000-0000000000b1",
        }))?;
        let mut builder = Builder::new(&configuration)?;
        for full in fixture.committed_events {
            builder.append_signed(full.event)?;
            assert_eq!(
                builder.events.last().map(|row| &row.commit),
                Some(&full.commit)
            );
        }
        builder.ids = fixture.ids;
        Ok(builder)
    }

    fn accept_event(
        builder: &Builder,
        invite: InviteId,
        previous: InviteExpectedState,
        ordinal: usize,
    ) -> Result<Event> {
        let recipient = builder
            .invite_recipient
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("recipient source missing"))?;
        let mut authored = TypedEventDraft::<event_spec::InviteAccept>::new(
            ScopeRef::Realm {
                realm_id: builder.events[0].event.require_realm_id().unwrap().clone(),
            },
            recipient.actor.clone(),
            InviteAcceptPayload::directed(invite, previous),
        )?
        .author_with_digest_suite(at(ordinal), DigestSuite::Sha256)?;
        arkret_sdk::signatures::sign_event(
            &mut authored,
            &recipient.signer,
            arkret_sdk::signatures::SignEventOptions::new().with_created_at(at(ordinal)),
        )?;
        Ok(authored.into_event())
    }

    #[test]
    fn directed_invite_accept_installs_one_atomic_cut_and_replays_exactly() -> Result<()> {
        let mut builder = invited_builder()?;
        let invite: InviteId = builder.ids["invite"].parse()?;
        let event = accept_event(&builder, invite.clone(), InviteExpectedState::Pending, 1000)?;
        let original_len = builder.events.len();
        builder.append_signed(event.clone())?;
        let accepted = builder
            .events
            .last()
            .ok_or_else(|| anyhow::anyhow!("accept missing"))?;
        let recipient = builder
            .invite_recipient
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("recipient missing"))?;
        let expected = [
            (
                CurrentSelector::InviteLifecycle { invite_id: invite },
                json!("accepted"),
            ),
            (
                CurrentSelector::MemberState {
                    actor_id: recipient.actor.clone(),
                },
                json!({"membership":"join"}),
            ),
            (
                CurrentSelector::InviteLiveTarget {
                    invitee_account_id: recipient.identity.account_id.clone(),
                },
                Value::Null,
            ),
        ];
        for (selector, expected_value) in expected {
            let row = builder
                .rows
                .iter()
                .find(|row| {
                    matches!(row,
                CurrentState::Value { selector: actual, .. } if actual == &selector)
                })
                .ok_or_else(|| anyhow::anyhow!("atomic result missing"))?;
            let CurrentState::Value {
                revision, value, ..
            } = row;
            assert_eq!(revision.commit_id, accepted.commit.commit_id);
            assert_eq!(revision.stream_position, accepted.commit.stream_position);
            assert_eq!(value, &expected_value);
        }
        assert_eq!(builder.events.len(), original_len + 1);
        let fixture = builder.finish()?;
        require_fixture_readable(&fixture)?;
        validate_fixture(&fixture)?;
        let replay = submit(json!({"fixture":fixture,"request":{"event":event}}))?;
        assert_eq!(replay["outcome"]["status"], "duplicate");
        assert_eq!(replay["fixture"], serde_json::to_value(&fixture)?);
        Ok(())
    }

    #[test]
    fn directed_invite_accept_rejects_missing_wrong_and_terminal_prestate_without_writes()
    -> Result<()> {
        let mut builder = invited_builder()?;
        let invite: InviteId = builder.ids["invite"].parse()?;
        let missing = InviteId::from_event_id(&builder.source_create.event.event_id);
        let rows = builder.rows.clone();
        let events = builder.events.clone();
        let foreign_actor = TypedEventDraft::<event_spec::InviteAccept>::new(
            ScopeRef::Realm {
                realm_id: builder.events[0].event.require_realm_id().unwrap().clone(),
            },
            builder.actor.clone(),
            InviteAcceptPayload::directed(invite.clone(), InviteExpectedState::Pending),
        )?
        .author_with_digest_suite(at(1000), DigestSuite::Sha256)?;
        assert!(builder.append(foreign_actor).is_err());
        assert_eq!(builder.rows, rows);
        assert_eq!(builder.events, events);
        {
            let (id, previous) = (missing, InviteExpectedState::Pending);
            let rows = builder.rows.clone();
            let events = builder.events.clone();
            assert!(
                builder
                    .append_signed(accept_event(&builder, id, previous, 1000)?)
                    .is_err()
            );
            assert_eq!(builder.rows, rows);
            assert_eq!(builder.events, events);
        }
        builder.append_signed(accept_event(
            &builder,
            invite.clone(),
            InviteExpectedState::Pending,
            1000,
        )?)?;
        let rows = builder.rows.clone();
        let events = builder.events.clone();
        assert!(
            builder
                .append_signed(accept_event(
                    &builder,
                    invite,
                    InviteExpectedState::Pending,
                    1001
                )?)
                .is_err()
        );
        assert_eq!(builder.rows, rows);
        assert_eq!(builder.events, events);
        Ok(())
    }
}
