use std::io::{self, Read};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

mod realm_fixture;
#[path = "../../watch_observation.rs"]
mod watch_observation;

mod operation_fixture;

#[derive(Debug, Deserialize)]
struct CanonicalInput {
    value: Value,
}

#[derive(Debug, Deserialize)]
struct DidKeyFromSeedInput {
    seed_b64url: String,
}

#[derive(Debug, Deserialize)]
struct PrincipalLocatorInput {
    locator_ref_digest: arkret_sdk::Hash,
    subject_id: arkret_sdk::DidCoreId,
}

#[derive(Debug, Deserialize)]
struct ValidateMockResponseInput {
    schema_ref: String,
    value: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceResolutionInput {
    service_kind: Option<arkret_wire::ServiceKind>,
}

use arkret_test_kit::service_identity::ServiceIdentityFixture;

mod contact_fixture;

#[cfg(not(target_arch = "wasm32"))]
mod native_search;

// Debug builds of the typed contact ceremony exceed Windows' small default
// main-thread stack. Run the same verifier on a bounded, explicitly sized
// stack; all parsing, signatures and schema checks remain in run().
#[cfg(windows)]
fn main() -> Result<()> {
    let verifier = std::thread::Builder::new()
        .name("inkson-wire".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .context("start the native fixture verifier")?;
    match verifier.join() {
        Ok(result) => result,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

#[cfg(not(windows))]
fn main() -> Result<()> {
    run()
}

fn run() -> Result<()> {
    let command = std::env::args().nth(1).context("missing command")?;
    let input = read_stdin_json()?;

    let output = match command.as_str() {
        "canonical-json" => canonical_json(input)?,
        "sha256-canonical-json" => sha256_canonical_json(input)?,
        "service-resolution" => serde_json::to_value(service_resolution(input)?)?,
        "mock-mimi-directory" => mimi_provider_directory(input)?,
        "service-document" => {
            serde_json::to_value(service_resolution(input)?.normalized_did_document)?
        }
        "mock-operation-request" => operation_fixture::build(input)?,
        "mock-operation-verify" => operation_fixture::verify(input)?,
        "mock-account-data-value" => operation_fixture::account_data_value(input)?,
        "open-fixture-client-ui-value" => operation_fixture::open_client_ui_value(input)?,
        "mock-ice-config" => {
            let request: arkret_models_collaboration::objects::media::MediaIceConfigurationRequestBody =
                serde_json::from_value(input)?;
            let endpoint = url::Url::parse("https://server.local/")?;
            let at = "2026-06-01T00:00:00Z".parse::<arkret_canonical::Timestamp>()?;
            let now = arkret_sdk::canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            );
            let authority = arkret_test_kit::service_identity::ServiceIdentityFixture::webvh(
                &endpoint,
                31,
                [31; 32],
                "signing-1",
                at,
                now,
            )?;
            serde_json::to_value(arkret_test_kit::media_ice::signed_config(
                &request, &authority, now,
            )?)?
        }
        "principal-locator" => principal_locator(input)?,
        "direct-conversation-pair-key" => direct_conversation_pair_key(input)?,
        "did-key-from-seed" => did_key_from_seed(input)?,
        "demo-realm-genesis" => demo_realm_genesis()?,
        "validate-mock-response" => validate_mock_response(input)?,
        "contact-request-commit" => contact_request_commit(input)?,
        "contact-request-sign" => contact_request_sign(input)?,
        "contact-request-verify" => contact_request_verify(input)?,
        "contact-ceremony-fixture" => contact_fixture::build(input)?,
        "contact-ceremony-verify" => contact_fixture::verify(input)?,
        "contact-ceremony-operation" => contact_fixture::operation(input)?,
        "mock-push-register" => realm_fixture::push_command(false)?,
        "mock-push-unregister" => realm_fixture::push_command(true)?,
        "mock-agent-provision-verify" => realm_fixture::verify_agent_provision(input)?,
        "mock-pairing-create" => realm_fixture::pairing_create(input)?,
        "mock-realm-fixture" => realm_fixture::build(input)?,
        "mock-realm-list" => realm_fixture::realm_list(input)?,
        "mock-realm-verify" => realm_fixture::verify(input)?,
        "mock-realm-authority-bundle" => realm_fixture::authority_bundle(input)?,
        "mock-realm-authority-bundle-for-request" => {
            realm_fixture::authority_bundle_for_request(input)?
        }
        "mock-current-principal" => realm_fixture::current_principal(input)?,
        "mock-realm-scan" => realm_fixture::scan(input)?,
        "mock-realm-streams" => realm_fixture::streams(input)?,
        "mock-exact-current" => realm_fixture::exact_current(input)?,
        "mock-realm-submit" => realm_fixture::submit(input)?,
        "mock-realm-signer-keys" => realm_fixture::signer_keys(input)?,
        #[cfg(not(target_arch = "wasm32"))]
        "native-account-search" => native_search::read(input)?,
        _ => bail!("unknown inkson-wire command {command:?}"),
    };

    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}

fn did_key_from_seed(input: Value) -> Result<Value> {
    let input: DidKeyFromSeedInput =
        serde_json::from_value(input).context("parse did:key fixture seed input")?;
    let seed =
        arkret_sdk::base64url_decode(&input.seed_b64url).context("decode did:key fixture seed")?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| anyhow::anyhow!("did:key fixture seed must contain 32 bytes"))?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let multibase =
        arkret_sdk::ed25519_pubkey_to_did_key_multibase(signing_key.verifying_key().as_bytes());
    Ok(json!({ "did_key": format!("did:key:{multibase}"),
        "public_key_b64url": arkret_sdk::base64url_encode(signing_key.verifying_key().as_bytes()) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectConversationPairInput {
    trust_domain: arkret_sdk::TrustDomainId,
    holder: arkret_sdk::AccountId,
    body: arkret_sdk::DirectConversationResolveRequestBody,
}

fn direct_conversation_pair_key(input: Value) -> Result<Value> {
    use arkret_sdk::{DirectConversationPairKeyParticipant, direct_conversation_pair_key};
    let input: DirectConversationPairInput = serde_json::from_value(input)?;
    let pair_key = direct_conversation_pair_key(
        input.trust_domain,
        DirectConversationPairKeyParticipant::unmapped(arkret_sdk::ActorId::Account {
            account_id: input.holder,
        }),
        DirectConversationPairKeyParticipant::unmapped(input.body.peer.contact_actor_id()),
    )?;
    Ok(json!({ "pair_key": pair_key }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactRequestSignInput {
    holder: arkret_sdk::AccountId,
    realm_id: arkret_sdk::RealmId,
    peer: arkret_sdk::contact_operations::ContactPeer,
    granted_to_peer_scopes: Vec<arkret_sdk::contact_operations::ContactScope>,
    introduction_evidence: arkret_sdk::ContactIntroductionEvidence,
    message: Option<String>,
    seed_b64url: String,
    holder_did: String,
    device_id: String,
}
fn contact_request_sign(input: Value) -> Result<Value> {
    use arkret_sdk::contact_operations::ContactPeer;
    let input: ContactRequestSignInput = serde_json::from_value(input)?;
    let holder = ContactPeer::Human {
        account_id: input.holder.clone(),
    };
    anyhow::ensure!(
        holder.contact_actor_id() != input.peer.contact_actor_id(),
        "Contact peer must differ from holder"
    );
    anyhow::ensure!(
        !input.granted_to_peer_scopes.is_empty(),
        "Contact scopes must not be empty"
    );
    let payload = arkret_sdk::ContactRequestedPayload {
        trust_domain_id: arkret_sdk::TrustDomainId::new("ak:trust_domain:server.local")?,
        revision: 1,
        predecessor_event_ref: None,
        peer: input.peer,
        granted_to_peer_scopes: input.granted_to_peer_scopes,
        introduction_evidence_digest: arkret_sdk::Hash::new(
            arkret_sdk::canonical::domain_prefixed_canonical_sha256(
                "ak.contact.introduction-evidence.v1",
                &input.introduction_evidence,
            )?,
        )?,
        initial_contact_round_id: None,
        message: input
            .message
            .map(|message| message.trim().to_owned())
            .filter(|message| !message.is_empty()),
    };
    let created_at = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .context("fixture time")?;
    let mut event =
        arkret_event_draft::TypedEventDraft::<arkret_sdk::event_spec::ContactRequested>::new(
            arkret_sdk::ScopeRef::Realm {
                realm_id: input.realm_id,
            },
            holder.contact_actor_id(),
            payload,
        )?
        .author_with_digest_suite(created_at, arkret_sdk::DigestSuite::Sha256)?;
    let seed: [u8; 32] = arkret_sdk::base64url_decode(&input.seed_b64url)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Contact fixture seed must have 32 bytes"))?;
    let signer = inkson::event_signer::build_ed25519_device_signer(
        seed,
        &input.holder_did,
        &input.device_id,
    );
    anyhow::ensure!(
        event
            .actor_id
            .as_account_id()
            .context("Contact actor must be an account")?
            .principal_id
            == arkret_sdk::project_did_to_core_id(&arkret_sdk::Did::new(input.holder_did)?)?,
        "Contact draft holder differs from signer"
    );
    signer.sign_sdk_event_with_context(
        &mut event,
        inkson::event_signer::ProducerProofContext::for_native_unit(
            arkret_sdk::DigestSuite::Sha256,
        ),
    )?;
    serde_json::to_value(event.into_event()).map_err(Into::into)
}

#[derive(Deserialize)]
struct ContactRequestCommitInput {
    holder: arkret_sdk::AccountId,
    realm_id: arkret_sdk::RealmId,
    body: arkret_sdk::contact_operations::ContactOperationRequestBody,
    producer_verification_method: arkret_sdk::DidUrl,
    producer_public_key_b64url: arkret_sdk::Base64UrlString,
}

fn contact_request_commit(input: Value) -> Result<Value> {
    use arkret_sdk::contact_operations::*;
    let input: ContactRequestCommitInput = serde_json::from_value(input)?;
    let event = input.body.signed_event;
    event.verify_event_id_matches_content_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?;
    anyhow::ensure!(
        event.kind == arkret_sdk::EventKind::ContactRequested
            && event.actor_id.as_account_id() == Some(&input.holder)
            && event.realm_id().as_ref() == Some(&input.realm_id),
        "incorrect request holder or authoring Realm"
    );
    let proof = event
        .producer_proof
        .as_ref()
        .context("Contact commit omitted producer proof")?;
    anyhow::ensure!(
        proof.verification_method == input.producer_verification_method,
        "Contact producer method changed"
    );
    let producer = ContactProducerSigner::direct(
        input.producer_verification_method,
        input.producer_public_key_b64url,
    )?;
    let holder = ContactPeer::Human {
        account_id: event
            .actor_id
            .as_account_id()
            .context("Contact holder must be an account")?
            .clone(),
    };
    producer.validate_for_event(&event, &holder)?;
    arkret_signatures::verify_event_producer_proof(
        &event,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: producer.public_key_bytes()?.to_vec(),
        },
        arkret_sdk::DigestSuite::Sha256,
    )
    .map_err(|error| anyhow::anyhow!("Contact producer signature is invalid: {error}"))?;
    let authority = mock_service_authority()?;
    anyhow::ensure!(
        holder.delivery_station_id() == &authority.service_id,
        "Contact holder Station differs from mock authority"
    );
    let payload: arkret_sdk::ContactRequestedPayload =
        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
    let introduction = input
        .body
        .introduction_evidence
        .context("first request needs introduction evidence")?;
    anyhow::ensure!(
        payload.revision == 1
            && payload.predecessor_event_ref.is_none()
            && payload.initial_contact_round_id.is_none()
            && payload.trust_domain_id.as_str() == "ak:trust_domain:server.local"
            && !payload.granted_to_peer_scopes.is_empty(),
        "invalid initial Contact direction"
    );
    anyhow::ensure!(
        payload.introduction_evidence_digest.as_str()
            == arkret_sdk::canonical::domain_prefixed_canonical_sha256(
                "ak.contact.introduction-evidence.v1",
                &introduction
            )?,
        "introduction evidence mismatch"
    );
    let accepted_at = arkret_canonical::Timestamp::from_millisecond(
        arkret_canonical::Timestamp::now().as_millisecond(),
    )
    .ok()
    .context("acceptance time")?;
    anyhow::ensure!(
        arkret_wire::ProtocolTimeToleranceScenario::ContactOperation
            .accepts_at(proof.created_at, accepted_at),
        "future Contact proof"
    );
    let receipt = RequestAcceptanceReceipt::sign_with(
        RequestAcceptanceReceiptCore {
            holder,
            peer: payload.peer,
            trust_domain_id: arkret_sdk::TrustDomainId::new("ak:trust_domain:server.local")?,
            revision: 1,
            predecessor_event_ref: None,
            initial_contact_round_id: None,
            request_event_ref: event.event_id.clone(),
            producer_signer: producer,
            accepted_at,
            issuer_id: authority.service_id.clone(),
        },
        |bytes| authority.sign_contact(bytes, accepted_at),
    )?;
    arkret_sdk::verify_contact_request_acceptance_receipt(
        &receipt,
        &event.event_id,
        &authority.signing_key.verifying_key(),
    )?;
    let contact_view = ContactView {
        peer: receipt.core.peer.clone(),
        state: ContactState::PendingOutgoing,
        request_event_ref: Some(event.event_id.clone()),
        request_message: None,
        response_event_ref: None,
        tombstone_event_ref: None,
        next_prepare_input: None,
        granted_to_peer_scopes: payload.granted_to_peer_scopes,
        granted_by_peer_scopes: Vec::new(),
        bidirectional_scopes: Vec::new(),
        direct_conversation: None,
        contact_agents: Vec::new(),
        peer_endpoint: None,
    };
    contact_view.validate_shape()?;
    let outcome = ContactOperationResponseBody::Accepted {
        outcome: ContactAcceptedResponseBody::Request {
            acceptance_receipt_digest: receipt.computed_receipt_digest()?,
        },
    };
    Ok(json!({"outcome": outcome, "contact_view": contact_view, "receipt":receipt}))
}

#[derive(Deserialize)]
struct ContactRequestVerifyInput {
    receipt: arkret_sdk::contact_operations::RequestAcceptanceReceipt,
    outcome: arkret_sdk::contact_operations::ContactOperationResponseBody,
    event: arkret_sdk::Event,
}

fn contact_request_verify(input: Value) -> Result<Value> {
    use arkret_sdk::contact_operations::{
        ContactAcceptedResponseBody, ContactOperationResponseBody,
    };
    let input: ContactRequestVerifyInput = serde_json::from_value(input)?;
    let ContactOperationResponseBody::Accepted {
        outcome:
            ContactAcceptedResponseBody::Request {
                acceptance_receipt_digest,
            },
    } = input.outcome
    else {
        bail!("Contact verifier requires accepted request")
    };
    let authority = mock_service_authority()?;
    let request_acceptance_receipt = input.receipt;
    anyhow::ensure!(
        request_acceptance_receipt.computed_receipt_digest()? == acceptance_receipt_digest,
        "wrong accepted receipt digest"
    );
    input
        .event
        .verify_event_id_matches_content_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?;
    request_acceptance_receipt
        .core
        .producer_signer
        .validate_for_event(&input.event, &request_acceptance_receipt.core.holder)?;
    anyhow::ensure!(
        request_acceptance_receipt.core.holder.contact_actor_id() == input.event.actor_id
            && serde_json::to_value(&request_acceptance_receipt.core.peer)?
                == input.event.payload["peer"],
        "Contact receipt changed holder or peer"
    );
    arkret_sdk::verify_contact_request_acceptance_receipt(
        &request_acceptance_receipt,
        &input.event.event_id,
        &authority.signing_key.verifying_key(),
    )?;
    Ok(json!({"verified": true}))
}

fn demo_realm_genesis() -> Result<Value> {
    let authority = mock_service_authority()?;
    inkson::operation::set_authoring_station_id(Some(authority.service_id.clone()));
    let operation = inkson::event_builders::build_realm_create_event(
        arkret_sdk::GenesisSalt::new(arkret_sdk::base64url_encode([9_u8; 32]))?,
        authority.service_id.as_str(),
        "listed",
        "invite",
        "all_history_for_current_members",
        "standard",
        "ak:trust_domain:server.local",
    )?;
    let created_at = "2026-09-19T00:00:00.000Z".parse::<arkret_canonical::Timestamp>()?;
    let event = operation
        .into_intent()
        .with_created_at(created_at)
        .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?
        .into_event();
    Ok(json!({
        "realm_id": event.require_realm_id()?,
        "accepted_events": [event],
    }))
}

fn mock_service_authority() -> Result<ServiceIdentityFixture> {
    let endpoint = url::Url::parse("https://server.local/")?;
    let at = "2026-06-01T00:00:00Z".parse::<arkret_canonical::Timestamp>()?;
    let fixture = ServiceIdentityFixture::webvh(
        &endpoint,
        31,
        [31; 32],
        "signing-1",
        at,
        arkret_canonical::Timestamp::now(),
    )?;
    Ok(fixture)
}

fn service_resolution(input: Value) -> Result<arkret_sdk::AuthenticatedServiceResolution> {
    let input: ServiceResolutionInput = serde_json::from_value(input)?;
    let kind = input
        .service_kind
        .unwrap_or(arkret_wire::ServiceKind::Station);
    let resolution = match kind {
        arkret_wire::ServiceKind::Station => mock_service_authority()?.resolution,
        arkret_wire::ServiceKind::DirectoryService | arkret_wire::ServiceKind::AppletService => {
            let (host, seed) = if kind == arkret_wire::ServiceKind::DirectoryService {
                ("directory.example", 32)
            } else {
                ("applet.example", 33)
            };
            let did = arkret_wire::Did::new(format!("did:web:{host}"))?;
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            let method = format!("{did}#signing-1");
            let document: arkret_models_identity::W3cDidDocument = serde_json::from_value(json!({
                "@context":["https://www.w3.org/ns/did/v1"],
                "id":did,
                "verificationMethod":[{"id":method,"type":"Multikey","controller":did,
                    "publicKeyMultibase":arkret_sdk::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())}],
                "assertionMethod":[method],
                "service":[{"id":format!("{did}#arkret"),"type":"ArkretService",
                    "service_kind":kind.as_str(),"serviceEndpoint":format!("https://{host}/")}]
            }))?;
            // Metadata fixtures use independently fetched current did:web state;
            // they supply no historical signer or Realm authority evidence.
            arkret_identity::build_authenticated_did_web_service_resolution(
                arkret_wire::project_did_to_core_id(&did)?,
                kind.as_str().to_owned(),
                document,
                arkret_canonical::Timestamp::now(),
            )?
        }
        _ => bail!("service fixture supports only Station, Directory and Applet metadata roles"),
    };
    Ok(resolution)
}

fn mimi_provider_directory(mut input: Value) -> Result<Value> {
    let authority = mock_service_authority()?;
    input["service_id"] = serde_json::to_value(&authority.service_id)?;
    input["proof"] = json!({
        "verification_method": authority.verification_method,
        "created_at": arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        "payload_digest": arkret_sdk::canonical::sha256_digest(b""),
        "signature": arkret_sdk::base64url_encode([0u8;64])
    });
    let mut directory: arkret_models_collaboration::objects::interop::ProviderDirectory =
        serde_json::from_value(input)?;
    directory.proof.payload_digest = directory.payload_digest()?;
    let bytes = directory.proof_binding_bytes()?;
    directory.proof.signature = arkret_wire::Base64UrlString::new(
        arkret_signatures::sign_native_ed25519(&authority.signing_key, &bytes),
    )
    .map_err(anyhow::Error::msg)?;
    directory.validate()?;
    arkret_sdk::signatures::service_resolution::verify_service_payload_proof(
        &authority.service_id,
        &authority.resolution.normalized_did_document,
        &serde_json::from_value(serde_json::to_value(&directory.proof)?)?,
        &bytes,
    )?;
    serde_json::to_value(directory).context("serialize the signed own Station MIMI directory")
}

fn principal_locator(input: Value) -> Result<Value> {
    let input: PrincipalLocatorInput =
        serde_json::from_value(input).context("parse principal-locator fixture input")?;
    let authority = mock_service_authority()?;
    let issued_at =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let expires_at = issued_at + jiff::SignedDuration::from_mins(15);
    let locator_ref_digest = input.locator_ref_digest;
    let service_resolution = arkret_sdk::ServiceResolutionCarrier::Inline {
        inline: authority.resolution,
    };
    let mut locator = arkret_sdk::PrincipalLocator {
        schema: arkret_sdk::PrincipalLocator::SCHEMA.to_owned(),
        account_id: arkret_sdk::AccountId::new(input.subject_id, authority.service_id),
        service_resolution,
        route_assistance: None,
        issued_at,
        expires_at,
        locator_ref_digest,
        display_hint: None,
        proofs: Vec::new(),
    };
    let mut proof = arkret_sdk::DetachedPayloadProof {
        proof_purpose: None,
        signature: None,
        verification_method: authority.verification_method,
        payload_digest: Some(locator.payload_digest()?),
        created_at: issued_at,
        domain: None,
        audience: None,
        jws: None,
    };
    use ed25519_dalek::Signer;
    let signature = authority
        .signing_key
        .sign(&locator.proof_signing_bytes(&proof)?);
    proof.signature = Some(arkret_sdk::base64url_encode(signature.to_bytes()));
    locator.proofs.push(arkret_sdk::PrincipalLocatorProof {
        proof_purpose: arkret_sdk::PrincipalLocatorProofPurpose::RecipientServiceAcceptance,
        proof,
    });
    let arkret_sdk::ServiceResolutionCarrier::Inline { inline } = &locator.service_resolution
    else {
        anyhow::bail!("fixture must provide its verified Station");
    };
    arkret_identity::verify_principal_locator(
        &locator,
        &locator.account_id,
        inline,
        None,
        issued_at,
    )?;
    serde_json::to_value(locator).context("serialize principal-locator fixture")
}

fn validate_mock_response(input: Value) -> Result<Value> {
    const VALIDATION_ALIAS: &str = "inkson.mock.response";
    let input: ValidateMockResponseInput =
        serde_json::from_value(input).context("parse mock response validation input")?;
    let (artifact_path, fragment) = input
        .schema_ref
        .split_once('#')
        .map_or((input.schema_ref.as_str(), None), |(path, fragment)| {
            (path, Some(format!("#{fragment}")))
        });
    let schema = arkret_schema_conformance::spec_json_artifact(artifact_path)
        .with_context(|| format!("load current response schema {artifact_path}"))?;
    let mut registry = arkret_schema_conformance::schema_registry_from_configured_spec_artifacts()
        .context("load current protocol schema registry")?;
    if let Some(fragment) = fragment {
        registry
            .register_fragment(VALIDATION_ALIAS, schema, fragment)
            .with_context(|| format!("register response schema {}", input.schema_ref))?;
    } else {
        registry.register(VALIDATION_ALIAS, schema);
    }
    registry
        .validate_value(VALIDATION_ALIAS, &input.value)
        .with_context(|| {
            format!(
                "mock response violates {}: {}",
                input.schema_ref,
                serde_json::to_string(&input.value).unwrap_or_else(|_| "<unprintable>".to_owned())
            )
        })?;
    Ok(input.value)
}

fn read_stdin_json() -> Result<Value> {
    let mut stdin = String::new();
    io::stdin()
        .read_to_string(&mut stdin)
        .context("read stdin")?;
    serde_json::from_str(&stdin).context("parse stdin JSON")
}

fn canonical_json(input: Value) -> Result<Value> {
    let input: CanonicalInput = serde_json::from_value(input).context("parse canonical input")?;
    let canonical = arkret_sdk::canonical::canonical_json_string(&input.value)
        .map_err(|err| anyhow::anyhow!("canonical JSON encode: {err}"))?;
    Ok(json!({ "canonical": canonical }))
}

fn sha256_canonical_json(input: Value) -> Result<Value> {
    let input: CanonicalInput = serde_json::from_value(input).context("parse digest input")?;
    let digest = arkret_sdk::canonical::canonical_sha256(&input.value)
        .map_err(|err| anyhow::anyhow!("canonical JSON digest: {err}"))?;
    Ok(json!({ "digest": digest }))
}
