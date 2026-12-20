use serde_json::json;

use super::*;
use crate::canonical::canonical_json_bytes;
use crate::operation::{Audience, TypedOperationBuilder, set_proof_mode};

const TEST_REALM_ID: &str = "ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5";
const TEST_DEVICE_ID: &str = "ak:device:01964137-0000-7000-8000-000000000001";

fn reset() -> impl Drop {
    ActiveSignerTestGuard::replace(None)
}

fn message_event(actor_id: &str, body: &str) -> AuthoredEvent {
    crate::operation::author_for_test(&message_operation(actor_id, body))
}

fn message_event_with_digest_suite(
    actor_id: &str,
    body: &str,
    digest_suite: arkret_sdk::canonical::DigestSuite,
) -> AuthoredEvent {
    message_operation(actor_id, body)
        .into_intent()
        .with_created_at(crate::operation::test_authoring_created_at())
        .author_with_digest_suite(digest_suite)
        .expect("a test intent finalizes")
}

fn message_operation(actor_id: &str, body: &str) -> crate::operation::LocalOperation {
    TypedOperationBuilder::new::<arkret_sdk::event_spec::MessageCreate>(
        TEST_REALM_ID,
        actor_id,
        arkret_sdk::MessageCreatePayload::with_content(
            arkret_sdk::StrandId::new(
                "ak:strand:AXA352XtBodUhnMN_nDxOloEHVn0_yAotxiYxbyU38Df".to_owned(),
            )
            .unwrap(),
            "discussion",
            arkret_sdk::ContentBlock::text(body),
        ),
    )
    .build("test_node")
}

fn producer_proof(event: &arkret_sdk::Event) -> &arkret_sdk::ProducerEventProof {
    event.producer_proof.as_ref().expect("producer proof")
}

#[test]
fn opaque_signer_publication_uses_its_captured_public_key_without_seed_export() {
    let did = "did:web:opaque.arkret.org";
    let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:opaque.arkret.org").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.arkret.org").unwrap(),
    ));
    let method = format!("{did}#{TEST_DEVICE_ID}");
    let key = SigningKey::from_bytes(&[153; 32]);
    let public_key = arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: key.verifying_key().to_bytes().to_vec(),
    };
    let signer = InksonEventSigner::from_dyn_signer(
        Arc::new(arkret_sdk::signatures::proof::Ed25519DetachedJwsSigner::new(key, method)),
        did,
        public_key,
    );
    assert!(signer.raw_signing_key.is_none());
    assert!(signer.public_key_multibase().is_some());
    let at = crate::clock::now_utc_millis();
    let mut event = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::MessageCreate>::new(
        arkret_sdk::ScopeRef::Realm {
            realm_id: TEST_REALM_ID.parse().unwrap(),
        },
        actor.clone(),
        arkret_sdk::MessageCreatePayload::with_content(
            arkret_sdk::StrandId::new("ak:strand:AXA352XtBodUhnMN_nDxOloEHVn0_yAotxiYxbyU38Df")
                .unwrap(),
            "discussion",
            arkret_sdk::ContentBlock::text("opaque producer"),
        ),
    )
    .unwrap()
    .author_with_digest_suite(at, arkret_sdk::DigestSuite::Sha256)
    .unwrap();
    signer
        .sign_sdk_event_with_context_at(
            &mut event,
            ProducerProofContext::new().with_digest_suite(arkret_sdk::DigestSuite::Sha256),
            at,
        )
        .unwrap();
    let request = arkret_sdk::EventAdmissionSubmission::new(event.into_event());
    let context = signer.publication_context(&actor).unwrap();
    let verified =
        arkret_sdk::VerifiedSubmission::verify(request.clone(), |_| Ok(context.clone())).unwrap();
    assert_eq!(
        arkret_sdk::canonical::canonical_json_bytes(&verified).unwrap(),
        arkret_sdk::canonical::canonical_json_bytes(&request).unwrap()
    );
    let mut wrong = context;
    wrong.public_key = arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: SigningKey::from_bytes(&[154; 32])
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    assert!(arkret_sdk::VerifiedSubmission::verify(request, |_| Ok(wrong.clone())).is_err());
}

#[test]
fn build_ed25519_signer_sets_did_and_verification_method() {
    let _g = reset();
    let signer = build_ed25519_signer([7u8; 32], "did:web:alice.example");
    assert_eq!(signer.signer_did(), "did:web:alice.example");
    assert_eq!(signer.verification_method(), "did:web:alice.example#device");
    assert_eq!(signer.algorithm(), "Ed25519");
    assert_eq!(signer.mode_tag(), "ed25519");
    assert!(signer.last_signed_at_snapshot().is_none());
}

#[test]
fn build_ed25519_signer_with_verification_method_overrides_default_fragment() {
    let _g = reset();
    let signer = build_ed25519_signer_with_verification_method(
        [7u8; 32],
        "did:web:alice.example",
        "did:web:alice.example#did-key-1",
    );
    assert_eq!(signer.signer_did(), "did:web:alice.example");
    assert_eq!(
        signer.verification_method(),
        "did:web:alice.example#did-key-1"
    );
    assert_eq!(signer.algorithm(), "Ed25519");
    assert_eq!(signer.mode_tag(), "ed25519");
}

#[test]
fn pairing_public_key_uses_raw_ed25519_base64url() {
    let _g = reset();
    let seed = [7u8; 32];
    let signer = build_ed25519_signer(seed, "did:web:alice.example");
    let expected = URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&seed).verifying_key().as_bytes());

    assert_eq!(
        signer.public_key_base64url().as_deref(),
        Some(expected.as_str())
    );
    assert_ne!(
        signer.public_key_base64url(),
        signer.public_key_multibase(),
        "pairing wire keys must not use device-directory multibase"
    );
}

#[test]
fn principal_move_signer_uses_authenticated_principal_id_not_local_key_did() {
    let _g = reset();
    let signer =
        build_ed25519_device_signer([19u8; 32], "did:key:zlocal-device-key", TEST_DEVICE_ID);
    let controller = Did::new("did:web:controller.example").unwrap();

    let adapter = signer
        .payload_signer_adapter_for_principal(&controller)
        .unwrap();

    assert_eq!(adapter.signer_did(), &controller);
    assert_eq!(
        adapter.verification_method_id().as_str(),
        format!("{controller}#{TEST_DEVICE_ID}")
    );
}

#[test]
fn active_local_device_signer_can_be_rebound_to_authenticated_principal() {
    let _g = reset();
    let local = Arc::new(build_ed25519_device_signer(
        [20u8; 32],
        "did:key:zlocal-device-key",
        TEST_DEVICE_ID,
    ));
    let public_key = local.public_key_multibase();
    install_active_signer(local);
    let principal = Did::new("did:web:principal.example").unwrap();

    let rebound = bind_active_signer_principal_device_id(&principal, TEST_DEVICE_ID)
        .unwrap()
        .unwrap();

    assert_eq!(rebound.signer_did(), principal.as_str());
    assert_eq!(
        rebound.verification_method(),
        format!("{principal}#{TEST_DEVICE_ID}")
    );
    assert_eq!(rebound.public_key_multibase(), public_key);
    let mut event = message_event(principal.as_str(), "principal-bound");
    rebound
        .sign_sdk_event_with_context(
            &mut event,
            ProducerProofContext::new().with_digest_suite(arkret_sdk::DigestSuite::Sha256),
        )
        .unwrap();
    assert_eq!(
        producer_proof(&event).verification_method.as_str(),
        rebound.verification_method()
    );
}

#[test]
fn sign_raw_signs_canonical_bytes_not_detached_jws_input() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signature, SigningKey, Verifier as _};

    let _g = reset();
    let seed = [8u8; 32];
    let signer = build_ed25519_signer(seed, "did:web:raw.example");
    let bytes = canonical_json_bytes(&json!({
        "purpose": "key_backup_unlock_proof",
        "version": 1,
    }))
    .unwrap();

    let signature = signer.sign_raw(&bytes).expect("raw sign");
    let signature = Signature::from_slice(&signature).expect("64-byte signature");
    let verifying_key = SigningKey::from_bytes(&seed).verifying_key();

    verifying_key
        .verify(&bytes, &signature)
        .expect("raw signature verifies against canonical bytes");

    let jws_signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"Ed25519"}"#),
        URL_SAFE_NO_PAD.encode(&bytes)
    );
    assert!(
        verifying_key
            .verify(jws_signing_input.as_bytes(), &signature)
            .is_err(),
        "raw control-plane signatures must not be detached-JWS signatures"
    );
}

#[test]
fn payload_proof_signer_round_trips_and_rejects_tampering() {
    use arkret_sdk::signatures::proof::PublicKeyMaterial;
    let _g = reset();
    let seed = [11u8; 32];
    let signer = build_ed25519_signer(seed, "did:web:history.example");
    let binding = br#"{"context":"org.arkret.inkson.test.proof.v1","fixture":"response"}"#;
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let mut proof = arkret_sdk::PayloadProof {
        verification_method: DidUrl::new("did:web:history.example#key-1".to_owned()).unwrap(),
        payload_digest: Some(arkret_sdk::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap()),
        created_at: "2026-09-08T00:00:00.000Z".parse().unwrap(),
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: None,
        jws: Some(signer.detached_jws_over_payload(binding).unwrap()),
    };
    let verify = arkret_sdk::signatures::verify_ed25519_detached_jws_payload_proof;
    verify(&proof, binding, &key).unwrap();
    assert!(verify(&proof, b"changed binding", &key).is_err());
    proof.jws = Some(
        signer
            .detached_jws_over_payload_with_kid(proof.verification_method.as_str(), binding)
            .unwrap(),
    );
    assert!(verify(&proof, binding, &key).is_err());
}

#[test]
fn detached_jws_over_payload_with_kid_signs_standard_jws_input() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signature, SigningKey, Verifier as _};

    let _g = reset();
    let seed = [10u8; 32];
    let signer = build_ed25519_signer(seed, "did:web:jws.example");
    let payload = canonical_json_bytes(&json!({
        "purpose": "session_grant_refresh",
        "challenge": "challenge-1",
    }))
    .unwrap();
    let kid = "did:web:jws.example#ak:device:01964137-0000-7000-8000-000000000001";

    let jws = signer
        .detached_jws_over_payload_with_kid(kid, &payload)
        .expect("detached jws");
    let parts: Vec<&str> = jws.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert!(parts[1].is_empty());
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64"))
            .expect("header json");
    assert_eq!(header, json!({"alg": "Ed25519", "kid": kid}));

    let signing_input = format!("{}.{}", parts[0], URL_SAFE_NO_PAD.encode(&payload));
    let signature =
        Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).expect("signature b64"))
            .expect("signature");
    SigningKey::from_bytes(&seed)
        .verifying_key()
        .verify(signing_input.as_bytes(), &signature)
        .expect("signature verifies over JWS signing input");
}

/// The kid-bearing payload signature binds the exact verification method
/// it was produced under, and verifies against that method's key.
///
/// The SDK used to ship a frozen-descriptor verifier for this shape. That
/// descriptor was part of the removed notary model, so the binding is
/// checked here against the JWS itself: protected header, payload digest,
/// and the signature over the standard JWS signing input.
#[test]
fn kid_bound_payload_signature_names_and_verifies_its_verification_method() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::Verifier as _;

    let seed = [21_u8; 32];
    let principal = Did::new("did:webvh:z6mkfixture:principal.example".to_owned()).unwrap();
    let verification_method = DidUrl::new(format!("{principal}#{TEST_DEVICE_ID}")).unwrap();
    let owner = build_ed25519_device_signer(seed, principal.as_str(), TEST_DEVICE_ID);
    let signer = InksonPayloadSignerAdapter {
        owner: &owner,
        did: principal.clone(),
        verification_method: verification_method.clone(),
    };
    let canonical_body = br#"{"realm_id":"fixture"}"#;
    let signature = signer
        .sign_payload_with_kid_and_digest_suite(
            canonical_body,
            arkret_sdk::canonical::DigestSuite::Sha256,
        )
        .unwrap();

    assert_eq!(signature.verification_method, verification_method);
    assert_eq!(
        signature.payload_digest.as_str(),
        arkret_sdk::canonical::digest(arkret_sdk::canonical::DigestSuite::Sha256, canonical_body)
    );

    let parts: Vec<&str> = signature.jws.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert!(parts[1].is_empty(), "the payload segment stays detached");
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64"))
            .expect("header json");
    assert_eq!(
        header,
        json!({"alg": "Ed25519", "kid": verification_method.as_str()}),
        "a kid-bound signature names the exact method it was frozen against"
    );

    let signing_input = format!("{}.{}", parts[0], URL_SAFE_NO_PAD.encode(canonical_body));
    let raw = URL_SAFE_NO_PAD.decode(parts[2]).expect("signature b64");
    let raw: [u8; 64] = raw
        .as_slice()
        .try_into()
        .expect("Ed25519 signature is 64 bytes");
    SigningKey::from_bytes(&seed)
        .verifying_key()
        .verify(
            signing_input.as_bytes(),
            &ed25519_dalek::Signature::from_bytes(&raw),
        )
        .expect("the JWS verifies under the key the kid names");
}

#[test]
fn sign_envelope_attaches_real_jws_proof() {
    let _g = reset();
    let signer = build_ed25519_device_signer([3u8; 32], "did:web:bob.example", TEST_DEVICE_ID);

    let mut event = message_event("did:web:bob.example", "hi");
    // A freshly authored envelope carries no proof of its own.
    assert!(event.producer_proof.is_none());

    signer.sign_envelope(&mut event).expect("sign");

    let proof = producer_proof(&event);
    assert_eq!(
        proof.verification_method,
        format!("did:web:bob.example#{TEST_DEVICE_ID}")
    );
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if let Some(jws) = proof.jws.as_deref() {
        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts[1].is_empty()); // detached
        assert!(!parts[2].is_empty());
        let header = URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64");
        let header: serde_json::Value = serde_json::from_slice(&header).expect("header json");
        assert_eq!(header, json!({"alg": "Ed25519"}));
    } else {
        let sig = proof.signature.as_deref().expect("bare signature");
        assert_eq!(URL_SAFE_NO_PAD.decode(sig).expect("sig b64").len(), 64);
    }

    assert!(signer.last_signed_at_snapshot().is_some());
}

#[test]
fn sign_envelope_roots_proof_in_event_actor() {
    let _g = reset();
    let signer = build_ed25519_device_signer([9u8; 32], "did:web:alice.example", TEST_DEVICE_ID);

    let mut event = message_event("did:web:alice.example", "actor-rooted");

    signer.sign_envelope(&mut event).expect("sign");

    let proof = producer_proof(&event);
    assert_eq!(
        proof.verification_method,
        format!("did:web:alice.example#{TEST_DEVICE_ID}")
    );
    assert_eq!(
        event.actor_id.signing_principal_id().unwrap().as_str(),
        "ak:did_core:web:alice.example"
    );
}

#[test]
fn sign_delegated_event_roots_proof_in_executor_did() {
    let _g = reset();
    let signer =
        build_ed25519_device_signer([9u8; 32], "did:web:controller.example", TEST_DEVICE_ID);
    let operation = TypedOperationBuilder::new::<arkret_sdk::event_spec::MessageCreate>(
        TEST_REALM_ID,
        "did:web:agent.example",
        arkret_sdk::MessageCreatePayload::with_content(
            arkret_sdk::StrandId::new(
                "ak:strand:AXA352XtBodUhnMN_nDxOloEHVn0_yAotxiYxbyU38Df".to_owned(),
            )
            .unwrap(),
            "discussion",
            arkret_sdk::ContentBlock::text("delegated"),
        ),
    )
    .executed_by("did:web:controller.example")
    .authorization_ref("did:web:agent.example#managed-controller")
    .build("test_node");
    let mut event = crate::operation::author_for_test(&operation);

    signer
        .sign_envelope(&mut event)
        .expect("delegated Event signs through the controller's DID");

    assert_eq!(
        producer_proof(&event).verification_method,
        format!("did:web:controller.example#{TEST_DEVICE_ID}")
    );
    assert_eq!(
        event.actor_id.signing_principal_id().unwrap().as_str(),
        "ak:did_core:web:agent.example"
    );
    assert_eq!(
        event
            .executed_by
            .as_ref()
            .unwrap()
            .signing_principal_id()
            .unwrap()
            .as_str(),
        "ak:did_core:web:controller.example"
    );
}

#[test]
fn sign_envelope_round_trips_through_sdk_verifier() {
    use arkret_sdk::signatures::proof::{
        Ed25519DetachedJwsSigner, Ed25519DetachedJwsVerifier, EventVerifier, PublicKeyMaterial,
    };
    let _g = reset();
    let seed = [5u8; 32];
    let signer = build_ed25519_device_signer(seed, "did:web:carol.example", TEST_DEVICE_ID);

    // Compute the matching verifying key for the seed via the SDK.
    let sdk_signer = Ed25519DetachedJwsSigner::from_seed(
        seed,
        format!("did:web:carol.example#{TEST_DEVICE_ID}"),
    );
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: sdk_signer.verifying_key().to_bytes().to_vec(),
    };

    let mut event = message_event("did:web:carol.example", "verifiable");

    signer.sign_envelope(&mut event).expect("sign");

    // Recompute the canonical event digest, then verify the JWS
    // over the spec proof-binding object. Event proofs sign
    // `{event_digest, actor_id, verification_method, created_at}`,
    // not the full event bytes directly.
    let proof = producer_proof(&event);
    let event_digest = arkret_sdk::Hash::new(
        event
            .event_digest_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap(),
    )
    .unwrap();
    // The binding transcript is the SDK's authoritative `canonical_binding_bytes`
    // (folds in the `context = "ak.event_proof.v1"` domain tag), matching the
    // production signer.
    let proof_binding_bytes = proof
        .canonical_binding_bytes(&event_digest, &event.actor_id)
        .unwrap();

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let sig_b64 = proof
        .signature
        .as_deref()
        .or_else(|| proof.jws.as_deref().and_then(|jws| jws.split('.').nth(2)))
        .expect("signature");
    let signature = URL_SAFE_NO_PAD.decode(sig_b64).expect("signature b64");

    let verifier = Ed25519DetachedJwsVerifier::new();
    verifier
        .verify(&proof_binding_bytes, &signature, &public_key)
        .expect("SDK verifier accepts the proof");
}

#[test]
fn sign_envelope_with_context_binds_domain_and_audience() {
    use arkret_sdk::signatures::proof::{
        Ed25519DetachedJwsSigner, Ed25519DetachedJwsVerifier, EventVerifier, PublicKeyMaterial,
    };
    let _g = reset();
    let seed = [6u8; 32];
    let signer = build_ed25519_device_signer(seed, "did:web:carol.example", TEST_DEVICE_ID);
    let sdk_signer = Ed25519DetachedJwsSigner::from_seed(
        seed,
        format!("did:web:carol.example#{TEST_DEVICE_ID}"),
    );
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: sdk_signer.verifying_key().to_bytes().to_vec(),
    };

    let mut event = message_event("did:web:carol.example", "bound");

    let context = ProducerProofContext::new()
        .with_domain("ak:trust_domain:server.example")
        .with_audience(Audience::Single("did:web:server.example".to_owned()));
    signer
        .sign_envelope_with_context(&mut event, context)
        .expect("sign");

    let proof = producer_proof(&event);
    assert_eq!(
        proof.domain.as_deref(),
        Some("ak:trust_domain:server.example")
    );
    assert_eq!(
        proof.audience,
        Some(Audience::Single("did:web:server.example".to_owned()))
    );

    let event_digest = arkret_sdk::Hash::new(
        event
            .event_digest_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap(),
    )
    .unwrap();
    // Binding transcript via the SDK's authoritative `canonical_binding_bytes`
    // (context tag + domain + audience folded in), matching the production signer.
    let proof_binding_bytes = proof
        .canonical_binding_bytes(&event_digest, &event.actor_id)
        .unwrap();

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let sig_b64 = proof
        .signature
        .as_deref()
        .or_else(|| proof.jws.as_deref().and_then(|jws| jws.split('.').nth(2)))
        .expect("signature");
    let signature = URL_SAFE_NO_PAD.decode(sig_b64).expect("signature b64");
    Ed25519DetachedJwsVerifier::new()
        .verify(&proof_binding_bytes, &signature, &public_key)
        .expect("SDK verifier accepts domain/audience-bound proof");
}

#[test]
fn sign_sdk_event_with_context_attaches_typed_proof() {
    let _g = reset();
    let signer = build_ed25519_device_signer([10u8; 32], "did:web:sdk.example", TEST_DEVICE_ID);
    let mut event = message_event_with_digest_suite(
        "did:web:sdk.example",
        "typed",
        arkret_sdk::canonical::DigestSuite::Sha256,
    );
    let context = ProducerProofContext::new()
        .with_domain("did:web:server.example")
        .with_audience(Audience::Single("did:web:server.example".to_owned()))
        .with_digest_suite(arkret_sdk::canonical::DigestSuite::Sha256);

    signer
        .sign_sdk_event_with_context(&mut event, context)
        .expect("sign SDK event");

    let proof = producer_proof(&event);
    assert_eq!(
        proof.verification_method,
        format!("did:web:sdk.example#{TEST_DEVICE_ID}")
    );
    assert_eq!(proof.domain.as_deref(), Some("did:web:server.example"));
    assert!(proof.audience.is_some());
    event
        .validate_proof_bindings_with_digest_suite(arkret_sdk::canonical::DigestSuite::Sha256)
        .expect("proof digest matches");
}

#[test]
fn frozen_native_unit_signing_uses_its_authored_timestamp() {
    let _g = reset();
    let signer = build_ed25519_device_signer([11u8; 32], "did:web:native.example", TEST_DEVICE_ID);
    let mut event = message_event("did:web:native.example", "native");
    let authored_at = event.created_at;
    let digest_suite = event.digest_suite();

    signer
        .sign_sdk_event_with_context_at(
            &mut event,
            ProducerProofContext::for_native_unit(digest_suite),
            authored_at,
        )
        .expect("sign frozen native Event");

    assert_eq!(producer_proof(&event).created_at, authored_at);
}

#[test]
fn sign_sdk_event_is_idempotent_for_the_same_verification_method() {
    let _g = reset();
    let signer = build_ed25519_device_signer([12u8; 32], "did:web:sdk.example", TEST_DEVICE_ID);
    let mut event = message_event("did:web:sdk.example", "typed");

    signer
        .sign_sdk_event_with_context(
            &mut event,
            ProducerProofContext::new().with_digest_suite(arkret_sdk::DigestSuite::Sha256),
        )
        .unwrap();
    signer
        .sign_sdk_event_with_context(
            &mut event,
            ProducerProofContext::new().with_digest_suite(arkret_sdk::DigestSuite::Sha256),
        )
        .unwrap();

    assert!(event.producer_proof.is_some());
}

#[test]
fn sign_sdk_event_rejects_a_second_verification_method() {
    let _g = reset();
    let first = build_ed25519_device_signer(
        [13u8; 32],
        "did:web:sdk.example",
        "ak:device:01904100-0000-7000-8000-000000000013",
    );
    let second = build_ed25519_device_signer(
        [14u8; 32],
        "did:web:sdk.example",
        "ak:device:01904100-0000-7000-8000-000000000014",
    );
    let mut event = message_event("did:web:sdk.example", "typed");

    first
        .sign_sdk_event_with_context(
            &mut event,
            ProducerProofContext::new().with_digest_suite(arkret_sdk::DigestSuite::Sha256),
        )
        .unwrap();
    let original = event.producer_proof.clone();
    let error = second
        .sign_sdk_event_with_context(
            &mut event,
            ProducerProofContext::new().with_digest_suite(arkret_sdk::DigestSuite::Sha256),
        )
        .unwrap_err();

    assert!(!error.to_string().is_empty());
    assert_eq!(event.producer_proof, original);
}

#[test]
fn install_and_replace_active_signer() {
    let _g = reset();
    assert!(active_signer().is_none());
    assert!(!should_auto_sign());

    let signer = Arc::new(build_ed25519_signer([1u8; 32], "did:web:x"));
    assert!(install_active_signer(signer.clone()));
    let replacement = Arc::new(build_ed25519_signer([8u8; 32], "did:web:y"));
    assert!(!install_active_signer(replacement));
    assert_eq!(
        active_signer()
            .expect("active signer")
            .verification_method(),
        signer.verification_method()
    );

    let prior_mode = current_proof_mode();
    set_proof_mode(ProofMode::RealEd25519);
    assert!(should_auto_sign());
    set_proof_mode(prior_mode);

    let prev = replace_active_signer(None);
    assert!(prev.is_some());
    assert!(active_signer().is_none());
}

#[test]
fn install_device_signer_from_material_uses_material_did_key() {
    let _g = reset();
    let seed = [11u8; 32];
    let verifying = SigningKey::from_bytes(&seed).verifying_key();
    let did = crate::identity::did_key::did_key_from_verifying_key(&verifying);
    let material = crate::secure_key_store::SigningSeedMaterial {
        seed,
        local_signing_did: did.clone(),
    };

    let signer = install_device_signer_from_material(&material);

    assert_eq!(signer.signer_did(), did);
    assert_eq!(signer.verification_method(), format!("{did}#device"));
    assert_eq!(
        active_signer()
            .expect("active signer")
            .verification_method(),
        format!("{did}#device")
    );
    assert!(should_auto_sign());
}

#[test]
fn signer_status_reports_installed_signer_metadata() {
    let _g = reset();
    assert!(signer_status().is_none());

    let signer = Arc::new(build_ed25519_signer([4u8; 32], "did:web:frank.example"));
    install_active_signer(signer);

    let status = signer_status().expect("status");
    assert_eq!(status.signer_did, "did:web:frank.example");
    assert_eq!(status.verification_method, "did:web:frank.example#device");
    assert_eq!(status.algorithm, "Ed25519");
    assert_eq!(status.mode_tag, "ed25519");
    assert!(status.last_signed_at.is_none());
}

#[test]
fn explicit_device_reset_drops_the_active_event_signer() {
    let _guard = reset();
    let signer = Arc::new(build_ed25519_signer([5_u8; 32], "did:web:alice.example"));
    install_active_signer(signer);
    assert!(signer_status().is_some());

    clear_active_device_signer();

    assert!(signer_status().is_none());
}
