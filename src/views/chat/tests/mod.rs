//! Chat view tests, split by the behaviour under test.
//!
//! `use super::*;` pulls the parent `chat` module symbols into this `tests`
//! module; the `pub(super)` re-export republishes them so each
//! `tests/<sub>.rs` doing `use super::*;` (whose `super` is THIS module)
//! transitively sees the chat symbols. Fixtures shared by more than one
//! submodule live here; fixtures used by exactly one live with it.

pub(super) use super::*;
pub(super) use crate::test_support as fixture;

mod channels;
mod crypto_state;
mod event_parsing;
mod mention_candidates;
mod mentions;
mod merge_alignment;
mod message_fold;
mod operations;
mod participation;
mod poll_reduction;
mod presence;
mod read_receipts;
mod sender_display;
mod sidecar_ensure;
mod sidecar_projection;
mod sidecar_restore;
mod sidecar_routing;

/// Station this client authors at under test (`operation::authoring_station_id`
/// default). Mention subjects are complete accounts, so fixtures must name a
/// Station explicitly.
pub(super) const LOCAL_STATION_ID: &str = "ak:did_core:web:principal.example";
pub(super) const REMOTE_STATION_ID: &str = "ak:did_core:web:remote-station.example";

/// Complete account for a fixture principal at `station`.
pub(super) fn fixture_account(principal_id: &str, station: &str) -> arkret_sdk::AccountId {
    arkret_sdk::AccountId::new(
        crate::mls_api_helpers::principal_core_id(principal_id).expect("fixture principal id"),
        arkret_sdk::DidCoreId::new(station.to_owned()).expect("fixture station id"),
    )
}

/// Complete account for a fixture principal hosted by this client's Station.
pub(super) fn local_fixture_account(principal_id: &str) -> arkret_sdk::AccountId {
    fixture_account(principal_id, LOCAL_STATION_ID)
}

/// Membership identity for a fixture principal hosted by this client's Station.
pub(super) fn local_fixture_actor(principal_id: &str) -> arkret_sdk::ActorId {
    arkret_sdk::ActorId::account(local_fixture_account(principal_id))
}

fn sidecar_projection_message(id: &str, strand_id: &str, body: &str) -> ChatMessage {
    sidecar_projection_message_for_realm(
        "ak:realm:AKOOF3y2qB7XA-na-H-ZVZqMxf852TBtYhWuYm5iO_yw",
        id,
        strand_id,
        body,
    )
}

fn sidecar_projection_message_for_realm(
    realm_id: &str,
    id: &str,
    strand_id: &str,
    body: &str,
) -> ChatMessage {
    ChatMessage {
        protocol_content: None,
        local_scope: None,
        realm_id: realm_id.to_owned(),
        id: id.to_owned(),
        protocol_message_id: None,
        actor_id: None,
        sender: "ak:did_core:web:example.test:alice".to_owned(),
        executed_by: None,
        body: body.to_owned(),
        content_format: None,
        timestamp: "12:00".to_owned(),
        created_at: None,
        strand_id: strand_id.to_owned(),
        reply_to: None,
        reactions: Vec::new(),
        redacted: false,
        edited: false,
        revisions: Vec::new(),
        revision_source: None,
        pending: false,
        failed: false,
        error: None,
        mentions: Vec::new(),
        crypto_state: MessageCryptoState::Plaintext,
    }
}

const CHAT_FIXTURE_DEVICE: &str = "ak:device:01964137-0000-7000-8000-00000000cafe";
const CHAT_FIXTURE_SEED: [u8; 32] = [91; 32];

fn sign_chat_fixture(value: &mut Value) {
    let mut remaps = Vec::new();
    sign_chat_fixture_collecting(value, &mut remaps);
    if !remaps.is_empty() {
        apply_fixture_id_remaps(value, &remaps);
    }
}

fn sign_chat_fixture_collecting(value: &mut Value, remaps: &mut Vec<(String, String)>) {
    match value {
        Value::Array(values) => {
            for value in values {
                sign_chat_fixture_collecting(value, remaps);
            }
        }
        Value::Object(object) => {
            for child in object.values_mut() {
                sign_chat_fixture_collecting(child, remaps);
            }
            let Some(actor_id) = object.get("actor_id").and_then(|value| {
                serde_json::from_value::<arkret_sdk::ActorId>(value.clone()).ok()
            }) else {
                return;
            };
            let old_event_id = object
                .get("event_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let actor_core_id = actor_id.signing_principal_id().clone();
            // Proof fixtures need an exact DID for their verification
            // URL. These fixtures use reversible did:web ids only; production
            // code never performs this core-to-full reconstruction.
            let signer_did = actor_core_id
                .as_str()
                .strip_prefix("ak:did_core:web:")
                .map(|suffix| format!("did:web:{suffix}"))
                .unwrap_or_else(|| actor_core_id.as_str().to_owned());
            object.remove("producer_proof");
            object.remove("realm_id");
            object.remove("unsigned");
            let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
                CHAT_FIXTURE_SEED,
                &signer_did,
                format!("{signer_did}#{CHAT_FIXTURE_DEVICE}"),
            );
            // The `encoding.md` §6 preimage comes from the SDK. A fixture signer
            // that restates the rule is how this file once signed bytes no
            // verifier could reproduce.
            let preimage = arkret_sdk::event_digest_preimage(value).unwrap();
            let canonical_bytes = crate::canonical::canonical_json_bytes(&preimage).unwrap();
            let digest_bytes: [u8; 32] =
                crate::canonical::hex_decode(&crate::canonical::sha256_hex(&canonical_bytes))
                    .unwrap()
                    .try_into()
                    .unwrap();
            let computed_event_id =
                arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, digest_bytes);
            if let Some(old_id) = old_event_id
                && old_id != computed_event_id.as_str()
            {
                if let Ok(old_parsed) = arkret_sdk::EventId::new(old_id.clone()) {
                    let old_msg = arkret_sdk::MessageId::from_event_id(&old_parsed);
                    let new_msg = arkret_sdk::MessageId::from_event_id(&computed_event_id);
                    remaps.push((old_msg.as_str().to_owned(), new_msg.as_str().to_owned()));
                }
                remaps.push((old_id, computed_event_id.as_str().to_owned()));
            }
            let event_digest =
                arkret_sdk::Hash::new(crate::canonical::sha256_digest(&canonical_bytes)).unwrap();
            let mut proof = arkret_sdk::ProducerEventProof {
                verification_method: arkret_sdk::DidUrl::new(
                    signer.verification_method().to_owned(),
                )
                .unwrap(),
                created_at: chrono::DateTime::parse_from_rfc3339("2026-07-10T00:00:00.000Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
                domain: None,
                audience: None,
                proof_purpose: None,
                signature: None,
                jws: None,
            };
            let binding = proof
                .canonical_binding_bytes(&event_digest, &actor_id)
                .unwrap();
            proof.jws = Some(signer.detached_jws_over(&binding).unwrap());
            let obj = value.as_object_mut().unwrap();
            obj.insert("event_id".to_owned(), json!(computed_event_id));
            obj.insert("producer_proof".to_owned(), json!(proof));
        }
        _ => {}
    }
}

fn apply_fixture_id_remaps(value: &mut Value, remaps: &[(String, String)]) {
    match value {
        Value::String(text) => {
            for (old, new) in remaps {
                if text == old {
                    *text = new.clone();
                    break;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                apply_fixture_id_remaps(item, remaps);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                apply_fixture_id_remaps(item, remaps);
            }
        }
        _ => {}
    }
}

/// A canonical Event of `kind` in `realm_id`, authored by `actor_id` at
/// `created_at` and signed by the fixture device. Its `event_id` is derived
/// from its content and its producer proof is self-consistent.
fn signed_chat_event(
    kind: &str,
    realm_id: &str,
    actor_id: Value,
    created_at: &str,
    payload: Value,
) -> Value {
    signed_chat_event_in_scope(
        kind,
        json!({"kind": "realm", "realm_id": realm_id}),
        actor_id,
        created_at,
        payload,
    )
}

fn signed_chat_event_in_scope(
    kind: &str,
    scope_ref: Value,
    actor_id: Value,
    created_at: &str,
    payload: Value,
) -> Value {
    let actor_id = serde_json::from_value::<arkret_sdk::ActorId>(actor_id).unwrap();
    let signer_did = actor_id
        .signing_principal_id()
        .as_str()
        .strip_prefix("ak:did_core:web:")
        .map(|suffix| format!("did:web:{suffix}"))
        .expect("chat fixtures use reversible did:web principals");
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_sdk::Did::new(signer_did.clone()).unwrap(),
        arkret_sdk::DidUrl::new(format!("{signer_did}#{CHAT_FIXTURE_DEVICE}")).unwrap(),
    );
    let event = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        kind,
        serde_json::from_value(scope_ref).unwrap(),
        actor_id,
        payload,
    )
    .with_created_at(
        chrono::DateTime::parse_from_rfc3339(created_at)
            .unwrap()
            .with_timezone(&chrono::Utc),
    )
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    serde_json::to_value(&event).unwrap()
}
