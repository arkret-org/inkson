//! Current complete identity segment per Realm and actor. Verify display proofs before use.

use std::collections::BTreeMap;

use arkret_sdk::{
    EventId, IdentityPayloadCarrier, MemberIdentity, MemberIdentityProof, MemberIdentitySegment,
    MemberIdentityUpdatePayload, RealmId,
};
use arkret_wire::event_kind_str;
use serde_json::Value;

/// Per-actor key on the store. `(realm_id, actor_id)` — the segment
/// (`member_identity`) is implicit at v1.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ActorKey {
    pub realm_id: String,
    pub actor_id: arkret_sdk::ActorId,
}

/// Original accepted segment, pending decryption if necessary.
#[derive(Clone, Debug)]
pub struct StoredIdentityEvent {
    pub event_id: String,
    pub payload: MemberIdentityUpdatePayload,
    pub decryption_pending: bool,
}

/// Exactly one current segment per subject.
#[derive(Clone, Debug, Default)]
pub struct MemberIdentityStore {
    inner: BTreeMap<ActorKey, StoredIdentityEvent>,
}

impl MemberIdentityStore {
    #[cfg(test)]
    pub fn verification_issues(
        &self,
        realm_id: &str,
        actor_id: &arkret_sdk::ActorId,
    ) -> Vec<(String, &'static str)> {
        let key = ActorKey {
            realm_id: realm_id.to_owned(),
            actor_id: actor_id.clone(),
        };
        let Some(stored) = self.inner.get(&key) else {
            return Vec::new();
        };
        if let IdentityPayloadCarrier::MemberIdentity { member_identity } =
            &stored.payload.identity_payload
            && (member_identity.realm_id.as_str() != realm_id
                || member_identity.actor_id != stored.payload.member_id
                || !verify_member_identity_proof(member_identity))
        {
            return vec![(
                stored.event_id.clone(),
                arkret_sdk::ReasonCode::MEMBER_IDENTITY_PROOF_INVALID,
            )];
        }
        Vec::new()
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// MID-2 — record a `ak.member.identity.update` event for a given
    /// actor. Idempotent on `event_id`.
    pub fn insert(&mut self, key: ActorKey, event: StoredIdentityEvent) {
        self.inner.insert(key, event);
    }

    /// Bulk-ingest a roster-inlined `identity_events[]` array. Each
    /// entry MUST be a full Event envelope shaped per
    /// `artifacts/schemas/event.schema.json` — i.e. with `event_id`,
    /// `kind == "ak.member.identity.update"`, and a `payload` body that
    /// deserialises into [`MemberIdentityUpdatePayload`].
    ///
    /// Events that fail to parse are silently skipped (we don't crash
    /// the sync loop on a malformed payload); production code SHOULD
    /// surface a structured warning via `last_error`.
    pub fn ingest_inline(
        &mut self,
        realm_id: &str,
        actor_id: &arkret_sdk::ActorId,
        identity_events: &[Value],
    ) {
        self.inner.remove(&ActorKey {
            realm_id: realm_id.to_owned(),
            actor_id: actor_id.to_owned(),
        });
        if identity_events.len() != 1 {
            return;
        }
        for event in identity_events {
            let Some(event_id) = event
                .get("event_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                continue;
            };
            let kind = event.get("kind").and_then(Value::as_str).unwrap_or("");
            if kind != event_kind_str::MEMBER_IDENTITY_UPDATE {
                continue;
            }
            let Some(payload_value) = event.get("payload") else {
                continue;
            };
            // MID-4 hook: the carrier can be plaintext or encrypted. We
            // try to decode as `MemberIdentityUpdatePayload`; if the
            // `identity_payload` is an `encrypted_payload` envelope we still get
            // a valid typed value back (the `untagged` enum picks the
            // right arm), but the inner `MemberIdentity` is unavailable.
            let Ok(payload) =
                serde_json::from_value::<MemberIdentityUpdatePayload>(payload_value.clone())
            else {
                continue;
            };
            if &payload.member_id != actor_id
                || actor_id
                    .as_realm_actor_id()
                    .is_some_and(|actor| actor.realm_id.as_str() != realm_id)
                || event.get("scope_ref").is_some_and(|scope| {
                    scope.get("realm_id").and_then(Value::as_str) != Some(realm_id)
                })
            {
                continue;
            }
            let decryption_pending = matches!(
                payload.identity_payload,
                IdentityPayloadCarrier::EncryptedPayload { .. },
            );
            self.insert(
                ActorKey {
                    realm_id: realm_id.to_owned(),
                    actor_id: actor_id.to_owned(),
                },
                StoredIdentityEvent {
                    event_id,
                    payload,
                    decryption_pending,
                },
            );
        }
    }

    pub fn current_identity(
        &self,
        realm_id: &str,
        actor_id: &arkret_sdk::ActorId,
    ) -> Option<MemberIdentity> {
        let key = ActorKey {
            realm_id: realm_id.to_owned(),
            actor_id: actor_id.to_owned(),
        };
        let stored = self.inner.get(&key)?;
        let sdk_realm_id = RealmId::new(realm_id).ok()?;

        EventId::new(stored.event_id.as_str()).ok()?;
        if stored.decryption_pending
            || stored
                .payload
                .validate_for_tuple(
                    &sdk_realm_id,
                    actor_id,
                    MemberIdentitySegment::MemberIdentity,
                )
                .is_err()
        {
            return None;
        }
        let IdentityPayloadCarrier::MemberIdentity { member_identity } =
            &stored.payload.identity_payload
        else {
            return None;
        };
        (member_identity.actor_id == *actor_id
            && member_identity.realm_id == sdk_realm_id
            && verify_member_identity_proof(member_identity))
        .then(|| member_identity.clone())
    }

    #[cfg(test)]
    pub fn is_decryption_pending(&self, realm_id: &str, actor_id: &arkret_sdk::ActorId) -> bool {
        let key = ActorKey {
            realm_id: realm_id.to_owned(),
            actor_id: actor_id.to_owned(),
        };
        let Some(stored) = self.inner.get(&key) else {
            return false;
        };
        stored.decryption_pending
    }
}

/// MID-5 — fail-closed verification of a plaintext [`MemberIdentity`] proof.
///
/// The raw `proof.signature` must verify the recomputed canonical bytes under
/// the asserter's authoritative device signing key, resolved through
/// [`crate::identity::device_directory`].
///
/// Resolution + trust rules:
///   - `proof.verification_method` is a `did:method:identifier#device` URL; its controller DID MUST
///     equal the identity's `actor_id` (an actor can only assert its own member identity).
///   - the fragment selects the asserting device; its key is looked up in the device-directory
///     cache. A directory NegativeHit (revoked / absent) or a Miss (not resolved) is fail-closed
///     (rejected). Only `Ed25519` is verifiable on this synchronous path; `ES256` / `ES384` are
///     rejected (no synchronous verifier wired) rather than silently trusted.
fn verify_member_identity_proof(identity: &MemberIdentity) -> bool {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

    let proof: &MemberIdentityProof = &identity.proof;

    // The verification_method controller MUST be the asserting actor.
    let (controller, fragment) = match proof.verification_method.split_once('#') {
        Some((controller, fragment)) => (
            controller
                .split_once('?')
                .map_or(controller, |(head, _)| head),
            fragment,
        ),
        // No fragment → no device selector → cannot resolve an authoritative
        // key → fail-closed.
        None => return false,
    };
    let Ok(controller_did) = arkret_sdk::Did::new(controller.to_owned()) else {
        return false;
    };
    let Ok(controller_core_id) = arkret_sdk::project_did_to_core_id(&controller_did) else {
        return false;
    };
    if Some(&controller_core_id) != identity.actor_id.signing_principal_id() {
        return false;
    }
    let device_id = fragment.trim();
    if device_id.is_empty() {
        return false;
    }

    // Resolve the asserter's authoritative device signing key (sync, cache-only;
    // primed by the sync engine's member-identity prefetch). Miss / NegativeHit
    // are fail-closed.
    let verifying_key = match crate::identity::device_directory::cached_device_signing_key(
        &identity.actor_id.to_string(),
        device_id,
    ) {
        crate::identity::device_directory::CacheLookup::Hit(material) => {
            let Ok(bytes) = material.ed25519_bytes() else {
                return false;
            };
            let Ok(key) = VerifyingKey::from_bytes(&bytes) else {
                return false;
            };
            key
        }
        crate::identity::device_directory::CacheLookup::NegativeHit
        | crate::identity::device_directory::CacheLookup::Miss => return false,
    };

    // (b) signature over the canonical payload bytes (the same bytes the digest
    // commits to).
    let Ok(signing_bytes) = identity.canonical_payload_bytes() else {
        return false;
    };
    let Ok(sig_bytes) = arkret_sdk::base64url_decode(proof.signature.as_bytes()) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    verifying_key.verify(&signing_bytes, &signature).is_ok()
}

pub(crate) fn realm_handle_issuer_policies(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
) -> Vec<arkret_sdk::identity::HandleIssuerPolicyEntry> {
    let Some(value) = store
        .realm_current_view_entries(realm_id)
        .and_then(|entries| crate::current_projection::current_realm_policy_bundle_value(&entries))
    else {
        return Vec::new();
    };
    // The Station selects the current policy value; the published value is
    // either the bundle payload itself or the generic `{"value": ...}`
    // envelope it was committed in.
    let candidate = value.get("value").unwrap_or(&value);
    serde_json::from_value::<arkret_sdk::RealmPolicyBundlePayload>(candidate.clone())
        .ok()
        .and_then(|bundle| bundle.handle_issuer_policies)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use arkret_sdk::DisplayProfile;
    use arkret_sdk::signatures::PublicKeyMaterial;
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::json;

    use super::*;

    const TEST_REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    const TEST_DEVICE: &str = "ak:device:01904100-0000-7000-8000-00000000d001";

    /// Build a `ak.member.identity.update` payload whose `member_identity`
    /// proof is a real Ed25519 signature over the canonical payload bytes,
    /// signed by `signer`. `verification_method` selects `actor#device`.
    fn signed_payload(actor_did: &str, device_id: &str, name: &str, signer: &SigningKey) -> Value {
        let actor_id = crate::mls_api_helpers::local_account_actor_id(actor_did).unwrap();
        let mut identity = MemberIdentity {
            schema: arkret_sdk::SchemaId::MEMBER_IDENTITY_V1.to_owned(),
            realm_id: RealmId::new(TEST_REALM).unwrap(),
            actor_id: actor_id.clone(),
            subject_actor_id: actor_id.clone(),
            display_profile: DisplayProfile {
                display_name: name.to_owned(),
                avatar_blob_ref: None,
            },
            asserted_at: "2026-05-27T12:00:00.000Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap(),
            expires_at: None,
            proof: MemberIdentityProof {
                verification_method: arkret_sdk::DidUrl::new(format!("{actor_did}#{device_id}"))
                    .unwrap(),
                signature: String::new(),
            },
        };
        let canonical_bytes = identity.canonical_payload_bytes().unwrap();
        let signature = signer.sign(&canonical_bytes);
        identity.proof.signature = arkret_sdk::base64url_encode(signature.to_bytes());
        json!({
            "member_actor_id": actor_id,
            "expected_commit_id": null,
            "segment": "member_identity",
            "identity_payload": { "member_identity": identity },
        })
    }

    /// Seed the device directory with `signer`'s verifying key for
    /// `(actor, device)` so the synchronous MID-5 verifier can resolve it.
    fn seed_directory(actor: &str, device: &str, signer: &SigningKey) {
        let bytes = signer.verifying_key().to_bytes().to_vec();
        crate::identity::device_directory::seed_positive_for_test(
            actor,
            device,
            PublicKeyMaterial::Ed25519Raw { bytes },
        );
    }

    #[test]
    fn ingests_inline_event_and_resolves_current_identity() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let mut store = MemberIdentityStore::new();
        let actor_did = "did:web:alice.example";
        let actor_id = crate::mls_api_helpers::principal_core_id(actor_did).unwrap();
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        seed_directory(actor_id.as_str(), TEST_DEVICE, &signer);
        let payload = signed_payload(actor_did, TEST_DEVICE, "Alice v1", &signer);
        let parsed: MemberIdentityUpdatePayload = serde_json::from_value(payload.clone()).unwrap();
        let IdentityPayloadCarrier::MemberIdentity { member_identity } = &parsed.identity_payload
        else {
            panic!("signed fixture must remain plaintext");
        };
        assert!(
            verify_member_identity_proof(member_identity),
            "signed fixture must pass the production verifier before ingest"
        );
        let event = json!({
            "event_id": "ak:event:ATOz4l-vKJUCGZDmS_knGS9TjZ64pkOzx-HNGAgY5RGJ",
            "kind": "ak.member.identity.update",
            "payload": payload,
        });
        store.ingest_inline(
            TEST_REALM,
            &crate::mls_api_helpers::local_account_actor_id(actor_id.as_str()).unwrap(),
            &[event],
        );
        // MID-5: a directory-resolved, correctly-signed proof verifies and the
        // effective identity is surfaced.
        let identity = store
            .current_identity(
                TEST_REALM,
                &crate::mls_api_helpers::local_account_actor_id(actor_id.as_str()).unwrap(),
            )
            .expect("resolved");
        assert_eq!(
            identity.subject_actor_id.signing_principal_id(),
            Some(&actor_id)
        );
        assert_eq!(identity.display_profile.display_name, "Alice v1");
        assert!(!store.is_decryption_pending(TEST_REALM, &identity.actor_id));
        crate::identity::device_directory::invalidate_actor(
            identity.actor_id.signing_principal_id().unwrap().as_str(),
        );
    }

    #[test]
    fn rejects_forged_identity_with_unverifiable_proof() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        // MID-5 fail-closed: an attacker forges a member_identity (correct
        // digest binding) but signs it with a key NOT in the directory for the
        // claimed actor. The verifier MUST drop it — `current_identity` returns
        // None rather than surfacing the forged subject / display name.
        let mut store = MemberIdentityStore::new();
        let actor = "did:web:victim.example";
        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        // Directory holds the victim's REAL key, not the attacker's.
        let real = SigningKey::from_bytes(&[1u8; 32]);
        seed_directory(actor, TEST_DEVICE, &real);
        let event = json!({
            "event_id": "ak:event:AZpUEIyW7TNKR7LXG3WwW7XhlXVKyRQXiuhWXSw19pzj",
            "kind": "ak.member.identity.update",
            "payload": signed_payload(actor, TEST_DEVICE, "Impersonator", &attacker),
        });
        store.ingest_inline(
            TEST_REALM,
            &crate::mls_api_helpers::local_account_actor_id(actor).unwrap(),
            &[event],
        );
        assert!(
            store
                .current_identity(
                    TEST_REALM,
                    &crate::mls_api_helpers::local_account_actor_id(actor).unwrap()
                )
                .is_none(),
            "forged identity must not be surfaced"
        );
        crate::identity::device_directory::invalidate_actor(actor);
    }

    #[test]
    fn signed_identity_does_not_cross_station_cache_keys() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let principal = "did:web:identity-station-isolation.example";
        let first = crate::mls_api_helpers::local_account_actor_id(principal).unwrap();
        let second = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            first.signing_principal_id().unwrap().clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        ));
        let signer = SigningKey::from_bytes(&[91u8; 32]);
        seed_directory(
            first.signing_principal_id().unwrap().as_str(),
            TEST_DEVICE,
            &signer,
        );
        let event = json!({
            "event_id": "ak:event:ATOz4l-vKJUCGZDmS_knGS9TjZ64pkOzx-HNGAgY5RGJ",
            "kind": "ak.member.identity.update",
            "payload": signed_payload(principal, TEST_DEVICE, "Station A", &signer),
        });
        let mut store = MemberIdentityStore::new();
        store.ingest_inline(TEST_REALM, &first, std::slice::from_ref(&event));
        store.ingest_inline(TEST_REALM, &second, std::slice::from_ref(&event));
        assert!(store.current_identity(TEST_REALM, &first).is_some());
        assert!(store.current_identity(TEST_REALM, &second).is_none());
        let mut durable = crate::state::LocalStateStore::default();
        // An inner profile signature cannot replace the producer proof.
        durable.reconcile_member_identities(
            TEST_REALM,
            &serde_json::json!({
                "member_roster_entries":[{"actor_id":first,"membership":"join",
                 "subject_account_id":first.as_account_id(),
                 "member_display_state_digest":format!("sha256:{}", "a".repeat(64)),
                 "identity_events":[event]}]
            }),
        );
        assert!(durable.load().member_identity_events[TEST_REALM].is_empty());
        assert!(
            durable
                .resolved_member_identity(TEST_REALM, &second)
                .is_none()
        );
        crate::identity::device_directory::invalidate_actor(
            first.signing_principal_id().unwrap().as_str(),
        );
    }

    #[test]
    fn rejects_identity_when_directory_key_absent() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        // MID-5 fail-closed: a correctly self-signed identity whose device key
        // is NOT cached (directory Miss) MUST NOT resolve — the key is never
        // taken from the envelope.
        let mut store = MemberIdentityStore::new();
        let actor = "did:web:nobody.example";
        let signer = SigningKey::from_bytes(&[3u8; 32]);
        let event = json!({
            "event_id": "ak:event:AZMiGxiOThkUT3Dwv05wKz3ho14d39lB0b9ep3sMSDrM",
            "kind": "ak.member.identity.update",
            "payload": signed_payload(actor, TEST_DEVICE, "Unresolved", &signer),
        });
        store.ingest_inline(
            TEST_REALM,
            &crate::mls_api_helpers::local_account_actor_id(actor).unwrap(),
            &[event],
        );
        assert!(
            store
                .current_identity(
                    TEST_REALM,
                    &crate::mls_api_helpers::local_account_actor_id(actor).unwrap()
                )
                .is_none()
        );
    }

    #[test]
    fn encrypted_carrier_marks_decryption_pending() {
        let mut store = MemberIdentityStore::new();
        let actor = crate::mls_api_helpers::principal_core_id("did:web:alice.example").unwrap();
        let actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            actor.clone(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ));
        let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        // This test covers opaque carrier storage, not native Event admission
        // or decryption of the independent cryptographic fixture's original.
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
                .unwrap();
        let encrypted: arkret_sdk::EncryptedEnvelope =
            serde_json::from_value(fixture["kat"]["envelope"].clone()).unwrap();
        encrypted.validate().unwrap();
        let event = json!({
            "event_id": "ak:event:ASyFf0qTUQ55a2qZp5fuTXRnIgf3ovKChQZ_XSkxdIPK",
            "kind": "ak.member.identity.update",
            "payload": {
                "member_actor_id": actor_id,
                "expected_commit_id": null,
                "segment": "member_identity",
                "identity_payload": {
                    "encrypted_payload": encrypted
                }
            }
        });
        serde_json::from_value::<MemberIdentityUpdatePayload>(event["payload"].clone()).unwrap();
        store.ingest_inline(realm, &actor_id, &[event]);
        // MID-4: encrypted carrier without an authorized content root →
        // decryption_pending. The UI fallback path renders a muted
        // placeholder rather than the raw DID.
        assert!(store.current_identity(realm, &actor_id).is_none());
        assert!(store.is_decryption_pending(realm, &actor_id));
    }

    #[test]
    fn ignores_events_for_other_kinds() {
        let mut store = MemberIdentityStore::new();
        let actor = "did:web:alice.example";
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let event = json!({
            "event_id": "ak:event:ASgi2U7PbVyNs4UpiQAoXKoHv84g07gpBvuddCGiMMG1",
            "kind": "ak.strand.move",
            "payload": signed_payload(actor, TEST_DEVICE, "Alice", &signer),
        });
        store.ingest_inline(
            TEST_REALM,
            &crate::mls_api_helpers::local_account_actor_id(actor).unwrap(),
            &[event],
        );
        assert!(
            store
                .current_identity(
                    TEST_REALM,
                    &crate::mls_api_helpers::local_account_actor_id(actor).unwrap()
                )
                .is_none()
        );
        assert!(!store.is_decryption_pending(
            TEST_REALM,
            &crate::mls_api_helpers::local_account_actor_id(actor).unwrap()
        ));
    }

    #[test]
    fn helper_consumes_sdk_member_identity_constructor() {
        // Sanity check the SDK types compile + are reachable through
        // the wire-rename path. Inkson does not construct identities
        // itself — it consumes ingested events — but a smoke test here
        // keeps the SDK surface honest.
        let identity = MemberIdentity {
            schema: arkret_sdk::SchemaId::MEMBER_IDENTITY_V1.to_owned(),
            realm_id: RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap(),
            actor_id: crate::mls_api_helpers::local_account_actor_id("did:web:alice.example")
                .unwrap(),
            subject_actor_id: crate::mls_api_helpers::local_account_actor_id(
                "did:web:alice.example",
            )
            .unwrap(),
            display_profile: DisplayProfile {
                display_name: "Alice".to_owned(),
                avatar_blob_ref: None,
            },
            asserted_at: arkret_canonical::Timestamp::now(),
            expires_at: None,
            proof: MemberIdentityProof {
                verification_method: arkret_sdk::DidUrl::new("did:web:alice.example#key-1")
                    .unwrap(),
                signature: "AAAA".to_owned(),
            },
        };
        assert!(identity.canonical_payload_sha256().is_ok());
    }
    #[test]
    fn invalid_display_proof_is_retained_and_reported_without_verified_identity() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let principal = "did:web:identity-bad-proof.example";
        let actor = crate::mls_api_helpers::local_account_actor_id(principal).unwrap();
        let signer = SigningKey::from_bytes(&[37u8; 32]);
        seed_directory(&actor.to_string(), TEST_DEVICE, &signer);
        let mut payload = signed_payload(principal, TEST_DEVICE, "Original", &signer);
        payload["identity_payload"]["member_identity"]["display_profile"]["display_name"] =
            json!("tampered");
        let event = json!({"event_id":"ak:event:ATOz4l-vKJUCGZDmS_knGS9TjZ64pkOzx-HNGAgY5RGJ","kind":"ak.member.identity.update","payload":payload});
        let mut store = MemberIdentityStore::new();
        store.ingest_inline(TEST_REALM, &actor, std::slice::from_ref(&event));
        assert!(store.current_identity(TEST_REALM, &actor).is_none());
        assert_eq!(
            store.verification_issues(TEST_REALM, &actor),
            vec![(
                event["event_id"].as_str().unwrap().to_owned(),
                arkret_sdk::ReasonCode::MEMBER_IDENTITY_PROOF_INVALID
            )]
        );
        assert_eq!(store.inner.len(), 1);
        crate::identity::device_directory::invalidate_actor(&actor.to_string());
    }

    #[test]
    fn invalid_latest_display_proof_does_not_revive_the_previous_segment() {
        // Directory writes and negative reads share the session tests' cache fence.
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let principal = "did:web:identity-bad-edge.example";
        let actor = crate::mls_api_helpers::local_account_actor_id(principal).unwrap();
        let signer = SigningKey::from_bytes(&[38u8; 32]);
        seed_directory(&actor.to_string(), TEST_DEVICE, &signer);
        let first_payload = signed_payload(principal, TEST_DEVICE, "Verified original", &signer);
        let first_id = "ak:event:ATOz4l-vKJUCGZDmS_knGS9TjZ64pkOzx-HNGAgY5RGJ";
        let second_id = "ak:event:AZpUEIyW7TNKR7LXG3WwW7XhlXVKyRQXiuhWXSw19pzj";
        let mut second_payload =
            signed_payload(principal, TEST_DEVICE, "tampered replacement", &signer);
        second_payload["identity_payload"]["member_identity"]["proof"]["signature"] = json!("AAAA");
        second_payload["expected_commit_id"] =
            json!(arkret_wire::StreamCommitId::from_digest([1; 32]));
        let mut store = MemberIdentityStore::new();
        for (id, payload) in [(first_id, first_payload), (second_id, second_payload)] {
            store.ingest_inline(
                TEST_REALM,
                &actor,
                &[json!({"event_id":id,"kind":"ak.member.identity.update","payload":payload})],
            );
        }
        assert!(store.current_identity(TEST_REALM, &actor).is_none());
        assert_eq!(store.inner.len(), 1);
        crate::identity::device_directory::invalidate_actor(&actor.to_string());
    }
}
