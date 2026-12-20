use serde_json::json;

use super::*;

#[test]
fn owned_agent_join_carries_exact_controller_generation_and_rejects_terminal_binding() {
    let controller = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let member = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
        controller.station_id.clone(),
    ));
    let generation = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [57; 32]);
    let binding = arkret_sdk::AgentControllerMembershipBinding {
        controller_account_id: controller.clone(),
        controller_membership_generation_ref: generation.clone(),
        controller_terminal_event_ref: None,
    };
    let realm = arkret_sdk::RealmId::from_event_id(&generation);
    let intent = build_owned_agent_join_event(
        realm.as_str(),
        controller.principal_id.as_str(),
        &member,
        binding.clone(),
    )
    .unwrap()
    .into_intent();
    let payload: arkret_sdk::MembershipPayload =
        serde_json::from_value(serde_json::to_value(intent.payload()).unwrap()).unwrap();
    assert_eq!(payload.agent_controller_binding, Some(binding.clone()));
    assert_eq!(payload.member_id, member);
    assert_eq!(payload.membership, arkret_sdk::MembershipPayloadState::Join);
    assert!(payload.invite_ref.is_none());
    assert!(
        build_owned_agent_join_event(
            realm.as_str(),
            "ak:did_core:web:foreign.example",
            &member,
            binding.clone()
        )
        .is_err()
    );
    let mut terminal = binding;
    terminal.controller_terminal_event_ref = Some(arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [58; 32],
    ));
    assert!(
        build_owned_agent_join_event(
            realm.as_str(),
            controller.principal_id.as_str(),
            &member,
            terminal
        )
        .is_err()
    );
}

fn agent_fixture() -> (
    arkret_sdk::ResolutionCommitment,
    arkret_wire::AccountId,
    arkret_wire::TrustDomainId,
    arkret_wire::Hash,
    ed25519_dalek::SigningKey,
) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[57; 32]);
    let public =
        arkret_sdk::canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    let did = arkret_sdk::Did::new(format!("did:key:{public}")).unwrap();
    let head = arkret_sdk::canonical::sha256_digest(did.as_str().as_bytes());
    let resolution = arkret_sdk::ResolutionCommitment {
        did,
        version_id: format!("synthetic-did-{head}"),
        method_history_head: head,
    };
    let digest = arkret_wire::Hash::new(format!("sha256:{}", "8".repeat(64))).unwrap();

    (
        resolution,
        arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            crate::operation::authoring_station_id().unwrap(),
        ),
        arkret_wire::TrustDomainId::new("ak:trust_domain:did.web.example").unwrap(),
        digest,
        key,
    )
}
#[test]
fn agent_pcr_genesis_freezes_and_verifies_the_initial_scope() {
    let (resolution, controller, domain, digest, key) = agent_fixture();
    let event = build_agent_pcr_create_event(
        resolution.clone(),
        &controller,
        domain.clone(),
        &digest,
        &key,
    )
    .unwrap();
    assert_eq!(event.event().kind, arkret_sdk::EventKind::RealmCreate);
    assert_eq!(
        event.event().payload["birth_anchor_assertion"]["requested_scope_digest"],
        serde_json::json!(digest)
    );
    assert!(event.event().semantic_refs.is_empty());
    assert!(
        build_agent_pcr_create_event(
            resolution,
            &controller,
            domain,
            &digest,
            &ed25519_dalek::SigningKey::from_bytes(&[58; 32])
        )
        .is_err()
    );
}
#[test]
fn agent_pcr_bootstrap_contains_only_the_ref_free_create() {
    let (resolution, controller, domain, digest, key) = agent_fixture();
    let events = crate::event_submit::author_event_unit_for_test(
        build_agent_pcr_bootstrap_steps(resolution, &controller, domain, &digest, &key).unwrap(),
    )
    .unwrap();
    assert_eq!(events.len(), 1);
    assert!(events[0].semantic_refs.is_empty());
}

/// Mirror of the Station's `ak.realm.create` candidate gate
/// (`validate_realm_proposal_policy` — coland
/// `routing/events/operations/semantics.rs`): the authored
/// `payload.object` MUST deserialize into the closed
/// `ak.schema.realm_genesis.v1` model. `deny_unknown_fields` means any member
/// the closed schema does not declare is rejected with
/// `Realm genesis object violates ak.schema.realm_genesis.v1`, so authoring
/// MUST NOT double-write facet state (`plaintext_visible_services`,
/// `history_access`, …) into the Realm object.
fn assert_realm_candidate_matches_closed_schema(event: &arkret_sdk::Event) {
    let mut candidate = event
        .payload
        .get("object")
        .cloned()
        .expect("ak.realm.create payload carries object");
    if let Some(object) = candidate.as_object_mut() {
        object.remove("operation_id");
    }
    let realm: arkret_sdk::RealmGenesis =
        serde_json::from_value(candidate).unwrap_or_else(|error| {
            panic!("Realm genesis violates ak.schema.realm_genesis.v1: {error}")
        });
    realm
        .validate()
        .unwrap_or_else(|error| panic!("Realm genesis invariants: {error}"));
}

#[test]
fn ordinary_realm_create_candidate_matches_closed_schema() {
    let events = crate::event_submit::author_event_unit_for_test(
        build_realm_bootstrap_steps_for_station(
            crate::test_support::core_id(crate::test_support::STATION_ID),
            arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            "did:web:alice.example",
            "did:web:alice.example",
            "https://alice.example",
            "Ordinary Realm",
            Some("summary"),
            "invite_only",
            "invite",
            "since_join",
            "standard",
            "closed",
            "sha256",
            "ak:trust_domain:did.web.example",
            &["did:web:media.example".to_owned()],
            // A non-empty alias, so the closed-schema gate actually sees the
            // create-time alias path. Passing `None` here is what let an
            // `object.alias` survive unnoticed in the first place.
            Some("general"),
        )
        .unwrap(),
    )
    .expect("the Realm bootstrap unit authors");
    assert_realm_candidate_matches_closed_schema(&events[0]);
    // The alias is its own facet Control Move too, never a Realm object
    // member; `ak.realm.alias` is the only carrier the spec registers.
    assert!(
        events
            .iter()
            .any(|event| event.kind.as_str() == "ak.realm.alias")
    );
    // The plaintext-visible service surface stays a dedicated facet
    // Control Move in the same genesis batch — never a Realm object member.
    assert!(
        events
            .iter()
            .any(|event| event.kind.as_str() == "ak.realm.plaintext_visible_services")
    );

    // The bundle is a flat SDK-typed payload. This is the regression for
    // clients that still read the removed flattened EventKindDescriptor
    // fields and rejected `ak.realm.policy_bundle`.
    let bundle = events
        .iter()
        .find(|event| event.kind == arkret_sdk::EventKind::RealmPolicyBundle)
        .expect("encrypted Realm bootstrap carries policy_bundle");
    let typed: arkret_sdk::RealmPolicyBundlePayload =
        serde_json::from_value(serde_json::to_value(&bundle.payload).unwrap()).unwrap();
    assert_eq!(typed.policy_revision, 1);
    assert!(!bundle.payload.contains_key("value"));

    // A producer Event carries no guard against prior state: no
    // precondition, no predecessor, no position. The authority decides
    // placement when it signs the StreamCommit, so the whole class of
    // removed coordinates is checked against the SDK's own forbidden-field
    // registry rather than a list copied into this crate.
    // `AuthoredEvent` serializes as a `{digest_suite, event}` record, so
    // the registry check has to be handed the Event envelope itself.
    let envelope = serde_json::to_value(bundle.event()).expect("the authored envelope serializes");
    if let Some(entry) =
        arkret_wire::forbidden_wire::forbidden_wire_violation("event_envelope", "*", &envelope)
    {
        panic!(
            "authored policy_bundle envelope carries forbidden field {}",
            entry.id
        );
    }
    for removed in ["preconditions", "cell_writes", "basis", "seal", "frontier"] {
        assert!(
            envelope.get(removed).is_none(),
            "producer Event must not carry {removed}"
        );
    }
}

#[test]
fn realm_bootstrap_uses_the_explicit_authenticated_station() {
    let station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:web:explicit-principal.example").unwrap();
    let events = crate::event_submit::author_event_unit_for_test(
        build_realm_bootstrap_steps_for_station(
            station_id.clone(),
            arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            "did:web:alice.example",
            "did:web:alice.example",
            "https://alice.example",
            "Explicit Station Realm",
            None,
            "invite_only",
            "invite",
            "since_join",
            "standard",
            "closed",
            "sha256",
            "ak:trust_domain:did.web.example",
            &[],
            None,
        )
        .unwrap(),
    )
    .expect("the Realm bootstrap unit authors");

    assert!(!events.is_empty());
    assert!(
        events
            .iter()
            .all(|event| event.actor_id.fixed_route_service_id() == Some(&station_id))
    );
}

#[test]
fn agent_pcr_create_candidate_is_event_derived_and_ref_free() {
    let (resolution, controller, domain, digest, key) = agent_fixture();
    let authored =
        build_agent_pcr_create_event(resolution, &controller, domain, &digest, &key).unwrap();
    assert_eq!(
        authored.require_realm_id().unwrap(),
        arkret_sdk::derive_genesis_realm_id(authored.event_id())
    );
    assert!(authored.event().semantic_refs.is_empty());
}

#[test]
fn realm_owner_transfer_and_relinquish_builders_keep_distinct_payload_commitments() {
    let realm = "ak:realm:ASxFeEp6tO9V7cjI3A4hL2nyI_lMtmbnR6TzaYTi-EgH";
    let realm_id = arkret_sdk::RealmId::new(realm).unwrap();
    let (scope_ref, actor_id) =
        realm_authority_builder_context(&realm_id, "did:web:alice.example").unwrap();
    let acceptance_intent =
        arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptanceIntent {
            scope_ref,
            actor_id,
            payload_without_successor_acceptance:
                arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferUnsignedPayload {
                    expected_state_digest: arkret_sdk::Hash::new(format!(
                        "sha256:{}",
                        "1".repeat(64)
                    ))
                    .unwrap(),
                    patch: arkret_sdk::RealmOwnerTransferPatch {
                        controller_actor_id: crate::test_support::account_actor(
                            "did:web:bob.example",
                        ),
                    },
                },
        };
    // This real signature proves the builder's finite intent binding;
    // native successor Device eligibility remains the authority's concern.
    let successor_key = ed25519_dalek::SigningKey::from_bytes(&[103; 32]);
    let successor_acceptance =
        arkret_signatures::realm_owner_transfer::sign_realm_owner_transfer_acceptance(
            &acceptance_intent,
            arkret_sdk::DidUrl::new(
                "did:web:bob.example#ak:device:0199bbbb-bbbb-7bbb-8bbb-bbbbbbbbbbbb",
            )
            .unwrap(),
            "2026-09-22T00:00:00.000Z".parse().unwrap(),
            &successor_key,
        )
        .unwrap();
    arkret_signatures::realm_owner_transfer::verify_realm_owner_transfer_acceptance(
        &acceptance_intent,
        &successor_acceptance,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: successor_key.verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    let transfer = arkret_sdk::RealmOwnerTransferPayload {
        expected_state_digest: acceptance_intent
            .payload_without_successor_acceptance
            .expected_state_digest,
        patch: acceptance_intent.payload_without_successor_acceptance.patch,
        successor_acceptance,
    };
    let intent =
        build_realm_owner_transfer_control_intent(&realm_id, "did:web:alice.example", transfer)
            .unwrap();
    assert_eq!(intent.kind().as_str(), "ak.realm.owner.transfer");
    // Neither builder embeds an authorization reference any more: a
    // producer Event never names the projection state it is authorized
    // against, and the current governance Station evaluates authority
    // against the committed projection when it admits the Event.
    assert!(intent.authorization_ref().is_none());
    // What still separates the two is what each payload commits to. The
    // owner transfer names the exact authority-root state it replaces and
    // carries the successor's independent acceptance.
    assert!(intent.payload().contains_key("expected_state_digest"));
    assert!(intent.payload().contains_key("successor_acceptance"));

    let relinquish = build_capability_relinquish_control_intent(
        arkret_sdk::RealmId::new(realm).unwrap(),
        "did:web:bob.example",
        arkret_sdk::CapabilityRelinquishPayload {
            grant_id: arkret_sdk::GrantId::new(
                "ak:grant:Abgeuy84qDvMqHgAWAilTc0qrZ-TjiR81uM8oQbSyu9o",
            )
            .unwrap(),
            expected_commit_id: arkret_sdk::StreamCommitId::from_digest([41; 32]),
            reason: None,
        },
    )
    .unwrap();
    assert_eq!(relinquish.kind().as_str(), "ak.capability.relinquish");
    assert!(relinquish.authorization_ref().is_none());
    // Relinquish is subject-only: it names the grant it gives up and
    // nothing about the authority root.
    assert!(!relinquish.payload().contains_key("expected_state_digest"));
    assert!(relinquish.payload().contains_key("grant_id"));
    assert_eq!(
        relinquish.payload()["expected_commit_id"],
        serde_json::to_value(arkret_sdk::StreamCommitId::from_digest([41; 32])).unwrap()
    );
}

#[test]
fn realm_authority_reset_authors_only_the_formal_current_digest() {
    let payload: arkret_sdk::RealmAuthorityResetPayload = serde_json::from_value(json!({
        "expected_state_digest": format!("sha256:{}", "1".repeat(64)),
    }))
    .unwrap();
    let intent = build_realm_authority_reset_control_intent(
        &arkret_sdk::RealmId::new("ak:realm:ASxFeEp6tO9V7cjI3A4hL2nyI_lMtmbnR6TzaYTi-EgH").unwrap(),
        "did:web:alice.example",
        payload,
    )
    .unwrap();
    assert_eq!(intent.kind().as_str(), "ak.realm.authority.reset");
    assert_eq!(intent.payload().len(), 1);
    assert!(intent.payload().contains_key("expected_state_digest"));
    assert!(intent.authorization_ref().is_none());
}

#[test]
fn plaintext_service_builder_accepts_canonical_core_service_id() {
    let event = build_plaintext_visible_services_event(
        "ak:realm:ASxFeEp6tO9V7cjI3A4hL2nyI_lMtmbnR6TzaYTi-EgH",
        "did:web:alice.example",
        &["ak:did_core:web:server.local".to_owned()],
    )
    .unwrap()
    .expect("a non-empty service list emits the policy event");

    assert_eq!(
        event.payload()["services"][0]["service_id"],
        "ak:did_core:web:server.local"
    );
}
