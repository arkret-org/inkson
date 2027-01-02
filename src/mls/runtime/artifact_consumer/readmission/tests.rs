use arkret_sdk::{ArkretMlsIdentity, EventId, MlsGovernanceBindingPayload};
use arkret_wire::{CurrentSelector, CurrentState, MembershipState};

use super::*;
use crate::state::RemovalReceipt;
use crate::test_support as fixture;

#[tokio::test]
async fn readmission_requires_actual_exclusion_and_an_add_for_the_current_join() {
    readmission(false).await;
}

#[tokio::test]
async fn readmission_survives_verified_remove_and_add_before_http_receipt() {
    readmission(true).await;
}

async fn readmission(delayed: bool) {
    let _session = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    use arkret_models_kernel::governance::membership_invite::{
        MembershipPayload, MembershipPayloadState,
    };
    let alice = fixture::account_actor("did:web:alice.example");
    let bob = fixture::account_actor("did:web:bob.example");
    let seed = arkret_sdk::RealmId::from_event_id(&EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [91; 32],
    ));
    let realm_id = fixture::committed_event::verified_realm_fixture_as(
        seed.clone(),
        Vec::new(),
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    )
    .0
    .current_assertion
    .realm_id;
    let realm = realm_id.as_str();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let leave =
        MembershipPayload::transition(MembershipPayloadState::Leave, bob.clone(), "admin_kick")
            .with_realm_id(realm_id.clone());
    let accepted = fixture::committed_event::verified_realm_items(
        seed,
        vec![(
            arkret_sdk::EventKind::MemberState.as_str().into(),
            serde_json::json!(leave),
        )],
    )
    .pop()
    .unwrap();
    let removed_at = accepted.commit.stream_position;
    let path = super::super::tests::temp_path("recovered-readmission").with_extension("json");
    let mut store = LocalStateStore::with_path(&path);
    let outcome = crate::models::EventSubmissionProgress::committed(
        accepted.event.event_id.to_string(),
        accepted.commit,
    );
    let target = serde_json::to_string(&bob).unwrap();
    let watch = if delayed {
        store
            .switch_active_account(&fixture::AccountFixture::new("did:web:alice.example").build())
            .unwrap();
        Some(store.observe_member_removal(realm, &target).unwrap())
    } else {
        store.record_pending_member_removal(realm, &target, MembershipState::Leave, &outcome, None);
        None
    };
    let creator = ArkretMlsIdentity::new_test_human_device(
        alice.clone(),
        fixture::device_id("ak:device:01904100-0000-7000-8000-0000000000a1"),
    )
    .unwrap();
    let mut group = creator.create_group(&scope).unwrap();
    let mut base = EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [28; 32]);
    let join = StreamCommitId::from_digest([82; 32]);
    let mut missing = None;
    for epoch in 1..=3 {
        let binding = MlsGovernanceBindingPayload::new(
            scope.clone(),
            Some(base.clone()),
            epoch - 1,
            epoch,
            u64::from(epoch > 1),
        )
        .unwrap();
        let (state, shared) = super::super::tests::handle(store.clone());
        let before = Step::capture(&state, &group, &base);
        let identity = ArkretMlsIdentity::new_test_human_device(
            bob.clone(),
            fixture::device_id("ak:device:01904100-0000-7000-8000-0000000000b2"),
        )
        .unwrap();
        let package = fixture::claimed_mls_key_package(
            identity.key_package_record().unwrap(),
            1_760_000_000_011 + epoch,
        );
        let mut endpoints = vec![group.local_endpoint_identity()];
        let commit = if epoch == 2 {
            group
                .remove_members_by_actor_with_governance_binding(
                    std::slice::from_ref(&bob),
                    &binding,
                )
                .unwrap()
                .commit
        } else {
            endpoints.push(identity.endpoint_identity());
            group
                .add_member_with_governance_binding(&package, &binding)
                .unwrap()
                .commit
        };
        let material = group
            .pending_public_group_state_bytes(&commit, &binding)
            .unwrap();
        let mut item = fixture::accepted_mls_commit_with_binding(
            alice.clone(),
            &commit,
            binding,
            epoch as u8,
            material,
        );
        if epoch > 1 {
            item.commit.stream_position = removed_at + epoch + 1;
        }
        group.install_recovered_own_commit(&item, &base).unwrap();
        group.install_test_leaf_bindings(endpoints).unwrap();
        let transition = accepted_mls_transition(&item).unwrap();
        let leaves = group.verified_leaf_bindings().unwrap();
        let mut hints = Vec::new();
        if epoch == 3 {
            let leaf = leaves.iter().find(|leaf| leaf.actor_id == bob).unwrap();
            let mut hint = MlsLeafAuthorityHint {
                actor_id: bob.clone(),
                endpoint: leaf.endpoint.clone(),
                signature_key: leaf.signature_key.clone(),
                device_authorize_event_id: leaf.device_authorize_event_id.clone(),
                target_membership_commit_id: None,
            };
            assert_eq!(
                submitted_add(&bob, &leaves, std::slice::from_ref(&hint)),
                None
            );
            hint.target_membership_commit_id = Some(join.clone());
            hints.push(hint);
        }
        let step = Step::verified(
            Evidence::Submitted(&hints),
            &state,
            &transition,
            before,
            &group,
        )
        .await
        .unwrap()
        .unwrap();
        if epoch == 3 {
            let mut claim = fixture::account_claim_attestation(
                &package,
                package.claim_id.as_deref().unwrap(),
                base.as_str(),
                fixture::fixture_expiry(
                    package.created_at,
                    arkret_wire::ProtocolTimeToleranceScenario::MlsClaim,
                ),
            );
            claim.intended_scope = scope.clone();
            claim.mls_group_id = transition.mls_group_id.clone();
            claim.target_membership_commit_id = Some(join.clone());
            claim.requester_actor_id = alice.clone();
            // Model the signed Add fields consumed after roster verification.
            // The transport and signed roster manifest are outside this unit test.
            use ed25519_dalek::{Signer, SigningKey};
            let signed = SigningKey::from_bytes(&[29; 32]).sign(&claim.signing_bytes().unwrap());
            claim.signature.signature =
                arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(signed.to_bytes()))
                    .unwrap();
            let row = MlsRosterRecord::Add {
                committed_at: item.commit.committed_at,
                commit_event_ref: item.event.event_id.clone(),
                consumed_proposal_ordinal: 0,
                sender_actor_id: alice.clone(),
                proposal_wire_base64url: claim.leaf_signature_key_base64url.clone(),
                commit_stream_position: item.commit.stream_position,
                epoch,
                claim_attestation: claim,
                claim_issuer_resolution_digest: package.keypackage_ref.clone(),
            };
            let leaves = group.verified_leaf_bindings().unwrap();
            let matched = |row: &MlsRosterRecord| {
                matching_add(&transition, &bob, &leaves, std::iter::once(row))
            };
            assert_eq!(matched(&row), Some(join.clone()));
            assert!(matching_add(&transition, &bob, &leaves, [&row, &row].into_iter()).is_none());
            let mut wrong = row.clone();
            let MlsRosterRecord::Add {
                claim_attestation, ..
            } = &mut wrong
            else {
                unreachable!()
            };
            claim_attestation.actor_id = alice.clone();
            assert!(matched(&wrong).is_none());
            let mut wrong = row.clone();
            let MlsRosterRecord::Add {
                claim_attestation, ..
            } = &mut wrong
            else {
                unreachable!()
            };
            claim_attestation.target_membership_commit_id = None;
            assert!(matched(&wrong).is_none());
            let mut wrong = row.clone();
            let MlsRosterRecord::Add {
                commit_stream_position,
                ..
            } = &mut wrong
            else {
                unreachable!()
            };
            *commit_stream_position += 1;
            assert!(matched(&wrong).is_none());
            assert_eq!(
                step.admissions.get(&bob),
                matched(&row).as_ref(),
                "submitted and recovered claims agree"
            );
            step.advance(&bob, &mut missing, &transition, &base);
            assert!(missing.is_none(), "an Add alone cannot prove removal");
            let mut gap = match &watch {
                Some(watch) => watch.history.lock().unwrap().clone(),
                None => store
                    .pending_removal_receipts(realm)
                    .next()
                    .unwrap()
                    .history
                    .clone(),
            };
            assert!(gap.is_some());
            step.advance(&bob, &mut gap, &transition, &item.event.event_id);
            assert!(gap.is_none(), "a fork cannot inherit exclusion");
        }
        persist_installed_group(&state, &transition, &group, "test-secret", Some(step))
            .await
            .unwrap();
        store = shared.lock().unwrap().clone();
        if epoch == 2 && !delayed {
            store = LocalStateStore::with_path(&path);
            // Replay loads the durable account and must preserve the evidence.
            assert!(!store.apply_move_submission_result(&outcome));
            let history = store
                .pending_removal_receipts(realm)
                .next()
                .unwrap()
                .history
                .as_ref()
                .unwrap();
            assert_eq!(history.event, item.event.event_id);
            assert_eq!(history.admission, None);
        }
        base = item.event.event_id;
    }
    if let Some(watch) = watch {
        assert!(
            !store.realm_has_pending_mls_binding(realm),
            "no marker before HTTP confirmation"
        );
        assert!(
            store
                .observed_removal_history(&watch, realm, &alice, removed_at)
                .is_none()
        );
        assert!(
            store
                .observed_removal_history(&watch, realm, &bob, removed_at + 3)
                .is_none(),
            "receipt must precede exclusion"
        );
        assert!(
            store
                .observed_removal_history(&watch, realm, &bob, removed_at + 5)
                .is_none()
        );
        store.record_pending_member_removal(
            realm,
            &target,
            MembershipState::Leave,
            &outcome,
            Some(watch),
        );
        assert!(store.observed_removals(realm).is_empty());
    }
    let receipt = store.pending_removal_receipts(realm).next().unwrap();
    let persisted: RemovalReceipt =
        serde_json::from_slice(&serde_json::to_vec(receipt).unwrap()).unwrap();
    assert_eq!(&persisted, receipt);
    fixture::install_accepted_mls_group_at_epoch(&mut store, &scope, 3, 1);
    fixture::install_complete_joined_members(&mut store, realm, vec![alice, bob.clone()]);
    let check = |store: &mut LocalStateStore, head, generation: StreamCommitId, tip: &EventId| {
        let mut view = store.current_product_view().unwrap();
        view.realm_stream_position = Some(head);
        for CurrentState::Value {
            selector,
            revision,
            value,
        } in &mut view.entries
        {
            match selector {
                CurrentSelector::MemberState { actor_id } if *actor_id == bob => {
                    revision.commit_id = generation.clone();
                    revision.stream_position = removed_at + 1;
                }
                CurrentSelector::MlsGroup { .. } => {
                    value["current_mls_commit_event_id"] = serde_json::json!(tip)
                }
                _ => {}
            }
        }
        store.install_current_product_view(view).unwrap();
        store
            .resolve_removal_reconciliation(realm, scope.canonical_mls_group_id().unwrap().as_str())
    };
    assert!(!check(&mut store, removed_at + 3, join.clone(), &base));
    assert!(!check(
        &mut store,
        removed_at + 4,
        StreamCommitId::from_digest([83; 32]),
        &base
    ));
    assert!(!check(
        &mut store,
        removed_at + 4,
        join.clone(),
        &realm_id.event_id()
    ));
    assert!(check(&mut store, removed_at + 4, join, &base));
    assert!(!store.realm_has_pending_mls_binding(realm));
    let _ = std::fs::remove_file(path);
}
