use arkret_sdk::{
    AccountId, ActorId, ArkretMlsGroup, ArkretMlsIdentity, DeviceId, DidCoreId, EventId, ScopeRef,
};

use super::*;
use crate::secure_key_store::MemorySecureKeyStore;
use crate::test_support as fixture;

fn event(seed: u8) -> EventId {
    EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [seed; 32])
}
fn account(name: &str) -> AccountId {
    AccountId::new(
        DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    )
}
fn agent(name: &str, seed: u8) -> ArkretMlsIdentity {
    ArkretMlsIdentity::new_test_agent(
        ActorId::account(account(name)),
        arkret_sdk::DidUrl::new(format!("did:web:{name}.example#runtime-{seed}")).unwrap(),
        event(seed),
        arkret_sdk::ArkretMlsSigner::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
        ),
    )
    .unwrap()
}
struct RepairFixture {
    state: crate::state::LocalStateStore,
    secure: MemorySecureKeyStore,
    authority: AccountId,
    device: DeviceId,
    scope: ScopeRef,
    owner: ArkretMlsGroup,
    paused: ArkretMlsGroup,
    remaining: ArkretMlsGroup,
    revoked_device: Option<ArkretMlsGroup>,
    accepted: arkret_sdk::MlsGovernanceBindingPayload,
    base: EventId,
    genesis: EventId,
    expected: EndpointCut,
}
fn binding(
    scope: &ScopeRef,
    base: Option<EventId>,
    previous: u64,
    next: u64,
) -> arkret_sdk::MlsGovernanceBindingPayload {
    let ScopeRef::Realm {
        realm_id: sidecar_id,
    } = scope
    else {
        unreachable!()
    };
    arkret_sdk::MlsGovernanceBindingPayload::realm(sidecar_id.clone(), base, previous, next, 0)
        .unwrap()
}
fn checkpoint(
    group: &ArkretMlsGroup,
    scope: &ScopeRef,
    secret: &str,
) -> garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
    let record = group.export_state_record().unwrap();
    garth::mls::checkpoint::encrypt_state(
        scope.realm_id().unwrap().as_str(),
        &record.group_id,
        record.epoch,
        &serde_json::to_vec(&record).unwrap(),
        secret,
        &[0x77; 16],
    )
    .unwrap()
}
fn fixture() -> RepairFixture {
    fixture_with_revoked_device(false)
}
fn fixture_with_revoked_device(add_revoked: bool) -> RepairFixture {
    let authority = account("controller");
    let device = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap();
    let mut state = crate::state::isolated_store_for_tests("sidecar-roster-repair");
    let scope = ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(crate::state::install_private_cut(&mut state)).unwrap(),
    };
    let owner_identity = ArkretMlsIdentity::new_test_human_device(
        ActorId::account(authority.clone()),
        device.clone(),
    )
    .unwrap();
    let paused_identity = agent("paused", 31);
    let remaining_identity = agent("remaining", 32);
    let mut endpoints = vec![
        owner_identity.endpoint_identity(),
        paused_identity.endpoint_identity(),
        remaining_identity.endpoint_identity(),
    ];
    let genesis = event(61);
    let mut owner = owner_identity
        .create_group_with_governance_binding(&scope, &binding(&scope, None, 0, 0))
        .unwrap();
    owner
        .install_test_leaf_bindings(vec![endpoints[0].clone()])
        .unwrap();
    let first_binding = binding(&scope, Some(genesis.clone()), 0, 1);
    let first = owner
        .add_member_with_governance_binding(
            &fixture::claimed_mls_key_package(
                paused_identity.key_package_record().unwrap(),
                1_760_000_000_001,
            ),
            &first_binding,
        )
        .unwrap();
    let first_accepted = fixture::accepted_mls_commit_with_binding(
        ActorId::account(authority.clone()),
        &first.commit,
        (first_binding).clone(),
        63,
        owner
            .pending_public_group_state_bytes(&first.commit, &first_binding)
            .unwrap(),
    );
    owner
        .install_recovered_own_commit(&first_accepted, &genesis)
        .unwrap();
    owner
        .install_test_leaf_bindings(endpoints[..2].to_vec())
        .unwrap();
    let welcome = fixture::accepted_mls_welcome(
        &first.welcome,
        ActorId::account(account("paused")),
        &first_accepted,
        1_760_000_000_002,
    );
    let mut paused = ArkretMlsGroup::join_from_verified_welcome_delivery(
        paused_identity,
        &welcome,
        &first_accepted,
    )
    .unwrap();
    paused
        .install_test_leaf_bindings(endpoints[..2].to_vec())
        .unwrap();
    let second_binding = binding(&scope, Some(first_accepted.event.event_id.clone()), 1, 2);
    let second = owner
        .add_member_with_governance_binding(
            &fixture::claimed_mls_key_package(
                remaining_identity.key_package_record().unwrap(),
                1_760_000_000_003,
            ),
            &second_binding,
        )
        .unwrap();
    let second_accepted = fixture::accepted_mls_commit_with_binding(
        ActorId::account(authority.clone()),
        &second.commit,
        (second_binding.clone()).clone(),
        64,
        owner
            .pending_public_group_state_bytes(&second.commit, &second_binding)
            .unwrap(),
    );
    let current1 = current(&scope, &genesis, &first_accepted.event.event_id, 1);
    owner
        .install_accepted_commit(&second_accepted, &current1)
        .unwrap();
    paused
        .install_accepted_commit(&second_accepted, &current1)
        .unwrap();
    paused
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();
    assert_eq!(paused.epoch(), owner.epoch());
    owner.install_test_leaf_bindings(endpoints.clone()).unwrap();
    let welcome2 = fixture::accepted_mls_welcome(
        &second.welcome,
        ActorId::account(account("remaining")),
        &second_accepted,
        1_760_000_000_004,
    );
    let mut remaining = ArkretMlsGroup::join_from_verified_welcome_delivery(
        remaining_identity,
        &welcome2,
        &second_accepted,
    )
    .unwrap();
    remaining
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();
    let mut base = second_accepted.event.event_id;
    let mut accepted_binding = second_binding;
    let mut revoked_device = None;
    if add_revoked {
        let identity = ArkretMlsIdentity::new_test_human_device(
            ActorId::account(authority.clone()),
            DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a9").unwrap(),
        )
        .unwrap();
        endpoints.push(identity.endpoint_identity());
        let next = binding(&scope, Some(base.clone()), 2, 3);
        let add = owner
            .add_member_with_governance_binding(
                &fixture::claimed_mls_key_package(
                    identity.key_package_record().unwrap(),
                    1_760_000_000_005,
                ),
                &next,
            )
            .unwrap();
        let accepted = fixture::accepted_mls_commit_with_binding(
            ActorId::account(authority.clone()),
            &add.commit,
            (next.clone()).clone(),
            67,
            owner
                .pending_public_group_state_bytes(&add.commit, &next)
                .unwrap(),
        );
        let prior = current(&scope, &genesis, &base, 2);
        owner.install_accepted_commit(&accepted, &prior).unwrap();
        paused.install_accepted_commit(&accepted, &prior).unwrap();
        remaining
            .install_accepted_commit(&accepted, &prior)
            .unwrap();
        for group in [&mut owner, &mut paused, &mut remaining] {
            group.install_test_leaf_bindings(endpoints.clone()).unwrap();
        }
        let welcome = fixture::accepted_mls_welcome(
            &add.welcome,
            ActorId::account(authority.clone()),
            &accepted,
            1_760_000_000_006,
        );
        let mut revoked =
            ArkretMlsGroup::join_from_verified_welcome_delivery(identity, &welcome, &accepted)
                .unwrap();
        revoked
            .install_test_leaf_bindings(endpoints.clone())
            .unwrap();
        revoked_device = Some(revoked);
        base = accepted.event.event_id;
        accepted_binding = next;
    }
    let secure = MemorySecureKeyStore::new();
    let secret =
        crate::mls::runtime::load_or_create_account_mls_secret(&secure, &authority).unwrap();
    state
        .install_accepted_mls_transition(
            &scope,
            {
                let mut initial = checkpoint(&owner, &scope, &secret);
                initial
                    .rebind(&secret, initial.epoch, Some(base.clone()))
                    .unwrap();
                initial
            },
            &base,
        )
        .unwrap();
    let expected = owner
        .verified_leaf_bindings()
        .unwrap()
        .into_iter()
        .filter(|leaf| leaf.actor_id != ActorId::account(account("paused")) &&
            !matches!(&leaf.endpoint, arkret_sdk::MlsEndpointIdentity::HumanDevice { device_id, .. }
                if device_id.as_str().ends_with("0000000000a9")))
        .map(|leaf| (leaf.actor_id, leaf.endpoint, leaf.device_authorize_event_id))
        .collect();
    RepairFixture {
        state,
        secure,
        authority,
        device,
        scope,
        owner,
        paused,
        remaining,
        revoked_device,
        accepted: accepted_binding,
        base,
        genesis,
        expected,
    }
}
fn current(
    scope: &ScopeRef,
    genesis: &EventId,
    base: &EventId,
    epoch: u64,
) -> arkret_wire::MlsGroupValue {
    arkret_wire::MlsGroupValue {
        effective_scope: scope.clone(),
        genesis_event_ref: genesis.clone(),
        current_mls_commit_event_ref: base.clone(),
        epoch,
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: arkret_sdk::BlobRef::from_sha256([0x33; 32]),
    }
}

#[test]
fn solo_rotation_removes_every_agent_and_revoked_device_without_adding_missing_devices() {
    let f = fixture_with_revoked_device(true);
    let mode = true;
    let realm_id = f.scope.realm_id().unwrap().clone();
    let next =
        arkret_sdk::MlsGovernanceBindingPayload::realm(realm_id, Some(f.base.clone()), 3, 4, 1)
            .unwrap();
    let mut expected = f.expected.clone();
    let owner = ActorId::account(f.authority.clone());
    expected.retain(|(actor, ..)| actor == &owner);
    expected.push((
        owner.clone(),
        arkret_sdk::MlsEndpointIdentity::human_device(
            f.authority.principal_id.clone(),
            DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a8").unwrap(),
        ),
        Some(event(89)),
    ));
    let mut leaves = f.owner.verified_leaf_bindings().unwrap();
    let plan = |leaves: &[arkret_sdk::MlsVerifiedLeafBinding], allowed: &EndpointCut| {
        sidecar_repair_plan(
            mode,
            &f.authority,
            &f.device,
            leaves,
            allowed,
            &f.accepted,
            &next,
        )
    };
    assert!(plan(&leaves, &f.expected).is_err());
    assert_eq!(
        plan(&leaves, &expected).unwrap(),
        SidecarRepairPlan::Remove(vec![1, 2, 3])
    );
    leaves.retain(|leaf| leaf.leaf_index == 0);
    assert_eq!(
        plan(&leaves, &expected).unwrap(),
        SidecarRepairPlan::Refresh
    );
    let staged = stage_sidecar_repair(
        mode,
        false,
        &f.state,
        &f.secure,
        &f.scope,
        &f.authority,
        &f.device,
        &expected,
        &f.accepted,
        &next,
    )
    .unwrap()
    .unwrap();
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
            .unwrap();
    let mut recovered =
        crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 3).unwrap();
    let accepted = fixture::accepted_mls_commit_with_binding(
        owner.clone(),
        &staged.envelope,
        next,
        90,
        staged.public_material.clone(),
    );
    let previous = recovered.verified_leaf_bindings().unwrap();
    recovered
        .install_recovered_own_commit(&accepted, &f.base)
        .unwrap();
    crate::mls::governance_proof::install_post_transition_leaf_bindings(
        &mut recovered,
        &previous,
        &[],
    )
    .unwrap();
    assert_eq!(recovered.epoch(), 4);
    let roster = recovered.verified_leaf_bindings().unwrap();
    assert_eq!(roster.len(), 1);
    assert_eq!(roster[0].actor_id, owner);
}

#[test]
pub(crate) fn sidecar_repair_actual_remove_rotates_and_excludes_paused_endpoint_after_restart() {
    let mut f = fixture();
    let next = binding(&f.scope, Some(f.base.clone()), 2, 3);
    let staged = stage_sidecar_repair(
        false,
        false,
        &f.state,
        &f.secure,
        &f.scope,
        &f.authority,
        &f.device,
        &f.expected,
        &f.accepted,
        &next,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        f.state.mls_checkpoint_for_scope(&f.scope).unwrap().epoch,
        2,
        "staging is not acceptance"
    );
    let (info, tree) = f.owner.public_group_state_bytes().unwrap();
    let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        f.owner.group_id().as_str(),
        2,
    )
    .unwrap();
    tracker
        .process_public_handshake(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                staged.envelope.commit.as_str(),
            )
            .unwrap(),
        )
        .unwrap();
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
            .unwrap();
    let mut recovered =
        crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 2).unwrap();
    assert_eq!(recovered.epoch(), 2);
    assert!(recovered.has_pending_commit());
    let accepted = fixture::accepted_mls_commit_with_binding(
        ActorId::account(f.authority.clone()),
        &staged.envelope,
        (next).clone(),
        66,
        staged.public_material.clone(),
    );
    recovered
        .install_recovered_own_commit(&accepted, &f.base)
        .unwrap();
    let base = current(&f.scope, &f.genesis, &f.base, 2);
    f.remaining
        .install_accepted_commit(&accepted, &base)
        .unwrap();
    let endpoints = f
        .expected
        .iter()
        .map(|(_, endpoint, _)| endpoint.clone())
        .collect::<Vec<_>>();
    recovered
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();
    f.remaining.install_test_leaf_bindings(endpoints).unwrap();
    f.remaining =
        ArkretMlsGroup::restore_test_codec_group(&f.remaining.export_state_record().unwrap())
            .unwrap();
    assert_eq!(f.paused.epoch(), 2);
    let leaves = recovered.verified_leaf_bindings().unwrap();
    assert_eq!(leaves.len(), 2);
    assert!(
        leaves
            .iter()
            .all(|leaf| leaf.actor_id != ActorId::account(account("paused")))
    );
    assert!(
        tracker
            .leaves()
            .unwrap()
            .iter()
            .all(|leaf| leaf.actor_id != ActorId::account(account("paused")))
    );
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        f.scope.clone(),
        arkret_wire::event_kind_str::MESSAGE_CREATE,
        3,
        (accepted.event.event_id.clone()).clone(),
        recovered.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        crate::test_support::content::material(
            &recovered,
            arkret_wire::event_kind_str::MESSAGE_CREATE,
            &(accepted.event.event_id.clone()),
        ),
    )
    .unwrap();
    let encrypted = recovered
        .encrypt_payload(header, b"after paused leaf removal")
        .unwrap();
    assert_eq!(
        f.remaining.decrypt_payload(&encrypted).unwrap(),
        b"after paused leaf removal"
    );
    f.paused.install_accepted_commit(&accepted, &base).unwrap();
    assert!(f.paused.decrypt_payload(&encrypted).is_err());
}

#[test]
fn sidecar_repair_keeps_same_actor_active_endpoint_and_rejects_wrong_base_scope_or_author() {
    let mut f = fixture_with_revoked_device(true);
    let leaves = f.owner.verified_leaf_bindings().unwrap();
    let next = binding(&f.scope, Some(f.base.clone()), 3, 4);
    assert_eq!(
        sidecar_repair_plan(
            false,
            &f.authority,
            &f.device,
            &leaves,
            &f.expected,
            &f.accepted,
            &next
        )
        .unwrap(),
        SidecarRepairPlan::Remove(vec![1, 3])
    );
    let staged = stage_sidecar_repair(
        false,
        false,
        &f.state,
        &f.secure,
        &f.scope,
        &f.authority,
        &f.device,
        &f.expected,
        &f.accepted,
        &next,
    )
    .unwrap()
    .unwrap();
    let (info, tree) = f.owner.public_group_state_bytes().unwrap();
    let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        f.owner.group_id().as_str(),
        3,
    )
    .unwrap();
    tracker
        .process_public_handshake(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                staged.envelope.commit.as_str(),
            )
            .unwrap(),
        )
        .unwrap();
    let accepted = fixture::accepted_mls_commit_with_binding(
        ActorId::account(f.authority.clone()),
        &staged.envelope,
        (next.clone()).clone(),
        68,
        staged.public_material.clone(),
    );
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
            .unwrap();
    let mut repaired =
        crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 3).unwrap();
    repaired
        .install_recovered_own_commit(&accepted, &f.base)
        .unwrap();
    let endpoints = f
        .expected
        .iter()
        .map(|(_, endpoint, _)| endpoint.clone())
        .collect::<Vec<_>>();
    repaired
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();
    let base = current(&f.scope, &f.genesis, &f.base, 3);
    f.remaining
        .install_accepted_commit(&accepted, &base)
        .unwrap();
    f.remaining.install_test_leaf_bindings(endpoints).unwrap();
    let retained = repaired.verified_leaf_bindings().unwrap();
    assert_eq!(retained.len(), 2);
    assert!(retained.iter().any(
        |leaf| leaf.actor_id == ActorId::account(f.authority.clone())
            && leaf.endpoint
                == arkret_sdk::MlsEndpointIdentity::human_device(
                    f.authority.principal_id.clone(),
                    f.device.clone()
                )
    ));
    assert_eq!(
        tracker
            .leaves()
            .unwrap()
            .iter()
            .filter(|leaf| leaf.actor_id == ActorId::account(f.authority.clone()))
            .count(),
        1
    );
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        f.scope.clone(),
        arkret_wire::event_kind_str::MESSAGE_CREATE,
        4,
        (accepted.event.event_id.clone()).clone(),
        repaired.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        crate::test_support::content::material(
            &repaired,
            arkret_wire::event_kind_str::MESSAGE_CREATE,
            &(accepted.event.event_id.clone()),
        ),
    )
    .unwrap();
    let encrypted = repaired
        .encrypt_payload(header, b"exact active controller endpoint retained")
        .unwrap();
    assert_eq!(
        f.remaining.decrypt_payload(&encrypted).unwrap(),
        b"exact active controller endpoint retained"
    );
    let mut revoked = f.revoked_device.take().unwrap();
    revoked.install_accepted_commit(&accepted, &base).unwrap();
    assert!(revoked.decrypt_payload(&encrypted).is_err());
    let wrong = binding(&f.scope, Some(event(90)), 3, 4);
    assert!(
        stage_sidecar_repair(
            false,
            false,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &f.expected,
            &f.accepted,
            &wrong
        )
        .is_err()
    );
    let scope = ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&event(99)),
    };
    let wrong_scope = binding(&scope, Some(f.base.clone()), 3, 4);
    assert!(
        stage_sidecar_repair(
            false,
            false,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &f.expected,
            &f.accepted,
            &wrong_scope
        )
        .is_err()
    );
    assert!(
        sidecar_repair_plan(
            false,
            &account("other"),
            &f.device,
            &leaves,
            &f.expected,
            &f.accepted,
            &next
        )
        .is_err()
    );
}

#[test]
fn sidecar_repair_same_roster_changed_cut_authors_real_self_update() {
    let mut f = fixture();
    let expected = f
        .owner
        .verified_leaf_bindings()
        .unwrap()
        .into_iter()
        .map(|leaf| (leaf.actor_id, leaf.endpoint, leaf.device_authorize_event_id))
        .collect::<EndpointCut>();
    let old_secret = f
        .owner
        .export_secret("sidecar-repair-test", b"rotation", 32)
        .unwrap();
    let mut old_peer =
        ArkretMlsGroup::restore_test_codec_group(&f.paused.export_state_record().unwrap()).unwrap();
    let next = arkret_sdk::MlsGovernanceBindingPayload::realm(
        f.scope.realm_id().unwrap().clone(),
        Some(f.base.clone()),
        2,
        3,
        1,
    )
    .unwrap();
    let staged = stage_sidecar_repair(
        false,
        false,
        &f.state,
        &f.secure,
        &f.scope,
        &f.authority,
        &f.device,
        &expected,
        &f.accepted,
        &next,
    )
    .unwrap()
    .unwrap();
    let (info, tree) = f.owner.public_group_state_bytes().unwrap();
    let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        f.owner.group_id().as_str(),
        2,
    )
    .unwrap();
    let old_leaves = tracker.leaves().unwrap();
    tracker
        .process_public_handshake(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                staged.envelope.commit.as_str(),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(tracker.leaves().unwrap(), old_leaves);
    let accepted = fixture::accepted_mls_commit_with_binding(
        ActorId::account(f.authority.clone()),
        &staged.envelope,
        (next).clone(),
        69,
        staged.public_material.clone(),
    );
    let secret =
        crate::mls::runtime::load_device_checkpoint_secret(&f.secure, &f.authority, &f.device)
            .unwrap();
    let mut repaired =
        crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 2).unwrap();
    repaired
        .install_recovered_own_commit(&accepted, &f.base)
        .unwrap();
    let mut base = current(&f.scope, &f.genesis, &f.base, 2);
    base.current_key_access_revision = next.key_access_revision();
    let endpoints = expected
        .iter()
        .map(|(_, endpoint, _)| endpoint.clone())
        .collect::<Vec<_>>();
    for group in [&mut repaired, &mut f.paused, &mut f.remaining] {
        if group.epoch() == 2 {
            group.install_accepted_commit(&accepted, &base).unwrap();
        }
        group.install_test_leaf_bindings(endpoints.clone()).unwrap();
        assert_eq!(group.epoch(), 3);
        assert_eq!(group.verified_leaf_bindings().unwrap().len(), 3);
    }
    let next_secret = repaired
        .export_secret("sidecar-repair-test", b"rotation", 32)
        .unwrap();
    assert!(old_secret.as_slice() != next_secret.as_slice());
    assert!(
        next_secret.as_slice()
            == f.remaining
                .export_secret("sidecar-repair-test", b"rotation", 32)
                .unwrap()
                .as_slice()
    );
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        f.scope.clone(),
        arkret_wire::event_kind_str::MESSAGE_CREATE,
        3,
        (accepted.event.event_id).clone(),
        repaired.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        crate::test_support::content::material(
            &repaired,
            arkret_wire::event_kind_str::MESSAGE_CREATE,
            &(accepted.event.event_id),
        ),
    )
    .unwrap();
    let encrypted = repaired
        .encrypt_payload(header, b"same roster fresh authority cut")
        .unwrap();
    assert!(old_peer.decrypt_payload(&encrypted).is_err());
    assert_eq!(
        f.paused.decrypt_payload(&encrypted).unwrap(),
        b"same roster fresh authority cut"
    );
    assert_eq!(
        f.remaining.decrypt_payload(&encrypted).unwrap(),
        b"same roster fresh authority cut"
    );
}

#[test]
fn sidecar_repair_matching_cut_is_noop_and_missing_endpoint_does_not_self_update() {
    let f = fixture();
    let leaves = f.owner.verified_leaf_bindings().unwrap();
    let mut expected = leaves
        .iter()
        .map(|leaf| {
            (
                leaf.actor_id.clone(),
                leaf.endpoint.clone(),
                leaf.device_authorize_event_id.clone(),
            )
        })
        .collect::<EndpointCut>();
    assert!(
        stage_sidecar_repair(
            false,
            false,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &expected,
            &f.accepted,
            &f.accepted
        )
        .unwrap()
        .is_none()
    );
    let next = arkret_sdk::MlsGovernanceBindingPayload::realm(
        f.scope.realm_id().unwrap().clone(),
        Some(f.base.clone()),
        2,
        3,
        1,
    )
    .unwrap();
    expected.push((
        ActorId::account(f.authority.clone()),
        arkret_sdk::MlsEndpointIdentity::human_device(
            f.authority.principal_id.clone(),
            arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000099").unwrap(),
        ),
        Some(event(98)),
    ));
    assert_eq!(
        sidecar_repair_plan(
            false,
            &f.authority,
            &f.device,
            &leaves,
            &expected,
            &f.accepted,
            &next
        )
        .unwrap(),
        SidecarRepairPlan::Refresh
    );
    expected.push((
        ActorId::account(account("new-agent")),
        agent("new-agent", 35).endpoint_identity(),
        None,
    ));
    assert!(
        stage_sidecar_repair(
            false,
            false,
            &f.state,
            &f.secure,
            &f.scope,
            &f.authority,
            &f.device,
            &expected,
            &f.accepted,
            &next
        )
        .unwrap()
        .is_none()
    );
}
fn snapshot_unavailable() -> anyhow::Error {
    sidecar_snapshot_read::<()>(Err(anyhow::Error::new(garth::Error::Api {
        status: 503,
        error: Box::new(arkret_sdk::Problem::from_code(
            arkret_wire::ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
            "temporary cut read",
        )),
        retry_after: None,
    })))
    .unwrap_err()
}

#[tokio::test(flavor = "current_thread")]
async fn sidecar_prepare_typed_snapshot_retry_executes_real_add_against_fresh_cut() {
    let f = fixture();
    let mut owner = f.owner;
    let new_agent = agent("new-desired", 73);
    let key_package = fixture::claimed_mls_key_package(
        new_agent.key_package_record().unwrap(),
        1_760_000_000_007,
    );
    let next = binding(&f.scope, Some(f.base.clone()), 2, 3);
    let mut attempts = 0;
    let mut claims = 0;
    let mut waits = 0;
    let guard: ReconciliationGuard = std::rc::Rc::new(|| Ok(()));
    let envelope = retry_sidecar_preparation(
        &guard,
        || {
            attempts += 1;
            std::future::ready(if attempts == 1 {
                Err(snapshot_unavailable())
            } else {
                claims += 1;
                owner
                    .add_member_with_governance_binding(&key_package, &next)
                    .map(|result| result.commit)
                    .map_err(anyhow::Error::from)
            })
        },
        || {
            waits += 1;
            std::future::ready(())
        },
    )
    .await
    .unwrap();
    assert_eq!((attempts, claims, waits), (2, 1, 1));
    assert!(owner.has_pending_commit());
    assert_eq!(owner.epoch(), 2, "retry authoring is not acceptance");
    let (info, tree) = f.remaining.public_group_state_bytes().unwrap();
    let mut tracker = arkret_sdk::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        owner.group_id().as_str(),
        2,
    )
    .unwrap();
    tracker
        .process_public_handshake(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                envelope.commit.as_str(),
            )
            .unwrap(),
        )
        .unwrap();
    assert!(
        tracker
            .leaves()
            .unwrap()
            .iter()
            .any(|leaf| leaf.actor_id == ActorId::account(account("new-desired")))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn sidecar_prepare_retry_is_bounded_and_never_retries_unknown_write_outcomes() {
    let guard: ReconciliationGuard = std::rc::Rc::new(|| Ok(()));
    let mut attempts = 0;
    let mut waits = 0;
    assert!(
        retry_sidecar_preparation(
            &guard,
            || {
                attempts += 1;
                std::future::ready(Err::<(), _>(snapshot_unavailable()))
            },
            || {
                waits += 1;
                std::future::ready(())
            }
        )
        .await
        .is_err()
    );
    assert_eq!((attempts, waits), (8, 7));
    for (status, code) in [
        (
            403,
            arkret_wire::ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
        ),
        (
            503,
            arkret_sdk::error_codes::ErrorCode::TEMPORARILY_UNAVAILABLE,
        ),
    ] {
        let mut attempts = 0;
        assert!(
            retry_sidecar_preparation(
                &guard,
                || {
                    attempts += 1;
                    std::future::ready(sidecar_snapshot_read::<()>(Err(anyhow::Error::new(
                        garth::Error::Api {
                            status,
                            error: Box::new(arkret_sdk::Problem::from_code(
                                code,
                                "not a retryable snapshot read",
                            )),
                            retry_after: None,
                        },
                    ))))
                },
                || async {
                    panic!("must not retry non-snapshot refusal");
                }
            )
            .await
            .is_err()
        );
        assert_eq!(attempts, 1);
    }
    let mut f = fixture();
    let pending = f
        .owner
        .self_update_commit_with_governance_binding(&binding(&f.scope, Some(f.base), 2, 3))
        .unwrap();
    let before = f.owner.export_state_record().unwrap();
    let mut attempts = 0;
    assert!(
        retry_sidecar_preparation(
            &guard,
            || {
                attempts += 1;
                std::future::ready(Err::<(), _>(anyhow::anyhow!(
                    "response lost after potential authority acceptance"
                )))
            },
            || async {
                panic!("unknown write must replay original unit, not retry authoring");
            }
        )
        .await
        .is_err()
    );
    assert_eq!(attempts, 1);
    assert!(f.owner.has_pending_commit());
    let mut after = f.owner.export_state_record().unwrap();
    // Export refreshes only its observation timestamp. Compare every
    // identity and exact private-snapshot byte, including pending digest,
    // ratchets and Signal nonce, without treating wall time as MLS state.
    after.updated_at = before.updated_at;
    assert!(after == before);
    assert_eq!(pending.epoch, 3);
    let mut attempts = 0;
    assert!(
        retry_sidecar_preparation(
            &guard,
            || {
                attempts += 1;
                std::future::ready(Err::<(), _>(anyhow::Error::new(garth::Error::Api {
                    status: 503,
                    error: Box::new(arkret_sdk::Problem::from_code(
                        arkret_wire::ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
                        "unclassified submit outcome",
                    )),
                    retry_after: None,
                })))
            },
            || async {
                panic!("write-side 503 must not masquerade as read retry");
            }
        )
        .await
        .is_err()
    );
    assert_eq!(attempts, 1);
}

#[test]
fn device_review_separates_candidates_and_rejects_unverified_or_hidden_readers() {
    use device::{Device, audience};
    let f = fixture();
    let leaves = f.owner.verified_leaf_bindings().unwrap();
    let mut agents = Vec::new();
    let mut inventory = Vec::new();
    for leaf in &leaves {
        match &leaf.endpoint {
            arkret_sdk::MlsEndpointIdentity::HumanDevice { device_id, .. } => {
                inventory.push(Device {
                    id: device_id.clone(),
                    authorization: leaf.device_authorize_event_id.clone().unwrap(),
                })
            }
            arkret_sdk::MlsEndpointIdentity::AgentRuntime {
                verification_method,
                agent_key_authorize_event_id,
                ..
            } => agents.push(
                arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint {
                    agent_account_id: leaf.actor_id.as_account_id().unwrap().clone(),
                    admission_generation: 1,
                    endpoint: arkret_wire::EndpointId::AgentRuntime {
                        verification_method: verification_method.clone(),
                    },
                    authorization_event_ref: agent_key_authorize_event_id.clone(),
                    history_floor: 0,
                },
            ),
            _ => unreachable!(),
        }
    }
    let owner = inventory[0].clone();
    let sibling = Device {
        id: DeviceId::new("ak:device:01964137-0000-7000-8000-000000000099").unwrap(),
        authorization: event(88),
    };
    inventory.push(sibling.clone());
    assert_eq!(
        audience(&f.authority, &f.device, &inventory, &leaves, &agents).unwrap(),
        (vec![owner], vec![sibling.clone()])
    );
    assert!(audience(&f.authority, &sibling.id, &inventory, &leaves, &agents).is_err());
    assert!(audience(&f.authority, &f.device, &inventory, &leaves, &agents[1..]).is_err());
    inventory[0].authorization = event(89);
    assert!(audience(&f.authority, &f.device, &inventory, &leaves, &agents).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn device_claim_signs_one_exact_allocation_and_replays_original_after_lost_response() {
    use std::sync::Arc;

    use crate::mls::private_admission::freeze_sidecar_device_claim as freeze;
    use crate::secure_key_store::{DefaultSecureKeyStoreTestGuard, DeviceSeedScopeTestGuard};
    let f = fixture();
    let _scope = DeviceSeedScopeTestGuard::replace(Some((&f.authority, &f.device)));
    let _secure = DefaultSecureKeyStoreTestGuard::replace(Arc::new(MemorySecureKeyStore::new()));
    let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
        [44u8; 32],
        "did:web:controller.example",
        "did:web:controller.example#device",
    );
    let _guard = crate::event_signer::ActiveSignerTestGuard::replace(Some(Arc::new(signer)));
    let target = DeviceId::new("ak:device:01964137-0000-7000-8000-000000000099").unwrap();
    let allocation = arkret_sdk::SidecarDeviceAllocation {
        device_generation: 2,
        device_authorize_event_id: event(88),
        genesis_event_id: f.genesis.clone(),
        base_group_state_event_id: f.base.clone(),
        epoch: 2,
        permission_commit_id: Some(arkret_sdk::StreamCommitId::from_digest([8; 32])),
    };
    let sign = || {
        crate::mls_api_helpers::build_sidecar_device_claim(
            &f.authority,
            &f.device,
            &event(34),
            &target,
            &f.scope,
            &allocation,
        )
        .unwrap()
    };
    let body = freeze(sign()).await.unwrap();
    assert_eq!(body.target_device_ids, [target.clone()]);
    assert_eq!(body.sidecar_device_allocation.as_deref(), Some(&allocation));
    assert!(
        body.leaf_allocation.is_none()
            && body.target_agent_account_id.is_none()
            && body.target_membership_commit_id.is_none()
    );
    let verify = |input: &arkret_sdk::KeyPackagesClaimRequestBody| {
        let arkret_sdk::PeerKeyPackageRequesterAuthorization::Device {
            signature,
            verification_method,
            ..
        } = &input.requester_authorization
        else {
            panic!("expected device")
        };
        let bytes = arkret_sdk::keypackage_claim_authorization_signing_bytes(
            &input.unsigned_request(),
            &input.service_binding,
            &input.requester_authorization,
        )
        .unwrap();
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &ed25519_dalek::SigningKey::from_bytes(&[44; 32])
                .verifying_key()
                .to_bytes(),
            verification_method.as_str(),
            &bytes,
            signature,
        )
        .is_ok()
    };
    assert!(verify(&body));
    for index in 0..6 {
        let mut changed = body.clone();
        let a = changed.sidecar_device_allocation.as_mut().unwrap();
        match index {
            0 => a.device_generation += 1,
            1 => a.device_authorize_event_id = event(91),
            2 => a.genesis_event_id = event(92),
            3 => a.base_group_state_event_id = event(93),
            4 => a.epoch += 1,
            _ => a.permission_commit_id = None,
        }
        assert!(!verify(&changed));
    }
    let retry = sign();
    assert_ne!(retry.claim_request_token, body.claim_request_token);
    assert_eq!(
        serde_json::to_vec(&freeze(retry).await.unwrap()).unwrap(),
        serde_json::to_vec(&body).unwrap()
    );
}
