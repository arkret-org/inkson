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
fn participant(name: &str, join: u8) -> arkret_sdk::SidecarParticipantAuthorityAgent {
    arkret_sdk::SidecarParticipantAuthorityAgent {
        agent_account_id: account(name),
        agent_join_event_ref: event(join),
        admission_generation: 1,
    }
}
fn binding(
    scope: &ScopeRef,
    authority: &AccountId,
    desired: &[arkret_sdk::SidecarParticipantAuthorityAgent],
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
    arkret_sdk::MlsGovernanceBindingPayload::sidecar(
        sidecar_id.clone(),
        base,
        previous,
        next,
        0,
        arkret_sdk::sidecar_participant_authority_digest(
            sidecar_id,
            &arkret_sdk::RealmId::from_event_id(&event(51)),
            authority,
            &event(52),
            desired,
        )
        .unwrap(),
    )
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
}
fn fixture() -> RepairFixture {
    fixture_with_revoked_device(false)
}
fn fixture_with_revoked_device(add_revoked: bool) -> RepairFixture {
    let authority = account("controller");
    let device = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap();
    let scope = ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&event(60)),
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
    let desired = vec![participant("paused", 62), participant("remaining", 63)];
    let genesis = event(61);
    let mut owner = owner_identity
        .create_group_with_governance_binding(
            &scope,
            &binding(&scope, &authority, &desired, None, 0, 0),
        )
        .unwrap();
    owner
        .install_test_leaf_bindings(vec![endpoints[0].clone()])
        .unwrap();
    let first_binding = binding(&scope, &authority, &desired, Some(genesis.clone()), 0, 1);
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
    let second_binding = binding(
        &scope,
        &authority,
        &desired,
        Some(first_accepted.event.event_id.clone()),
        1,
        2,
    );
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
        let next = binding(&scope, &authority, &desired, Some(base.clone()), 2, 3);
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
    let mut state = crate::state::isolated_store_for_tests("sidecar-roster-repair");
    state
        .install_accepted_mls_transition(&scope, checkpoint(&owner, &scope, &secret), &base)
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
        public_tree_ref: arkret_sdk::BlobRef::new(format!("ak:blob:sha256:{}", "33".repeat(32)))
            .unwrap(),
    }
}

#[test]
fn solo_rotation_removes_every_agent_and_revoked_device_without_adding_missing_devices() {
    let f = fixture_with_revoked_device(true);
    let mode = arkret_sdk::SidecarAudienceMode::Solo;
    let realm_id = f.scope.realm_id().unwrap().clone();
    let target = arkret_sdk::SidecarParticipantAuthorityPreimage {
        domain: arkret_sdk::SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.into(),
        realm_id: realm_id.clone(),
        source_realm_id: arkret_sdk::RealmId::from_event_id(&event(51)),
        controller_account_id: f.authority.clone(),
        controller_join_event_ref: None,
        desired_agents: None,
        mode,
        solo_intent_event_ref: Some(event(88)),
    };
    let next = arkret_sdk::MlsGovernanceBindingPayload::sidecar(
        realm_id,
        Some(f.base.clone()),
        3,
        4,
        0,
        target.digest().unwrap(),
    )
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
    let next = binding(
        &f.scope,
        &f.authority,
        &[participant("remaining", 63)],
        Some(f.base.clone()),
        2,
        3,
    );
    let staged = stage_sidecar_repair(
        arkret_sdk::SidecarAudienceMode::Project,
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
    let next = binding(
        &f.scope,
        &f.authority,
        &[participant("remaining", 63)],
        Some(f.base.clone()),
        3,
        4,
    );
    assert_eq!(
        sidecar_repair_plan(
            arkret_sdk::SidecarAudienceMode::Project,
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
        arkret_sdk::SidecarAudienceMode::Project,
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
    let wrong = binding(
        &f.scope,
        &f.authority,
        &[participant("remaining", 63)],
        Some(event(90)),
        3,
        4,
    );
    assert!(
        stage_sidecar_repair(
            arkret_sdk::SidecarAudienceMode::Project,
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
    let wrong_scope = binding(
        &scope,
        &f.authority,
        &[participant("remaining", 63)],
        Some(f.base.clone()),
        3,
        4,
    );
    assert!(
        stage_sidecar_repair(
            arkret_sdk::SidecarAudienceMode::Project,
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
            arkret_sdk::SidecarAudienceMode::Project,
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
    let next = binding(
        &f.scope,
        &f.authority,
        &[participant("paused", 65), participant("remaining", 63)],
        Some(f.base.clone()),
        2,
        3,
    );
    let staged = stage_sidecar_repair(
        arkret_sdk::SidecarAudienceMode::Project,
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
    let base = current(&f.scope, &f.genesis, &f.base, 2);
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
            arkret_sdk::SidecarAudienceMode::Project,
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
    expected.push((
        ActorId::account(account("new-agent")),
        agent("new-agent", 35).endpoint_identity(),
        None,
    ));
    let next = binding(
        &f.scope,
        &f.authority,
        &[
            participant("paused", 62),
            participant("remaining", 63),
            participant("new-agent", 66),
        ],
        Some(f.base.clone()),
        2,
        3,
    );
    assert!(
        stage_sidecar_repair(
            arkret_sdk::SidecarAudienceMode::Project,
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
            arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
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
    let next = binding(
        &f.scope,
        &f.authority,
        &[
            participant("paused", 62),
            participant("remaining", 63),
            participant("new-desired", 74),
        ],
        Some(f.base.clone()),
        2,
        3,
    );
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
            arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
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
        .self_update_commit_with_governance_binding(&binding(
            &f.scope,
            &f.authority,
            &[participant("paused", 75), participant("remaining", 63)],
            Some(f.base),
            2,
            3,
        ))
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
                        arkret_sdk::error_codes::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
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
