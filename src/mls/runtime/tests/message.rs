//! Tests for welcome application, application-payload encrypt / decrypt, and
//! retained content roots, original AAD and private-checkpoint independence.

use serde_json::json;

use crate::mls::runtime::*;
use crate::secure_key_store::{MemorySecureKeyStore, SecureKeyStore, SecureKeyStoreError};
use crate::state::isolated_store_for_tests as temp_state_store;
use crate::test_support as fixture;

// The legacy test call shape prepares genuine epoch material locally; native
// qualification and durable server backup acceptance have separate live tests.
#[allow(clippy::too_many_arguments)]
fn encrypt_values_with_device_snapshot_for_effective_scope(
    state: &mut crate::state::LocalStateStore,
    secure: &dyn SecureKeyStore,
    realm: &str,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    mime: &str,
    values: &[Vec<u8>],
    kind: &str,
    reference: arkret_sdk::EventId,

    sidecar: Option<&arkret_sdk::RealmId>,
) -> Result<(Vec<arkret_sdk::DidCoreId>, Vec<serde_json::Value>), MlsRuntimeError> {
    let scope = fixture::content::scope(realm, sidecar);
    let materials = values
        .iter()
        .map(|_| {
            fixture::content::checkpoint_material(
                state, secure, account, device, &scope, kind, &reference,
            )
        })
        .collect::<Vec<_>>();
    crate::mls::runtime::encrypt_values_with_device_snapshot_for_effective_scope(
        state, secure, realm, account, device, mime, values, kind, reference, sidecar, &materials,
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_message_with_device_snapshot(
    state: &mut crate::state::LocalStateStore,
    secure: &dyn SecureKeyStore,
    realm: &str,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    mime: &str,
    kind: &str,
    reference: arkret_sdk::EventId,
    bytes: &[u8],
    metadata_mime: Option<&str>,
    metadata: Option<&[u8]>,
    sender: Option<&str>,

    sidecar: Option<&arkret_sdk::RealmId>,
) -> Result<crate::mls::runtime::DeviceSnapshotEncryption, MlsRuntimeError> {
    let scope = fixture::content::scope(realm, sidecar);
    let material = fixture::content::checkpoint_material(
        state, secure, account, device, &scope, kind, &reference,
    );
    let metadata_material = metadata.map(|_| {
        fixture::content::checkpoint_material(
            state, secure, account, device, &scope, kind, &reference,
        )
    });
    crate::mls::runtime::encrypt_message_with_device_snapshot(
        state,
        secure,
        realm,
        account,
        device,
        mime,
        kind,
        reference,
        bytes,
        metadata_mime,
        metadata,
        sender,
        sidecar,
        material,
        metadata_material,
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn accepted_mls_base_current(
    effective_scope: &arkret_sdk::ScopeRef,
    genesis_event_ref: arkret_sdk::EventId,
    current_event_ref: arkret_sdk::EventId,
    epoch: u64,
) -> arkret_wire::MlsGroupValue {
    arkret_wire::MlsGroupValue {
        effective_scope: effective_scope.clone(),
        genesis_event_ref,
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_mls_commit_event_ref: current_event_ref,
        epoch,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: arkret_sdk::BlobRef::from_sha256([0x33; 32]),
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn accepted_mls_group_cannot_replace_missing_realm_authority() {
    use arkret_wire::{CurrentSelector, CurrentState};

    let mut state = temp_state_store("mls-missing-realm-baseline");
    let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    seed_accepted_rfc9420_binding(&mut state, realm);
    validate_realm_projection(&state, realm).unwrap();
    let complete = state.realm_current_view_entries(realm).unwrap();
    for missing in [
        CurrentSelector::RealmGenesis,
        CurrentSelector::RealmProfile,
        CurrentSelector::RealmSettings,
    ] {
        let mut rows = complete.clone();
        rows.retain(|CurrentState::Value { selector, .. }| selector != &missing);
        assert_eq!(rows.len() + 1, complete.len());
        let view = crate::current_projection::RealmCurrentView::new(realm, rows, true).unwrap();
        state.install_current_product_view(view).unwrap();
        assert!(
            matches!(
                validate_realm_projection(&state, realm),
                Err(MlsRuntimeError::Identity(_))
            ),
            "missing {missing:?}"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn coverage_commit_pins_durable_revision_when_product_view_lags() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("coverage-durable-binding");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let authority = fixture::authority(actor);
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001");
    let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    super::seed_human_creator_authorization(actor, device.as_str());
    ensure_creator_mls_checkpoint_for_effective_scope(
        &mut state, &secure, realm, &authority, &device,
    )
    .unwrap();
    fixture::install_accepted_mls_group(&mut state, &scope);
    let mut durable = state.current_mls_group_for_scope(&scope).unwrap();
    let before = state.mls_checkpoint_for_scope(&scope).unwrap();
    state
        .record_mls_group_state_ref_for_scope(
            &scope,
            &before.group_id,
            before.epoch,
            durable.current_mls_commit_event_ref.clone(),
        )
        .unwrap();
    durable.current_key_access_revision = 7;
    let before = state.mls_checkpoint_for_scope(&scope).unwrap();
    assert_eq!(
        state
            .current_mls_group_for_scope(&scope)
            .unwrap()
            .current_key_access_revision,
        0
    );
    let binding = crate::mls::governance_proof::binding_for_current_transition(&durable).unwrap();
    let staged =
        force_epoch_rotation_commit_with_binding(&state, &secure, &binding, &authority, &device)
            .unwrap();
    let operation = crate::mls::group_events::mls_commit_event_with_binding(
        &state, &authority, &staged, &binding,
    )
    .unwrap();
    assert_eq!(
        operation.payload()["governance_binding"],
        serde_json::to_value(&binding).unwrap()
    );
    assert_eq!(
        operation.payload()["governance_binding"]["key_access_revision"],
        json!("7")
    );
    assert_eq!(state.mls_checkpoint_for_scope(&scope), Some(before));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn independent_commit_restoration_uses_only_its_own_accepted_epoch() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("independent-own-commit-floor");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001");
    let authority = fixture::authority(actor);
    let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    let independent = "ak:realm:AZSmUwZFkNevUaVm0adiKDKw0OuAQqfAX6DFwhnIqF9I";
    let realm_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    let independent_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: independent.parse().unwrap(),
    };
    super::seed_human_creator_authorization(actor, device.as_str());
    ensure_creator_mls_checkpoint_for_effective_scope(
        &mut state,
        &secure,
        independent,
        &authority,
        &device,
    )
    .unwrap();
    fixture::install_accepted_mls_group_at_epoch(&mut state, &realm_scope, 7, 0);
    seed_complete_rfc9420_projection(&mut state, independent, actor);
    let before = state.mls_checkpoint_for_scope(&independent_scope).unwrap();
    assert!(matches!(
        force_epoch_rotation_commit_for_effective_scope(
            &state,
            &secure,
            independent,
            &authority,
            &device,
        ),
        Err(MlsRuntimeError::Commit(_))
    ));
    let independent_base = state
        .current_mls_group_for_scope(&independent_scope)
        .unwrap()
        .current_mls_commit_event_ref;
    state
        .record_mls_group_state_ref_for_scope(
            &independent_scope,
            &before.group_id,
            before.epoch,
            independent_base,
        )
        .unwrap();
    let before = state.mls_checkpoint_for_scope(&independent_scope).unwrap();
    let staged = force_epoch_rotation_commit_for_effective_scope(
        &state,
        &secure,
        independent,
        &authority,
        &device,
    )
    .expect("the Realm's epoch-zero private state must not inherit the Realm's epoch-seven floor");
    assert_eq!(staged.staged_checkpoint.epoch, 0);
    assert_eq!(
        state.mls_checkpoint_for_scope(&independent_scope),
        Some(before.clone())
    );
    let state_ref = state
        .current_mls_group_for_scope(&independent_scope)
        .unwrap()
        .current_mls_commit_event_ref;
    let plaintext = arkret_sdk::canonical::canonical_json_bytes(&arkret_sdk::ContentBlock::text(
        "independent Realm",
    ))
    .unwrap();
    let (_, values) = encrypt_values_with_device_snapshot_for_effective_scope(
        &mut state,
        &secure,
        independent,
        &authority,
        &device,
        "application/vnd.arkret.message+json",
        std::slice::from_ref(&plaintext),
        arkret_sdk::EventKind::MessageCreate.as_str(),
        state_ref.clone(),
        None,
    )
    .unwrap();
    assert_eq!(values.len(), 1);
    encrypt_message_with_device_snapshot(
        &mut state,
        &secure,
        independent,
        &authority,
        &device,
        "application/vnd.arkret.message+json",
        arkret_sdk::EventKind::MessageCreate.as_str(),
        state_ref,
        &plaintext,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let before = state.mls_checkpoint_for_scope(&independent_scope).unwrap();
    fixture::install_accepted_mls_group_at_epoch(&mut state, &independent_scope, 2, 0);
    assert!(
        matches!(
            force_epoch_rotation_commit_for_effective_scope(
                &state,
                &secure,
                independent,
                &authority,
                &device
            ),
            Err(MlsRuntimeError::CheckpointRestore(_))
        ),
        "the same private state is stale under its own accepted Realm epoch"
    );
    assert_eq!(
        state.mls_checkpoint_for_scope(&independent_scope),
        Some(before)
    );
}

#[cfg(not(target_arch = "wasm32"))]
fn seed_complete_rfc9420_projection(
    state: &mut crate::state::LocalStateStore,
    realm: &str,
    actor: &str,
) {
    let actor_id = arkret_sdk::ActorId::account(fixture::authority(actor));
    fixture::install_complete_joined_members(state, realm, vec![actor_id]);
    seed_accepted_rfc9420_binding(state, realm);
}

/// The scope's accepted MLS Genesis, delivered the only way a client may learn
/// it: the Station's typed `mls_group` current result.
#[cfg(not(target_arch = "wasm32"))]
fn seed_accepted_rfc9420_binding(state: &mut crate::state::LocalStateStore, realm: &str) {
    fixture::install_accepted_mls_group(
        state,
        &arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm.to_owned()).unwrap(),
        },
    );
}

#[cfg(not(target_arch = "wasm32"))]
fn test_message_header(
    group: &arkret_sdk::ArkretMlsGroup,
    realm: &str,
) -> arkret_sdk::EventContentPreEncryptionHeader {
    arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm.to_owned()).unwrap(),
        },
        arkret_wire::event_kind_str::MESSAGE_CREATE,
        group.epoch(),
        (arkret_sdk::EventId::new(
            "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM".to_owned(),
        )
        .unwrap())
        .clone(),
        group.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        crate::test_support::content::material(
            group,
            arkret_wire::event_kind_str::MESSAGE_CREATE,
            &(arkret_sdk::EventId::new(
                "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM".to_owned(),
            )
            .unwrap()),
        ),
    )
    .unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn creator_realm_state_snapshot_bootstrap_makes_space_encryptable() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("creator-bootstrap");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

    super::seed_human_creator_authorization(actor, device);
    fixture::install_complete_joined_members(
        &mut state,
        realm,
        vec![arkret_sdk::ActorId::account(fixture::authority(actor))],
    );
    seed_accepted_rfc9420_binding(&mut state, realm);
    let summary = ensure_creator_mls_checkpoint(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
    )
    .unwrap();

    let summary = summary.expect("missing creator snapshot should be created");
    assert_eq!(summary.realm_id, realm);
    assert_eq!(summary.epoch, 0);
    assert!(state.mls_checkpoint_for(realm).is_some());
    super::seed_current_group_state_ref(&mut state, realm);
    // Ordinary application messages ride epoch 0; no commit event or
    // post-commit snapshot is returned.
    let (_, encrypted_values) = encrypt_values_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "application/vnd.arkret.test+json",
        &[br#""private""#.to_vec()],
    )
    .unwrap();
    assert_eq!(encrypted_values.len(), 1);
    assert_eq!(state.mls_checkpoint_for(realm).unwrap().epoch, 0);
    let (_, encrypted_values_again) = encrypt_values_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "application/vnd.arkret.test+json",
        &[br#""private-again""#.to_vec()],
    )
    .unwrap();
    assert_eq!(encrypted_values_again.len(), 1);
    assert_eq!(state.mls_checkpoint_for(realm).unwrap().epoch, 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn complete_membership_hint_does_not_alias_same_principal_at_another_station() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("station-scoped-roster-hint");
    let secure = MemorySecureKeyStore::new();
    let principal = "did:web:alice.example";
    let authority = fixture::authority(principal);
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001");
    let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    super::seed_human_creator_authorization(principal, device.as_str());
    seed_complete_rfc9420_projection(&mut state, realm, principal);
    ensure_creator_mls_checkpoint(&mut state, &secure, realm, &authority, &device).unwrap();
    super::seed_current_group_state_ref(&mut state, realm);
    assert_eq!(
        realm_mls_roster_matches_complete_membership_hint(
            &state, &secure, realm, &authority, &device,
        ),
        Some(true)
    );

    let foreign = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        authority.principal_id.clone(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    ));
    fixture::install_complete_joined_members(&mut state, realm, vec![foreign.clone()]);
    assert_eq!(
        realm_mls_roster_matches_complete_membership_hint(
            &state, &secure, realm, &authority, &device,
        ),
        Some(false)
    );
    assert!(matches!(
        encrypt_values_with_device_snapshot(
            &mut state,
            &secure,
            realm,
            &authority,
            &device,
            "application/vnd.arkret.test+json",
            &[b"must not send".to_vec()],
        ),
        Err(MlsRuntimeError::EncryptionTransitionPending)
    ));

    fixture::install_complete_joined_members(
        &mut state,
        realm,
        vec![arkret_sdk::ActorId::account(authority.clone()), foreign],
    );
    assert_eq!(
        state
            .complete_joined_member_hint_for_realm(realm)
            .unwrap()
            .unwrap()
            .len(),
        2
    );
    assert!(
        serde_json::from_value::<arkret_wire::CurrentSelector>(json!({
            "kind": "member_state", "actor_id": principal,
        }))
        .is_err()
    );
}

/// Sidecar exchange binding transport (`zh/models/sidecar.md` §7.2.1): the
/// optional `encrypted_metadata` plaintext is encrypted as a SECOND
/// content slot at the same accepted epoch, with its own fresh salt and the
/// same frozen outer Event; content AEAD does not advance an MLS ratchet.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn message_encrypt_carries_metadata_plaintext_on_the_same_epoch() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("metadata-same-epoch");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let realm = "ak:realm:AekaXR7egHsJjC7lxnkHz8popOxRV27nKlKY8RDyuOBa";

    super::seed_human_creator_authorization(actor, device);
    seed_complete_rfc9420_projection(&mut state, realm, actor);
    ensure_creator_mls_checkpoint(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
    )
    .unwrap()
    .expect("creator snapshot");
    super::seed_current_group_state_ref(&mut state, realm);

    let effective_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    let snapshot = state.mls_checkpoint_for_scope(&effective_scope).unwrap();
    let group_state_ref = state
        .mls_group_state_ref_for_scope(&effective_scope, &snapshot.group_id, snapshot.epoch)
        .unwrap();
    let metadata = br#"{"fields":{"x_jira_status":"ready"}}"#.as_slice();
    let encrypted = encrypt_message_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "application/vnd.arkret.message+json",
        arkret_wire::event_kind_str::MESSAGE_CREATE,
        group_state_ref,
        br#"{"kind":"ak.content.text","body":"routed"}"#,
        Some(arkret_sdk::MESSAGE_METADATA_MLS_CONTENT_TYPE),
        Some(metadata),
        None,
        None,
    )
    .unwrap();
    assert!(
        super::super::message::validate_message_plaintext(
            &state,
            realm,
            encrypted.metadata.as_ref().unwrap(),
            br#"{"sidecar_exchange_binding":{}}"#,
        )
        .is_none()
    );
    assert!(
        super::super::message::validate_message_plaintext(
            &state,
            realm,
            encrypted.metadata.as_ref().unwrap(),
            br#"{"fields":{"jira_status":"ready"}}"#,
        )
        .is_none()
    );
    for (payload, plaintext) in [
        (
            &encrypted.content,
            br#"{"kind":"ak.content.text","body":"routed"}"#.as_slice(),
        ),
        (encrypted.metadata.as_ref().unwrap(), metadata),
    ] {
        let echoed = decrypt_application_payload_for_effective_scope_internal(
            &state,
            &secure,
            realm,
            &fixture::authority(actor),
            &fixture::device_id(device),
            payload,
            None,
        )
        .expect("authored content remains readable without decrypting the own-leaf echo");
        assert_eq!(echoed, plaintext);
    }
    let metadata_payload = encrypted.metadata.expect("metadata ciphertext");
    assert_eq!(
        encrypted.content.content_type,
        arkret_sdk::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE
    );
    assert_eq!(
        metadata_payload.content_type,
        arkret_sdk::MESSAGE_METADATA_MLS_CONTENT_TYPE
    );
    assert_eq!(metadata_payload.epoch, encrypted.content.epoch);
    assert_ne!(
        metadata_payload.payload_digest,
        encrypted.content.payload_digest
    );
    // Both application messages advanced the §5.6 observed counter.
    assert_eq!(
        state
            .mls_checkpoint_for(realm)
            .unwrap()
            .app_messages_observed,
        2
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn replacement_sender_domain_blocks_before_counter_advance() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("replacement-sender-fence");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let realm = "ak:realm:Ae1aXR7egHsJjC7lxnkHz8popOxRV27nKlKY8RDyuOBb";

    super::seed_human_creator_authorization(actor, device);
    seed_complete_rfc9420_projection(&mut state, realm, actor);
    ensure_creator_mls_checkpoint(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
    )
    .unwrap()
    .expect("creator snapshot");
    let effective_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    super::seed_current_group_state_ref(&mut state, realm);
    let before = state.mls_checkpoint_for_scope(&effective_scope).unwrap();
    let group_state_ref = arkret_sdk::EventId::new(
        "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM".to_owned(),
    )
    .unwrap();
    let error = encrypt_message_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "application/vnd.arkret.message+json",
        arkret_wire::event_kind_str::MESSAGE_CREATE,
        group_state_ref,
        br#"{"kind":"ak.content.text","body":"blocked"}"#,
        None,
        None,
        Some("ak:did_core:key:z6Mkreplacement"),
        None,
    )
    .err()
    .expect("a replacement sender domain must pause encryption");
    assert!(matches!(
        error,
        MlsRuntimeError::EncryptionTransitionPending
    ));
    assert_eq!(
        state.mls_checkpoint_for_scope(&effective_scope),
        Some(before)
    );
}

/// client-sync.md §8.1: once a complete roster hint exposes a mismatch with
/// the local MLS group, sending pauses conservatively until admission
/// converges. This is the exact regression that produced an epoch-0 message
/// after the add-member commit had already advanced the Realm to epoch 1.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn encrypted_write_blocks_complete_roster_ahead_of_local_group() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("send-pause-membership-ahead");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let realm = "ak:realm:AcysOZi_v0RXNBYf47wJaNxuBSTq_WGE_xQtBPfwAWoj";

    super::seed_human_creator_authorization(actor, device);
    ensure_creator_mls_checkpoint(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
    )
    .unwrap()
    .expect("creator snapshot");
    super::seed_current_group_state_ref(&mut state, realm);
    fixture::install_complete_joined_members(
        &mut state,
        realm,
        vec![
            arkret_sdk::ActorId::account(fixture::authority(actor)),
            arkret_sdk::ActorId::account(fixture::authority("did:web:bob.example")),
        ],
    );

    let error = encrypt_values_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "application/vnd.arkret.test+json",
        &[br#""must-not-send-on-epoch-zero""#.to_vec()],
    )
    .unwrap_err();

    assert!(matches!(
        error,
        MlsRuntimeError::EncryptionTransitionPending
    ));
    assert_eq!(state.mls_checkpoint_for(realm).unwrap().epoch, 0);
}

/// An accepted MLS group is the content-scheme authority. A legacy projection
/// field must not be required once that current state is installed.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn encrypted_write_uses_accepted_mls_group_without_legacy_scheme_projection() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("send-pause-policy-pending");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let realm = "ak:realm:AS5FqwC40o7__sjiREHUnzw9YDYeOTIYVGSZyZasRuaN";

    super::seed_human_creator_authorization(actor, device);
    ensure_creator_mls_checkpoint(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
    )
    .unwrap()
    .expect("creator snapshot");
    super::seed_current_group_state_ref(&mut state, realm);
    fixture::install_complete_joined_members(
        &mut state,
        realm,
        vec![arkret_sdk::ActorId::account(fixture::authority(actor))],
    );

    let (_, encrypted_values) = encrypt_values_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "application/vnd.arkret.test+json",
        &[br#""must-wait-for-policy""#.to_vec()],
    )
    .expect("accepted MLS current permits encrypted content without a legacy scheme field");

    assert_eq!(encrypted_values.len(), 1);
    assert_eq!(
        serde_json::from_value::<arkret_sdk::EncryptedPayload>(encrypted_values[0].clone())
            .unwrap()
            .scheme,
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead
    );
    assert_eq!(state.mls_checkpoint_for(realm).unwrap().epoch, 0);
}

// ── Retained content and independent MLS checkpoints ──

/// Build a two-member group: alice (in-memory sender) + bob, whose
/// post-Welcome group state is persisted into `state` under `realm` the
/// same way `apply_welcome_messages_with_device_snapshot` would.
/// Returns alice's live group for minting application messages.
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn two_member_group_with_bob_snapshot(
    state: &mut crate::state::LocalStateStore,
    secure: &MemorySecureKeyStore,
    realm: &str,
    bob_actor: &str,
    bob_device: &str,
) -> (
    arkret_sdk::ArkretMlsGroup,
    Vec<arkret_sdk::MlsEndpointIdentity>,
) {
    let alice_actor = crate::test_support::account_actor("did:web:alice.example");
    let bob_actor_id = crate::test_support::account_actor(bob_actor);
    let alice = arkret_sdk::ArkretMlsIdentity::new_test_human_device(
        alice_actor.clone(),
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap(),
    )
    .unwrap();
    let bob = arkret_sdk::ArkretMlsIdentity::new_test_human_device(
        bob_actor_id.clone(),
        arkret_sdk::DeviceId::new(bob_device.to_owned()).unwrap(),
    )
    .unwrap();
    let bob_key_package = crate::test_support::claimed_mls_key_package(
        bob.key_package_record().unwrap(),
        1_760_000_000_011,
    );
    let alice_endpoint = alice.endpoint_identity();
    let bob_endpoint = bob.endpoint_identity();
    let endpoints = vec![alice_endpoint, bob_endpoint];
    let effective_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm.to_owned()).unwrap(),
    };
    let mut alice_group = alice.create_group(&effective_scope).unwrap();
    let base_event_ref =
        arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x51; 32]);
    let transition_binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        effective_scope.clone(),
        Some(base_event_ref.clone()),
        0,
        1,
        0,
    )
    .unwrap();
    let add = alice_group
        .add_member_with_governance_binding(&bob_key_package, &transition_binding)
        .unwrap();
    let accepted_commit = crate::test_support::accepted_mls_commit(
        &effective_scope,
        alice_actor,
        &add.commit,
        base_event_ref.clone(),
        0x52,
        alice_group
            .pending_public_group_state_bytes(&add.commit, &transition_binding)
            .unwrap(),
    );
    let delivery = crate::test_support::accepted_mls_welcome(
        &add.welcome,
        bob_actor_id,
        &accepted_commit,
        1_760_000_000_012,
    );
    let base_current = accepted_mls_base_current(
        &effective_scope,
        base_event_ref.clone(),
        base_event_ref.clone(),
        0,
    );
    // Recovery must merge the exact staged own Commit after serialization,
    // without a moving current result or a new Add/KeyPackage claim.
    let staged = alice_group.export_state_record().unwrap();
    let mut recovered = arkret_sdk::ArkretMlsGroup::restore_test_codec_group(&staged).unwrap();
    let wrong_base = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x53; 32]);
    assert!(
        recovered
            .install_recovered_own_commit(&accepted_commit, &wrong_base)
            .is_err()
    );
    assert_eq!(recovered.epoch(), 0);
    assert_eq!(
        recovered
            .install_recovered_own_commit(&accepted_commit, &base_event_ref)
            .unwrap(),
        1
    );
    assert!(
        recovered
            .install_recovered_own_commit(&accepted_commit, &base_event_ref)
            .is_err()
    );
    alice_group
        .install_accepted_commit(&accepted_commit, &base_current)
        .unwrap();
    let mut bob_group = arkret_sdk::ArkretMlsGroup::join_from_verified_welcome_delivery(
        bob,
        &delivery,
        &accepted_commit,
    )
    .unwrap();
    bob_group
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();

    alice_group
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();
    let context = test_message_header(&alice_group, realm)
        .material
        .content_context
        .root_context;
    crate::test_support::content::retain_root(
        secure,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &bob_group,
        &context,
    );
    let secret = load_or_create_account_mls_secret(secure, &fixture::authority(bob_actor)).unwrap();
    state.test_checkpoint_secret = secret.clone();
    let post_state = bob_group.export_state_record().unwrap();
    let serialized = serde_json::to_vec(&post_state).unwrap();
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).unwrap();
    let envelope = garth::mls::checkpoint::encrypt_state(
        realm,
        &post_state.group_id,
        post_state.epoch,
        &serialized,
        &secret,
        &salt,
    )
    .unwrap();
    state
        .save_mls_checkpoint(realm.to_owned(), envelope)
        .unwrap();
    (alice_group, endpoints)
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn replaced_device_incarnation_still_needs_its_welcome_at_the_installed_epoch() {
    let secure = std::sync::Arc::new(MemorySecureKeyStore::new());
    let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(secure.clone());
    let mut state = temp_state_store("replacement-welcome-same-epoch");
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-0000000000b2");
    let account = fixture::authority(bob_actor);
    let actor = arkret_sdk::ActorId::account(account.clone());
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    let (mut alice, endpoints) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, device.as_str());
    alice.install_test_leaf_bindings(endpoints.clone()).unwrap();
    let secret = load_device_checkpoint_secret(secure.as_ref(), &account, &device).unwrap();
    let mut old = crate::mls::persistence::restore_envelope(
        &state.mls_checkpoint_for_scope(&scope).unwrap(),
        &secret,
        0,
    )
    .unwrap();
    let replacement =
        arkret_sdk::ArkretMlsIdentity::new_test_human_device(actor.clone(), device.clone())
            .unwrap();
    let package = fixture::claimed_mls_key_package(
        replacement.key_package_record().unwrap(),
        1_760_000_000_020,
    );
    let base = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x60; 32]);
    let binding =
        arkret_sdk::MlsGovernanceBindingPayload::new(scope.clone(), Some(base.clone()), 1, 2, 0)
            .unwrap();
    let artifacts = alice
        .replace_member_endpoint(&package, &actor, Some(&binding))
        .unwrap();
    let accepted = fixture::accepted_mls_commit_with_binding(
        alice.identity().actor_id.clone(),
        &artifacts.commit,
        (binding).clone(),
        0x61,
        alice
            .pending_public_group_state_bytes(&artifacts.commit, &binding)
            .unwrap(),
    );
    let current = accepted_mls_base_current(&scope, base.clone(), base, 1);
    alice.install_accepted_commit(&accepted, &current).unwrap();
    old.install_accepted_commit(&accepted, &current).unwrap();
    alice.install_test_leaf_bindings(endpoints.clone()).unwrap();
    old.install_test_leaf_bindings(endpoints.clone()).unwrap();
    assert_eq!(old.epoch(), 2);
    assert!(!old.is_active());
    let seal = |group: &arkret_sdk::ArkretMlsGroup| {
        let record = group.export_state_record().unwrap();
        garth::mls::checkpoint::encrypt_state(
            realm,
            &record.group_id,
            record.epoch,
            &serde_json::to_vec(&record).unwrap(),
            &secret,
            &[0x62; 16],
        )
        .unwrap()
    };
    state
        .install_accepted_mls_transition(&scope, seal(&old), &accepted.event.event_id)
        .unwrap()
        .wait()
        .await
        .unwrap();
    let delivery =
        fixture::accepted_mls_welcome(&artifacts.welcome, actor, &accepted, 1_760_000_000_021);
    state
        .ingest_recipient_deliveries(&[
            arkret_models_kernel::device_messages::RecipientDelivery::MlsWelcome {
                mls_welcome: delivery.clone(),
            },
        ])
        .unwrap();
    assert!(
        has_pending_mls_welcome_for_endpoint(&state, &account, &device),
        "the accepted replacement Commit evicted the old leaf; its epoch is not a joined checkpoint",
    );
    let mut joined = arkret_sdk::ArkretMlsGroup::join_from_verified_welcome_delivery(
        replacement,
        &delivery,
        &accepted,
    )
    .unwrap();
    joined.install_test_leaf_bindings(endpoints).unwrap();
    let payload = alice
        .encrypt_payload(
            test_message_header(&alice, realm),
            b"new incarnation content",
        )
        .unwrap();
    assert!(old.decrypt_payload(&payload).is_err());
    assert_eq!(
        joined.decrypt_payload(&payload).unwrap(),
        b"new incarnation content"
    );
    state
        .install_accepted_mls_transition(&scope, seal(&alice), &accepted.event.event_id)
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(
        has_pending_mls_welcome_for_endpoint(&state, &account, &device),
        "another endpoint's active checkpoint does not join this recipient's leaf",
    );
    state
        .install_accepted_mls_transition(&scope, seal(&joined), &accepted.event.event_id)
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(
        has_pending_mls_welcome_for_endpoint(&state, &account, &device),
        "even the recipient's checkpoint alone lacks the original Welcome receipt",
    );
    let method = arkret_sdk::DidUrl::new("did:web:bob.example#device").unwrap();
    let unsigned = arkret_sdk::RecipientMlsDurableReceipt {
        claim_id: delivery.keypackage_claim_ref.clone(),

        domain: arkret_sdk::NonEmptyString::new(
            arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1,
        )
        .unwrap(),
        claim_request_token: arkret_sdk::Base64UrlString::new("Y2xhaW0tcmVxdWVzdC1pZC0x").unwrap(),
        keypackage_ref: arkret_sdk::NonEmptyString::new(package.keypackage_ref.to_string())
            .unwrap(),
        recipient_actor_id: arkret_sdk::ActorId::account(account.clone()),
        recipient_endpoint: arkret_sdk::EndpointId::Device {
            device_id: device.clone(),
        },
        authorization_event_id: "ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape"
            .parse()
            .unwrap(),
        recipient_id: account.station_id.clone(),
        effective_scope: delivery.effective_scope.clone(),
        mls_epoch: joined.epoch(),
        welcome_ref: delivery.welcome_id.clone(),
        welcome_digest: delivery.durable_receipt_digest().unwrap(),
        durable_at: accepted.commit.committed_at,
        signature: arkret_sdk::KeyOperationSignature {
            kid: arkret_sdk::NonEmptyString::new(method.as_str()).unwrap(),
            signature_algorithm: None,
            signature: arkret_sdk::Base64UrlString::new("A".repeat(86)).unwrap(),
        },
    };
    let recipient = joined.identity();
    let receipt = recipient
        .sign_recipient_mls_durable_receipt(unsigned)
        .unwrap();
    let consume = recipient
        .signed_key_packages_consume_request(delivery.keypackage_claim_ref.clone(), receipt)
        .unwrap();
    state
        .install_accepted_mls_welcome(
            &scope,
            seal(&joined),
            &accepted.event.event_id,
            &consume,
            !package.last_resort,
        )
        .unwrap()
        .wait()
        .await
        .unwrap();
    let before = state.mls_checkpoint_for_scope(&scope).unwrap();
    assert!(!has_pending_mls_welcome_for_endpoint(
        &state, &account, &device
    ));
    assert_eq!(state.mls_checkpoint_for_scope(&scope).unwrap(), before);
    assert_eq!(
        joined.decrypt_payload(&payload).unwrap(),
        b"new incarnation content",
        "retained epoch content opens repeatedly without consuming a message key"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn committed_sender_credential_reconstructs_original_epoch_content_aad() {
    let mut state = temp_state_store("committed-content-aad");
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000b2";
    let (mut alice, _) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    let mut unsigned = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        arkret_sdk::EventKind::MessageCreate.as_str(), alice.scope().clone(),
        fixture::account_actor("did:web:alice.example"),
        json!({"strand_id":"ak:strand:ALH536fxXVv9EDZIoWa7sN1gzbTVJQ02x6AugHURwkvE",
            "track_name":"discussion", "content":{"kind":"ak.content.text","body":"verified private content","format":"plain"}}),
    ).build_unsigned().unwrap();
    let mut header = test_message_header(&alice, realm);
    header.material.outer_event =
        arkret_models_crypto::EventContentMaterial::outer_event_for(&unsigned).unwrap();
    let encrypted = alice
        .encrypt_payload(header.clone(), b"verified private content")
        .unwrap();
    let envelope = arkret_sdk::mls::encrypted_envelope_from_payload(&encrypted).unwrap();
    unsigned.payload.remove("content");
    unsigned.payload.insert(
        "encrypted_content".to_owned(),
        serde_json::to_value(&envelope).unwrap(),
    );
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_sdk::Did::new("did:web:alice.example").unwrap(),
        arkret_sdk::DidUrl::new(
            "did:web:alice.example#ak:device:01904100-0000-7000-8000-0000000000a1",
        )
        .unwrap(),
    );
    let event = arkret_test_kit::signed_event::sign_verifiable_event(
        unsigned,
        &signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable();
    let sender = crate::identity::committed_sender::verified_chat_sender_domain_for_realm(
        realm,
        &serde_json::to_value(&event).unwrap(),
        None,
        None,
    )
    .unwrap();
    let rebuilt = envelope
        .reconstruct_pre_encryption_header(
            arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
            header.effective_scope.clone(),
            event.kind.as_str(),
            std::str::from_utf8(&sender).unwrap(),
            None,
            arkret_models_crypto::EventContentMaterial::from_original(
                &event,
                &envelope,
                header.material.content_context.root_context.clone(),
                alice.original_content_endpoint(&event).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        rebuilt.canonical_bytes().unwrap(),
        header.canonical_bytes().unwrap()
    );
    let payload =
        arkret_sdk::mls::encrypted_envelope_to_payload_with_verified_header(&envelope, rebuilt)
            .unwrap();
    let snapshot = state.mls_checkpoint_for(realm).unwrap();
    let secret = load_device_checkpoint_secret(
        &secure,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
    )
    .unwrap();
    let mut bob = crate::mls::persistence::restore_envelope(&snapshot, &secret, 0).unwrap();
    assert_eq!(
        bob.decrypt_payload(&payload).unwrap(),
        b"verified private content"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn historical_author_view_survives_epoch_rotation() {
    let mut state = temp_state_store("historical-author-view");
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000c2";
    let (mut alice_group, mut leaf_endpoints) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    let epoch_one_snapshot = state.mls_checkpoint_for(realm).unwrap();
    let epoch_one_ref =
        arkret_sdk::EventId::new("ak:event:AR9d8WoyQJCOjt6n46diPUzg9zsrG9OZ9TAgE1rz6tJa").unwrap();
    state
        .record_mls_group_state_ref_for_effective_scope(
            realm,
            &epoch_one_snapshot.group_id,
            epoch_one_snapshot.epoch,
            epoch_one_ref.clone(),
        )
        .unwrap();
    let original_view = verified_author_group_view(
        &state,
        &secure,
        realm,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &epoch_one_snapshot.group_id,
        epoch_one_snapshot.epoch,
        epoch_one_ref.as_str(),
    )
    .expect("current epoch author view");

    let secret = load_device_checkpoint_secret(
        &secure,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
    )
    .unwrap();
    let mut bob_group =
        crate::mls::persistence::restore_envelope(&epoch_one_snapshot, &secret, 0).unwrap();
    let effective_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm.to_owned()).unwrap(),
    };
    let charlie = arkret_sdk::ArkretMlsIdentity::new_test_human_device(
        crate::test_support::account_actor("did:web:charlie.example"),
        arkret_sdk::DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000c3".to_owned())
            .unwrap(),
    )
    .unwrap();
    let charlie_endpoint = charlie.endpoint_identity();
    let charlie_key_package = crate::test_support::claimed_mls_key_package(
        charlie.key_package_record().unwrap(),
        1_760_000_000_013,
    );
    let transition_binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        effective_scope.clone(),
        Some(epoch_one_ref.clone()),
        epoch_one_snapshot.epoch,
        epoch_one_snapshot.epoch.checked_add(1).unwrap(),
        0,
    )
    .unwrap();
    let add = alice_group
        .add_member_with_governance_binding(&charlie_key_package, &transition_binding)
        .unwrap();
    let accepted_commit = crate::test_support::accepted_mls_commit(
        &effective_scope,
        crate::test_support::account_actor("did:web:alice.example"),
        &add.commit,
        epoch_one_ref.clone(),
        0x53,
        alice_group
            .pending_public_group_state_bytes(&add.commit, &transition_binding)
            .unwrap(),
    );
    let base_current = accepted_mls_base_current(
        &effective_scope,
        arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x51; 32]),
        epoch_one_ref.clone(),
        epoch_one_snapshot.epoch,
    );
    alice_group
        .install_accepted_commit(&accepted_commit, &base_current)
        .unwrap();
    bob_group
        .install_accepted_commit(&accepted_commit, &base_current)
        .unwrap();
    leaf_endpoints.push(charlie_endpoint);
    alice_group
        .install_test_leaf_bindings(leaf_endpoints.clone())
        .unwrap();
    bob_group
        .install_test_leaf_bindings(leaf_endpoints)
        .unwrap();
    let post_state = bob_group.export_state_record().unwrap();
    let serialized = serde_json::to_vec(&post_state).unwrap();
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).unwrap();
    let epoch_two_snapshot = garth::mls::checkpoint::encrypt_state(
        realm,
        &post_state.group_id,
        post_state.epoch,
        &serialized,
        &secret,
        &salt,
    )
    .unwrap();
    let epoch_two_ref =
        arkret_sdk::EventId::new("ak:event:AWhyWU9v6_Jf6dcpqJcl22lGSxmg31pmhZOT0-xJVYVj").unwrap();
    state
        .record_mls_group_state_ref_for_effective_scope(
            realm,
            &epoch_two_snapshot.group_id,
            epoch_two_snapshot.epoch,
            epoch_two_ref,
        )
        .unwrap();
    state
        .save_mls_checkpoint(realm, epoch_two_snapshot)
        .unwrap();

    let historical_view = verified_author_group_view(
        &state,
        &secure,
        realm,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &epoch_one_snapshot.group_id,
        epoch_one_snapshot.epoch,
        epoch_one_ref.as_str(),
    )
    .expect("historical epoch author view");
    assert_eq!(historical_view, original_view);
    assert!(
        verified_author_group_view(
            &state,
            &secure,
            realm,
            &fixture::authority(bob_actor),
            &fixture::device_id(bob_device),
            &epoch_one_snapshot.group_id,
            epoch_one_snapshot.epoch,
            "ak:event:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ",
        )
        .is_none(),
        "non-winning historical ref must fail closed"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn sidecar_author_leaf_view_preserves_exact_scope_and_historical_epoch() {
    let mut state = temp_state_store("sidecar-author-leaf-view");
    let secure = MemorySecureKeyStore::new();
    let authority = fixture::authority("did:web:alice.example");
    let actor = arkret_sdk::ActorId::account(authority.clone());
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-0000000000a1");
    let realm =
        arkret_sdk::RealmId::new("ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN").unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [0x61; 32],
        )),
    };
    let identity =
        arkret_sdk::ArkretMlsIdentity::new_test_human_device(actor.clone(), device.clone())
            .unwrap();
    let endpoint = identity.endpoint_identity();
    let mut group = identity.create_group(&scope).unwrap();
    group
        .install_local_creator_binding(
            actor.clone(),
            Some(arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [0x65; 32],
            )),
        )
        .unwrap();
    let secret = load_or_create_account_mls_secret(&secure, &authority).unwrap();
    state.test_checkpoint_secret = secret.clone();
    let checkpoint = |group: &arkret_sdk::ArkretMlsGroup| {
        let record = group.export_state_record().unwrap();
        garth::mls::checkpoint::encrypt_state(
            realm.as_str(),
            &record.group_id,
            record.epoch,
            &serde_json::to_vec(&record).unwrap(),
            &secret,
            &[0x62; 16],
        )
        .unwrap()
    };
    let genesis = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x63; 32]);
    state
        .install_accepted_mls_transition(&scope, checkpoint(&group), &genesis)
        .unwrap();
    let group_id = group.group_id().to_string();
    let view_at = |state: &crate::state::LocalStateStore,
                   scope: &arkret_sdk::ScopeRef,
                   epoch: u64,
                   event_ref: &str| {
        verified_author_group_view_for_scope(
            state, &secure, &authority, &device, scope, &group_id, epoch, event_ref,
        )
    };
    let before = view_at(&state, &scope, 0, genesis.as_str()).unwrap();
    assert_eq!(before.active_leaves.len(), 1);
    assert!(matches!(
        &before.active_leaves[0].credential,
        arkret_sdk::mls::AuthorLeafCredential::Basic { identity }
            if arkret_sdk::decode_mls_basic_credential_identity(identity).unwrap() == actor
    ));
    assert!(view_at(&state, &scope, 1, genesis.as_str()).is_none());
    assert!(
        view_at(
            &state,
            &scope,
            0,
            "ak:event:AbQHDTvS4ZELwYOPkH_Rdpweaio8GKWhHTHvvDJIAgzZ"
        )
        .is_none()
    );
    assert!(
        view_at(
            &state,
            &arkret_sdk::ScopeRef::Realm {
                realm_id: realm.clone()
            },
            0,
            genesis.as_str(),
        )
        .is_none()
    );

    let arkret_sdk::ScopeRef::Realm {
        realm_id: sidecar_id,
        ..
    } = &scope
    else {
        unreachable!();
    };
    // This local RFC restoration fixture does not certify Station admission.
    let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(
        sidecar_id.clone(),
        Some(genesis.clone()),
        0,
        1,
        0,
    )
    .unwrap();
    let update = group
        .self_update_commit_with_governance_binding(&binding)
        .unwrap();
    let accepted = fixture::accepted_mls_commit_with_binding(
        actor,
        &update,
        (binding).clone(),
        0x64,
        group
            .pending_public_group_state_bytes(&update, &binding)
            .unwrap(),
    );
    let base = accepted_mls_base_current(&scope, genesis.clone(), genesis.clone(), 0);
    group.install_accepted_commit(&accepted, &base).unwrap();
    group.install_test_leaf_bindings(vec![endpoint]).unwrap();
    state
        .install_accepted_mls_transition(&scope, checkpoint(&group), &accepted.event.event_id)
        .unwrap();
    let durable_before_read = state.mls_checkpoint_for_scope(&scope).unwrap();
    assert!(view_at(&state, &scope, 1, accepted.event.event_id.as_str()).is_some());
    assert_eq!(view_at(&state, &scope, 0, genesis.as_str()), Some(before));
    assert!(view_at(&state, &scope, 0, accepted.event.event_id.as_str()).is_none());
    assert_eq!(
        state.mls_checkpoint_for_scope(&scope),
        Some(durable_before_read)
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn retained_content_reopens_after_restart_without_private_group_state() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("receiver.json");
    let mut state = crate::state::LocalStateStore::with_path(&path);
    state.promote_accepted_context_for_test(&"did:web:bob.example".parse().unwrap());
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AZaaHAEvC1DejakImwHCcJHb0F1pgE-Jd-3_9BGirbuW";
    let account = fixture::authority("did:web:bob.example");
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-0000000000b2");
    let (mut alice, _) = two_member_group_with_bob_snapshot(
        &mut state,
        &secure,
        realm,
        "did:web:bob.example",
        device.as_str(),
    );
    let checkpoint = state.mls_checkpoint_for(realm).unwrap();
    let first = alice
        .encrypt_payload(
            test_message_header(&alice, realm),
            b"first retained original",
        )
        .unwrap();
    let second = alice
        .encrypt_payload(
            test_message_header(&alice, realm),
            b"second retained original",
        )
        .unwrap();
    let scope = alice.scope().clone();
    let open = |state: &crate::state::LocalStateStore, payload: &arkret_sdk::EncryptedPayload| {
        decrypt_application_payload_for_scope_from_verified_sender(
            state,
            &secure,
            realm,
            &account,
            &device,
            payload,
            &scope,
            payload.pre_encryption_header.sender_domain.as_bytes(),
        )
    };
    assert_eq!(
        open(&state, &first).as_deref(),
        Some(b"first retained original".as_slice())
    );
    assert_eq!(state.mls_checkpoint_for(realm).unwrap(), checkpoint);
    let mut cold = crate::state::LocalStateStore::with_path(&path);
    cold.promote_accepted_context_for_test(&"did:web:bob.example".parse().unwrap());
    cold.drop_mls_checkpoint_for_test(realm);
    assert!(cold.mls_checkpoint_for(realm).is_none());
    assert_eq!(
        open(&cold, &first).as_deref(),
        Some(b"first retained original".as_slice())
    );
    assert_eq!(
        open(&cold, &second).as_deref(),
        Some(b"second retained original".as_slice())
    );
    assert!(cold.mls_checkpoint_for(realm).is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn sidecar_content_root_never_borrows_or_advances_the_realm_checkpoint() {
    let mut state = temp_state_store("sidecar-content-root");
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:Ab-u0alSwVcrUhqmeFQmMzuYs83_IrjXlRSBnpm-B-JL";
    let account = fixture::authority("did:web:bob.example");
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-0000000000b5");
    let (..) = two_member_group_with_bob_snapshot(
        &mut state,
        &secure,
        realm,
        "did:web:bob.example",
        device.as_str(),
    );
    let realm_checkpoint = state.mls_checkpoint_for(realm).unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: "ak:realm:AZSmUwZFkNevUaVm0adiKDKw0OuAQqfAX6DFwhnIqF9I"
            .parse()
            .unwrap(),
    };
    let identity = arkret_sdk::ArkretMlsIdentity::new_test_human_device(
        arkret_sdk::ActorId::account(account.clone()),
        device.clone(),
    )
    .unwrap();
    let mut group = identity.create_group(&scope).unwrap();
    let reference = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x67; 32]);
    let material = crate::test_support::content::material(&group, "ak.message.create", &reference);
    crate::test_support::content::retain_root(
        &secure,
        &account,
        &device,
        &group,
        &material.content_context.root_context,
    );
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        "ak.message.create",
        group.epoch(),
        reference,
        group.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        material,
    )
    .unwrap();
    let payload = group.encrypt_payload(header, b"sidecar original").unwrap();
    let open = |scope: &arkret_sdk::ScopeRef| {
        decrypt_application_payload_for_scope_from_verified_sender(
            &state,
            &secure,
            scope.effective_scope_key().unwrap(),
            &account,
            &device,
            &payload,
            scope,
            payload.pre_encryption_header.sender_domain.as_bytes(),
        )
    };
    assert!(
        open(&arkret_sdk::ScopeRef::Realm {
            realm_id: realm.parse().unwrap()
        })
        .is_none()
    );
    assert_eq!(
        open(&scope).as_deref(),
        Some(b"sidecar original".as_slice())
    );
    assert!(
        open(&arkret_sdk::ScopeRef::Realm {
            realm_id: realm.parse().unwrap()
        })
        .is_none()
    );
    assert!(state.mls_checkpoint_for_scope(&scope).is_none());
    assert_eq!(state.mls_checkpoint_for(realm).unwrap(), realm_checkpoint);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn out_of_order_retained_content_survives_restart() {
    // Epoch content roots allow arbitrary original order without skipped message keys.
    let path = std::env::temp_dir().join(format!(
        "inkson-test-skipped-keys-{}.json",
        crate::operation::uuid_v7()
    ));
    let mut state = crate::state::LocalStateStore::with_path(path.clone());
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000c2";

    let (mut alice_group, _) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    let m1_header = test_message_header(&alice_group, realm);
    let m1 = alice_group.encrypt_payload(m1_header, br#""one""#).unwrap();
    let m2_header = test_message_header(&alice_group, realm);
    let _m2 = alice_group.encrypt_payload(m2_header, br#""two""#).unwrap();
    let m3_header = test_message_header(&alice_group, realm);
    let m3 = alice_group
        .encrypt_payload(m3_header, br#""three""#)
        .unwrap();

    // Read the later original first; content AEAD has no receive-ratchet window.
    let plain3 = decrypt_application_payload_for_effective_scope_internal(
        &state,
        &secure,
        realm,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &m3,
        None,
    )
    .expect("bob decrypts m3 ahead of m1/m2");
    assert_eq!(plain3, br#""three""#);

    // Restart with an empty presentation cache, then open the earlier original.
    let restarted = crate::state::LocalStateStore::with_path(path.clone());
    let plain1 = decrypt_application_payload_for_effective_scope_internal(
        &restarted,
        &secure,
        realm,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &m1,
        None,
    )
    .expect("retained root decrypts the earlier original after restart");
    assert_eq!(plain1, br#""one""#);
    let _ = std::fs::remove_file(path);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn own_author_original_reopens_without_presentation_cache_or_state_regression() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    // Own-author originals also reopen using their retained content root.
    let mut state = temp_state_store("own-ciphertext-soft-fail");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-0000000000d1";
    let realm = "ak:realm:AbTY4xkfqhJ_gKIwE_mty8Xoat_WVCf7dqfoHV5C3ziC";

    super::seed_human_creator_authorization(actor, device);
    seed_complete_rfc9420_projection(&mut state, realm, actor);
    ensure_creator_mls_checkpoint(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
    )
    .unwrap();
    super::seed_current_group_state_ref(&mut state, realm);
    let (_, encrypted_values) = encrypt_values_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "application/json",
        &[br#""mine""#.to_vec()],
    )
    .unwrap();
    let payload: arkret_sdk::EncryptedPayload =
        serde_json::from_value(encrypted_values[0].clone()).unwrap();
    let after_send = state.mls_checkpoint_for(realm).unwrap();

    let decrypted = decrypt_application_payload_for_effective_scope_internal(
        &state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        &payload,
        None,
    );
    assert_eq!(decrypted.as_deref(), Some(br#""mine""#.as_slice()));
    let mut uncached = temp_state_store("own-ciphertext-no-cache");
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    uncached
        .save_mls_checkpoint_for_scope(&scope, after_send.clone())
        .unwrap();
    assert_eq!(
        decrypt_application_payload_for_effective_scope_internal(
            &uncached,
            &secure,
            realm,
            &fixture::authority(actor),
            &fixture::device_id(device),
            &payload,
            None,
        )
        .as_deref(),
        Some(br#""mine""#.as_slice())
    );
    assert_eq!(
        uncached.mls_checkpoint_for(realm).unwrap().ciphertext_hex,
        after_send.ciphertext_hex
    );
    assert_eq!(
        state.mls_checkpoint_for(realm).unwrap().ciphertext_hex,
        after_send.ciphertext_hex
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn plaintext_cache_outlives_group_state() {
    // The optional local presentation cache remains independent of active group state.
    let mut state = temp_state_store("plaintext-cache-outlives");
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AWLjsk0JkbLdfBfaY2GoxT61q1Ttw6HFu7sU-XGFywHc";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000e2";

    let (mut alice_group, _) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    let header = test_message_header(&alice_group, realm);
    let m1 = alice_group.encrypt_payload(header, br#""cached""#).unwrap();
    let first = decrypt_application_payload_for_effective_scope_internal(
        &state,
        &secure,
        realm,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &m1,
        None,
    )
    .expect("first decrypt");
    assert_eq!(first, br#""cached""#);

    state.drop_mls_checkpoint_for_test(realm);
    assert!(state.mls_checkpoint_for(realm).is_none());
    let cached = decrypt_application_payload_for_effective_scope_internal(
        &state,
        &secure,
        realm,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &m1,
        None,
    )
    .expect("cache hit requires no group state");
    assert_eq!(cached, br#""cached""#);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn encrypted_write_without_current_mls_group_is_fail_closed() {
    let mut state = temp_state_store("missing-group");
    let store = MemorySecureKeyStore::new();
    let error = encrypt_values_with_device_snapshot(
        &mut state,
        &store,
        "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        &fixture::authority("did:web:alice.example"),
        &fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001"),
        "text/plain",
        &[b"secret".to_vec()],
    )
    .unwrap_err();
    assert!(matches!(error, MlsRuntimeError::MissingWelcome));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn encrypted_write_with_snapshot_requires_existing_device_secret() {
    let mut state = temp_state_store("missing-secret");
    state.test_checkpoint_secret = "other-device-secret".into();
    let store = MemorySecureKeyStore::new();
    let envelope = garth::mls::checkpoint::encrypt_state(
        "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        "group-for-missing-secret-test",
        1,
        b"not-a-real-group-state",
        "other-device-secret",
        b"deterministic-salt",
    )
    .unwrap();
    state
        .save_mls_checkpoint(
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            envelope,
        )
        .unwrap();
    super::seed_current_group_state_ref(
        &mut state,
        "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
    );

    let error = encrypt_values_with_device_snapshot(
        &mut state,
        &store,
        "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        &fixture::authority("did:web:alice.example"),
        &fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001"),
        "text/plain",
        &[b"secret".to_vec()],
    )
    .unwrap_err();

    assert!(matches!(
        error,
        MlsRuntimeError::DeviceSecret(SecureKeyStoreError::NotFound)
    ));
    assert!(store.list_secret_keys(None).unwrap().is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn encrypted_write_uses_device_key_snapshot_when_ready() {
    use arkret_sdk::{ArkretMlsIdentity, DeviceId};

    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let realm = "ak:realm:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy";
    let store = MemorySecureKeyStore::new();
    let secret = load_or_create_account_mls_secret(&store, &fixture::authority(actor)).unwrap();
    let identity = ArkretMlsIdentity::new_test_human_device(
        crate::test_support::account_actor(actor),
        DeviceId::new(device.to_owned()).unwrap(),
    )
    .unwrap();
    let effective_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    let mut group = identity.create_group(&effective_scope).unwrap();
    group
        .install_local_creator_binding(
            arkret_sdk::ActorId::account(fixture::authority(actor)),
            Some(
                arkret_sdk::EventId::new("ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1")
                    .unwrap(),
            ),
        )
        .unwrap();
    let record = group.export_state_record().unwrap();
    let bytes = serde_json::to_vec(&record).unwrap();
    let envelope = garth::mls::checkpoint::encrypt_state(
        realm,
        &record.group_id,
        record.epoch,
        &bytes,
        &secret,
        b"deterministic-salt",
    )
    .unwrap();
    let mut state = temp_state_store("ready-encrypt");
    state.test_checkpoint_secret = secret;
    state.save_mls_checkpoint(realm, envelope).unwrap();
    super::seed_current_group_state_ref(&mut state, realm);
    seed_complete_rfc9420_projection(&mut state, realm, actor);

    let (member_ids, encrypted_values) = encrypt_values_with_device_snapshot(
        &mut state,
        &store,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        "text/plain",
        &[b"secret".to_vec()],
    )
    .unwrap();

    assert_eq!(member_ids.len(), 1);
    assert_eq!(encrypted_values.len(), 1);
    assert!(encrypted_values[0].get("ciphertext").is_some());
    assert!(state.mls_checkpoint_for(realm).is_some());
}

// ── accepted MLS binding (`ak.component.mls.epoch.v1`) ─────────────────

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn frozen_message_real_mls_retry_and_durable_reopen_preserve_sender_state() {
    let mut state = temp_state_store("frozen-message-real-mls-retry");
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000b2";
    let (mut alice, endpoints) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    // The accepted add/Welcome fixture installs Bob's complete binding map.
    // Install the same exact active endpoints on Alice for this isolated
    // cryptographic composition; this does not claim production device admission.
    alice.install_test_leaf_bindings(endpoints).unwrap();
    assert_eq!(alice.verified_leaf_bindings().unwrap().len(), 2);
    let before_encryption = alice.export_state_record().unwrap().serialized_state;
    let strand_id = arkret_sdk::StrandId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [0x31; 32],
    ));
    let mut unsigned = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        arkret_sdk::EventKind::MessageCreate.as_str(),
        alice.scope().clone(),
        fixture::account_actor("did:web:alice.example"),
        json!({"strand_id":strand_id,"track_name":"discussion", "content":
            {"kind":"ak.content.text","body":"once encrypted retry","format":"plain"}}),
    )
    .build_unsigned()
    .unwrap();
    let mut header = test_message_header(&alice, realm);
    header.material.outer_event =
        arkret_models_crypto::EventContentMaterial::outer_event_for(&unsigned).unwrap();
    let encrypted = alice
        .encrypt_payload(header.clone(), b"once encrypted retry")
        .unwrap();
    let after_encryption = alice.export_state_record().unwrap().serialized_state;
    let rfc_state_digest = |snapshot: &[u8]| {
        let mut value: serde_json::Value = serde_json::from_slice(snapshot).unwrap();
        value.as_object_mut().unwrap().remove("content_roots");
        arkret_sdk::canonical::canonical_sha256(&value).unwrap()
    };
    assert_eq!(
        rfc_state_digest(&before_encryption),
        rfc_state_digest(&after_encryption),
        "epoch-root content AEAD does not advance RFC PrivateMessage state"
    );
    unsigned.payload.remove("content");
    unsigned.payload.insert(
        "encrypted_content".to_owned(),
        serde_json::to_value(encrypted.to_envelope().unwrap()).unwrap(),
    );
    let authored = arkret_sdk::AuthoredEvent::finalize_with_digest_suite(
        unsigned,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap();
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_sdk::Did::new("did:web:alice.example").unwrap(),
        arkret_sdk::DidUrl::new(
            "did:web:alice.example#ak:device:01904100-0000-7000-8000-0000000000a1",
        )
        .unwrap(),
    );
    let frozen = garth::MessageAuthoringSession::from_authored_event(authored)
        .unwrap()
        .sign(&signer, arkret_sdk::signatures::SignEventOptions::new())
        .unwrap();
    let exact_bytes = frozen.canonical_submission_bytes().to_vec();
    let saved = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(saved.path(), serde_json::to_vec(&frozen).unwrap()).unwrap();
    drop(frozen);
    let reopened: garth::FrozenMessageSubmission =
        serde_json::from_slice(&std::fs::read(saved.path()).unwrap()).unwrap();
    assert_eq!(reopened.canonical_submission_bytes(), exact_bytes);
    assert_eq!(
        alice.export_state_record().unwrap().serialized_state,
        after_encryption
    );
    let frozen_event = reopened.request().submission.event.clone();
    assert_eq!(
        arkret_models_crypto::EventContentMaterial::outer_event_for(&frozen_event).unwrap(),
        header.material.outer_event,
        "retry preserves the complete originally authenticated Event"
    );

    let mut attempts = 0;
    let result =
        crate::event_submit::retry_frozen_message(reopened.into_queued_submission(), |queued| {
            attempts += 1;
            assert_eq!(
                arkret_sdk::canonical::canonical_json_bytes(&queued.request).unwrap(),
                exact_bytes
            );
            assert_eq!(
                alice.export_state_record().unwrap().serialized_state,
                after_encryption
            );
            let result = if attempts == 1 {
                Err(garth::MessageAuthoringFailure::SubmissionOutcomeUnknown {
                    detail: "transport response lost after sending frozen ciphertext".to_owned(),
                })
            } else {
                Ok(crate::models::EventSubmissionProgress::queued(
                    queued.event_id.to_string(),
                ))
            };
            std::future::ready(result)
        })
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(result.status, garth::SendQueueStatus::Queued);
    assert!(result.commit.is_none());
    assert_eq!(
        alice.export_state_record().unwrap().serialized_state,
        after_encryption
    );
    let delivered: arkret_sdk::EncryptedEnvelope =
        serde_json::from_value(frozen_event.payload["encrypted_content"].clone()).unwrap();
    let payload =
        arkret_sdk::mls::encrypted_envelope_to_payload_with_verified_header(&delivered, header)
            .unwrap();
    let secret = load_device_checkpoint_secret(
        &secure,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
    )
    .unwrap();
    let mut bob = crate::mls::persistence::restore_envelope(
        &state.mls_checkpoint_for(realm).unwrap(),
        &secret,
        0,
    )
    .unwrap();
    assert_eq!(
        bob.decrypt_payload(&payload).unwrap(),
        b"once encrypted retry"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn accepted_metadata_survives_later_messages_without_opening_its_view() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("receiver.json");
    let mut state = crate::state::LocalStateStore::with_path(&path);
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000b2";
    state.promote_accepted_context_for_test(&bob_actor.parse().unwrap());
    let (mut alice, _) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm.parse().unwrap(),
    };
    let group_ref = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [61; 32]);
    let snapshot = state.mls_checkpoint_for_scope(&scope).unwrap();
    state
        .record_mls_group_state_ref_for_scope(
            &scope,
            &snapshot.group_id,
            snapshot.epoch,
            group_ref.clone(),
        )
        .unwrap();
    fixture::install_accepted_mls_group_at_epoch(&mut state, &scope, snapshot.epoch, 0);
    let plaintext = json!({"title":"Community deliverables"});
    let space = arkret_sdk::SpaceId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [62; 32],
    ));
    let space_cid = arkret_sdk::StreamCommitId::from_digest([61; 32]);
    let mut unsigned = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        "ak.space.update",
        scope.clone(),
        fixture::account_actor("did:web:alice.example"),
        json!({"space_id":space,"expected_commit_id":space_cid,"patch":{"metadata":{"$op":"set","value":plaintext}}}),
    )
    .build_unsigned()
    .unwrap();
    let mut material =
        crate::test_support::content::material(&alice, "ak.space.update", &group_ref);
    material.outer_event =
        arkret_models_crypto::EventContentMaterial::outer_event_for(&unsigned).unwrap();
    crate::test_support::content::retain_root(
        &secure,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
        &alice,
        &material.content_context.root_context,
    );
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        "ak.space.update",
        alice.epoch(),
        (group_ref).clone(),
        alice.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        material,
    )
    .unwrap();
    let encrypted = alice
        .encrypt_payload(header, &serde_json::to_vec(&plaintext).unwrap())
        .unwrap();
    let envelope = arkret_sdk::mls::encrypted_envelope_from_payload(&encrypted).unwrap();
    unsigned.payload = serde_json::from_value(json!({"space_id":space,
        "expected_commit_id":space_cid,
        "patch":{"encrypted_metadata":{"$op":"set","value":envelope}}}))
    .unwrap();
    let account = fixture::authority(bob_actor);
    let device = fixture::device_id(bob_device);
    crate::identity::metadata::retain_accepted_encrypted_original_for_test(
        &state, &unsigned, &account, &device, &secure,
    );
    assert!(
        state
            .mls_decrypted_plaintext_for(realm, encrypted.payload_digest.as_str())
            .is_none()
    );
    let signer = arkret_test_kit::keys::seeded_signer(
        "did:web:alice.example".parse().unwrap(),
        arkret_sdk::DidUrl::new(
            "did:web:alice.example#ak:device:01904100-0000-7000-8000-0000000000a1",
        )
        .unwrap(),
    );
    let event = arkret_test_kit::signed_event::sign_verifiable_event(
        unsigned,
        &signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable();
    let native_public = arkret_test_kit::keys::development_verifying_key(
        "did:web:alice.example#ak:device:01904100-0000-7000-8000-0000000000a1",
    );
    assert_ne!(
        alice
            .original_content_endpoint(&event)
            .unwrap()
            .signature_key_base64url,
        arkret_sdk::base64url_encode(native_public.as_bytes()),
        "the MLS leaf key is independent of the native Event key"
    );
    let native_key = arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: native_public.as_bytes().to_vec(),
    };
    // Native key selection is exercised by the real bound HTTP tests in Garth.
    // This local fixture composes that source contract with independent leaf/R.
    let verify_native = |original: &arkret_sdk::Event| {
        arkret_sdk::signatures::verify_event_producer_proof(
            original,
            &native_key,
            arkret_sdk::DigestSuite::Sha256,
        )
    };
    assert!(verify_native(&event).is_ok());
    crate::identity::metadata::retain_accepted_encrypted_original_for_test(
        &state, &event, &account, &device, &secure,
    );
    assert!(
        state
            .mls_decrypted_plaintext_for(realm, encrypted.payload_digest.as_str())
            .is_some()
    );
    let sender = alice.local_content_sender_domain().unwrap();
    assert!(state.load().raw_operations.is_empty());
    let opened =
        crate::state::projection::try_local_mls_decrypt_from_verified_original_with_secure_store(
            &state,
            realm,
            &account,
            &device,
            &serde_json::to_value(&envelope).unwrap(),
            &event,
            sender.as_bytes(),
            &secure,
        )
        .expect("the original read path does not search a bounded raw tail");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&opened).unwrap(),
        plaintext
    );
    let mut rebound = event.clone();
    rebound.created_at += jiff::SignedDuration::from_secs(1);
    rebound.producer_proof = None;
    let rebound = arkret_test_kit::signed_event::sign_verifiable_event(
        rebound,
        &signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable();
    let rebound_payload = encrypted_payload_from_verified_original(
        &state,
        &secure,
        &account,
        &device,
        &rebound,
        &envelope,
        sender.as_bytes(),
    )
    .unwrap();
    assert_eq!(rebound_payload.payload_digest, encrypted.payload_digest);
    assert!(
        decrypt_application_payload_for_scope_from_verified_sender(
            &state,
            &secure,
            realm,
            &account,
            &device,
            &rebound_payload,
            &scope,
            sender.as_bytes()
        )
        .is_none(),
        "a cached envelope cannot bypass the original E in AEAD authentication"
    );
    let mut unrelated = event.clone();
    unrelated.producer_proof = None;
    unrelated.payload = serde_json::from_value(json!({"space_id":space,
        "patch":{"metadata":{"$op":"set","value":plaintext}}}))
    .unwrap();
    let unrelated = arkret_test_kit::signed_event::sign_verifiable_event(
        unrelated,
        &signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable();
    assert!(
        encrypted_payload_from_verified_original(
            &state,
            &secure,
            &account,
            &device,
            &unrelated,
            &envelope,
            sender.as_bytes()
        )
        .is_none(),
        "the signed original must contain the exact content slot"
    );
    let mut forged = event.clone();
    let wrong_signer = arkret_test_kit::keys::seeded_signer_for_seed(
        [99; 32],
        "did:web:alice.example".parse().unwrap(),
        arkret_sdk::DidUrl::new(
            "did:web:alice.example#ak:device:01904100-0000-7000-8000-0000000000a1",
        )
        .unwrap(),
    );
    forged.producer_proof = None;
    let forged = arkret_test_kit::signed_event::sign_verifiable_event(
        forged,
        &wrong_signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable();
    assert!(
        verify_native(&forged).is_err(),
        "the accepted source must reject a wrong Event signature before metadata consumption"
    );
    for _ in 0..20 {
        let message = alice
            .encrypt_payload(test_message_header(&alice, realm), b"later discussion")
            .unwrap();
        assert_eq!(
            decrypt_application_payload_for_effective_scope_internal(
                &state, &secure, realm, &account, &device, &message, None,
            )
            .unwrap(),
            b"later discussion"
        );
    }
    state.flush().unwrap();
    assert!(
        state
            .persist_e2ee_plaintext_cache_with_secure_store(&secure)
            .unwrap()
    );
    let mut cold = crate::state::LocalStateStore::with_path(path);
    cold.promote_accepted_context_for_test(&bob_actor.parse().unwrap());
    cold.hydrate_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    assert!(cold.load().raw_operations.is_empty());
    assert_eq!(
        crate::identity::metadata::open_metadata_with_secure_store(
            &cold,
            realm,
            space.as_str(),
            &envelope,
            &account,
            &device,
            &secure,
        ),
        Some(plaintext)
    );
    assert_eq!(cold.encrypted_originals_for(realm).len(), 1);
    assert!(verify_native(&rebound).is_ok());
    crate::identity::metadata::retain_accepted_encrypted_original_for_test(
        &cold, &rebound, &account, &device, &secure,
    );
    assert!(
        cold.mls_decrypted_plaintext_for(realm, encrypted.payload_digest.as_str())
            .is_some()
    );
    use crate::identity::metadata::{MetadataUnavailable, read_metadata_with_secure_store};
    assert!(
        matches!(
            read_metadata_with_secure_store(
                &cold,
                realm,
                space.as_str(),
                &envelope,
                &account,
                &device,
                &secure
            ),
            Err(MetadataUnavailable::Pending)
        ),
        "ambiguous original evidence must preserve a syncing row"
    );
    let unknown = arkret_sdk::SpaceId::from_event_id(&rebound.event_id);
    assert!(matches!(
        read_metadata_with_secure_store(
            &cold,
            realm,
            unknown.as_str(),
            &envelope,
            &account,
            &device,
            &secure
        ),
        Err(MetadataUnavailable::MissingOriginal)
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn rsvp_original_survives_a_cold_empty_tail_and_rejects_header_rebinding() {
    // This composes a separately verified Native signature with local MLS/root
    // fixtures. It is not Native admission or a full all-devices-lost recovery.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("receiver.json");
    let mut state = crate::state::LocalStateStore::with_path(&path);
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let account = fixture::authority("did:web:bob.example");
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-0000000000b2");
    let account_context = fixture::AccountFixture::new("did:web:bob.example")
        .station(account.station_id.as_str())
        .build();
    state.switch_active_account(&account_context).unwrap();
    let (mut alice, _) = two_member_group_with_bob_snapshot(
        &mut state,
        &secure,
        realm,
        "did:web:bob.example",
        device.as_str(),
    );
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm.parse().unwrap(),
    };
    let reference =
        |byte| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [byte; 32]);
    let group_ref = reference(91);
    let snapshot = state.mls_checkpoint_for_scope(&scope).unwrap();
    state
        .record_mls_group_state_ref_for_scope(
            &scope,
            &snapshot.group_id,
            snapshot.epoch,
            group_ref.clone(),
        )
        .unwrap();
    fixture::install_accepted_mls_group_at_epoch(&mut state, &scope, snapshot.epoch, 0);
    let strand = arkret_sdk::StrandId::from_event_id(&reference(92));
    let plaintext = json!({"status":"accepted"});
    let mut unsigned = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        "ak.rsvp.set", scope.clone(), fixture::account_actor("did:web:alice.example"),
        json!({"event_strand_id":strand,"occurrence":null,"entry":{"schedule_basis_event_ids":[reference(93)],"response":plaintext}}),
    ).build_unsigned().unwrap();
    let mut material = fixture::content::material(&alice, "ak.rsvp.set", &group_ref);
    material.outer_event =
        arkret_models_crypto::EventContentMaterial::outer_event_for(&unsigned).unwrap();
    fixture::content::retain_root(
        &secure,
        &account,
        &device,
        &alice,
        &material.content_context.root_context,
    );
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        arkret_models_collaboration::objects::productivity::RSVP_RESPONSE_CONTENT_TYPE,
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        "ak.rsvp.set",
        alice.epoch(),
        group_ref,
        alice.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        material,
    )
    .unwrap();
    let encrypted = alice
        .encrypt_payload(
            header,
            &arkret_sdk::canonical::canonical_json_bytes(&plaintext).unwrap(),
        )
        .unwrap();
    let envelope = arkret_sdk::mls::encrypted_envelope_from_payload(&encrypted).unwrap();
    unsigned.payload = serde_json::from_value(json!({"event_strand_id":strand,"occurrence":null,
        "entry":{"schedule_basis_event_ids":[reference(93)],"encrypted_response":envelope}}))
    .unwrap();
    let signer = arkret_test_kit::keys::seeded_signer(
        "did:web:alice.example".parse().unwrap(),
        arkret_sdk::DidUrl::new(
            "did:web:alice.example#ak:device:01904100-0000-7000-8000-0000000000a1",
        )
        .unwrap(),
    );
    let event = arkret_test_kit::signed_event::sign_verifiable_event(
        unsigned,
        &signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable();
    let native_public = arkret_test_kit::keys::development_verifying_key(
        "did:web:alice.example#ak:device:01904100-0000-7000-8000-0000000000a1",
    );
    let native_key = arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: native_public.as_bytes().to_vec(),
    };
    let verify_native = |original: &arkret_sdk::Event| {
        arkret_sdk::signatures::verify_event_producer_proof(
            original,
            &native_key,
            arkret_sdk::DigestSuite::Sha256,
        )
    };
    assert!(verify_native(&event).is_ok());
    assert_ne!(
        alice
            .original_content_endpoint(&event)
            .unwrap()
            .signature_key_base64url,
        arkret_sdk::base64url_encode(native_public.as_bytes())
    );
    crate::identity::metadata::retain_accepted_encrypted_original_for_test(
        &state, &event, &account, &device, &secure,
    );
    assert_eq!(
        state.encrypted_original(realm, &event.event_id),
        Some(event.clone())
    );
    let current_strand = arkret_sdk::Strand::discussion(
        strand.clone(),
        realm.parse().unwrap(),
        "Calendar",
        fixture::account_actor("did:web:alice.example"),
    );
    fixture::install_current_entries(
        &mut state,
        realm,
        vec![arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Strand {
                strand_id: strand.clone(),
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_sdk::StreamCommitId::from_digest([94; 32]),
                stream_position: 94,
            },
            value: serde_json::to_value(current_strand).unwrap(),
        }],
    );
    let resumed_current = state.current_product_view().unwrap();
    state
        .persist_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    let mut cold = crate::state::LocalStateStore::with_path(path);
    cold.switch_active_account(&account_context).unwrap();
    cold.hydrate_e2ee_plaintext_cache_with_secure_store(&secure)
        .unwrap();
    assert!(cold.load().raw_operations.is_empty());
    assert!(cold.mls_checkpoint_for_scope(&scope).is_some());
    assert!(cold.current_product_view().is_none());
    // A resumed authorized index read installs current independently. It does
    // not supply the old original, plaintext or root. This fixture keeps its
    // private leaf checkpoint; public-history preparation is a separate lane.
    cold.install_current_product_view(resumed_current).unwrap();
    assert_eq!(
        cold.encrypted_original(realm, &event.event_id),
        Some(event.clone())
    );
    arkret_event_draft::validate_event_payload(
        &event.kind,
        &serde_json::to_value(&event.payload).unwrap(),
    )
    .unwrap();
    let original_value = serde_json::to_value(&event).unwrap();
    let verified_sender = crate::views::chat::verified_chat_sender_domain_for_realm(
        realm,
        &original_value,
        Some(&cold),
        Some((&account, account.principal_id.as_str(), &device)),
    )
    .expect("the retained Native original has a qualified sender");
    let directly_opened =
        crate::state::projection::try_local_mls_decrypt_from_verified_original_with_secure_store(
            &cold,
            realm,
            &account,
            &device,
            &serde_json::to_value(&envelope).unwrap(),
            &event,
            &verified_sender,
            &secure,
        )
        .expect("the valid original and retained root reopen without the raw-operation tail");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&directly_opened).unwrap(),
        plaintext
    );
    let winner = crate::state::projection_views::RsvpWinnerProjectionView {
        source_event_id: event.event_id.to_string(),
        source_event_digest: event.event_id.event_digest().to_string(),
        entry: event.payload["entry"].clone(),
    };
    let cell = crate::state::projection_views::RsvpCellProjectionView {
        occurrence: None,
        actor_id: event.actor_id.signing_principal_id().unwrap().to_string(),
        winner: Some(winner.clone()),
        retained_writes: vec![],
    };
    let open = |store: &crate::state::LocalStateStore,
                keys: &MemorySecureKeyStore,
                cell: &crate::state::projection_views::RsvpCellProjectionView,
                winner: &crate::state::projection_views::RsvpWinnerProjectionView| {
        crate::views::kanban::decrypt_rsvp_original_for_test(
            store,
            realm,
            (&account, &device),
            &strand,
            cell,
            winner,
            keys,
        )
    };
    assert_eq!(
        cold.active_authority().as_ref(),
        Some(&account),
        "the render context uses the active full Account"
    );
    assert!(
        !cold.current_reset_required(),
        "the render context has no pending current reset"
    );
    let current = cold.current_product_view().unwrap();
    let value = current
        .entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Strand { strand_id },
                value,
                ..
            } if strand_id == &strand => Some(value),
            _ => None,
        })
        .unwrap();
    let selected: arkret_models_collaboration::objects::strand::Strand =
        serde_json::from_value(value.clone()).unwrap();
    assert_eq!(selected.id.as_ref(), Some(&strand));
    assert_eq!(selected.realm_id, event.require_realm_id().unwrap());
    assert_eq!(
        event.payload.get("occurrence"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(
        serde_json::to_value(open(&cold, &secure, &cell, &winner).unwrap()).unwrap(),
        plaintext
    );
    assert!(open(&cold, &MemorySecureKeyStore::new(), &cell, &winner).is_none());
    let mut wrong = winner.clone();
    wrong.entry["schedule_basis_event_ids"] = json!([reference(95)]);
    assert!(open(&cold, &secure, &cell, &wrong).is_none());
    let mut wrong_cell = cell.clone();
    wrong_cell.occurrence = Some("2026-11-10".into());
    assert!(open(&cold, &secure, &wrong_cell, &winner).is_none());
    let mut rebound = event;
    rebound.created_at += jiff::SignedDuration::from_secs(1);
    rebound.producer_proof = None;
    let rebound = arkret_test_kit::signed_event::sign_verifiable_event(
        rebound,
        &signer,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap()
    .expect_verifiable();
    assert!(verify_native(&rebound).is_ok());
    crate::identity::metadata::retain_accepted_encrypted_original_for_test(
        &cold, &rebound, &account, &device, &secure,
    );
    let mut rebound_winner = winner;
    rebound_winner.source_event_id = rebound.event_id.to_string();
    rebound_winner.source_event_digest = rebound.event_id.event_digest().to_string();
    assert!(
        cold.mls_decrypted_plaintext_for(realm, encrypted.payload_digest.as_str())
            .is_some()
    );
    assert!(open(&cold, &secure, &cell, &rebound_winner).is_none());
    let foreign = fixture::AccountFixture::new("did:web:bob.example")
        .station(fixture::SERVER_STATION_ID)
        .build();
    assert!(
        crate::views::kanban::decrypt_rsvp_original_for_test(
            &cold,
            realm,
            (&foreign.authority, &device),
            &strand,
            &cell,
            cell.winner.as_ref().unwrap(),
            &secure,
        )
        .is_none(),
        "the same principal at another Station is a different Account"
    );
    secure
        .delete_secret(&account_mls_secret_key(&account).unwrap())
        .unwrap();
    assert!(
        load_account_mls_secret(&secure, &account)
            .unwrap()
            .is_none()
    );
    assert!(
        open(&cold, &secure, &cell, cell.winner.as_ref().unwrap()).is_none(),
        "missing private leaf state and an unprepared public proof must stay pending"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn calendar_current_projection_cannot_replace_missing_original_encryption_header() {
    let mut state = temp_state_store("calendar-current-cold");
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000b2";
    let (mut alice, _) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    let realm_id = arkret_sdk::RealmId::new(realm).unwrap();
    let event =
        |byte| arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [byte; 32]);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let snapshot = state.mls_checkpoint_for_scope(&scope).unwrap();
    let group_ref = event(61);
    state
        .record_mls_group_state_ref_for_effective_scope(
            realm,
            &snapshot.group_id,
            snapshot.epoch,
            group_ref.clone(),
        )
        .unwrap();
    let header = arkret_sdk::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/vnd.arkret.strand-metadata+json",
        arkret_sdk::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        "ak.strand.update",
        alice.epoch(),
        (group_ref.clone()).clone(),
        alice.local_content_sender_domain().unwrap(),
        arkret_sdk::EventContentRoutingContext::None,
        crate::test_support::content::material(&alice, "ak.strand.update", &(group_ref.clone())),
    )
    .unwrap();
    let plaintext = json!({"title":"Cold calendar","fields":{"calendar":{"start":"2026-10-07","end":"2026-10-08","timezone":"UTC","tzdb_version":"2025b","all_day":true,"status":"confirmed","location":{"title":"Community entrance desk"}}}});
    let encrypted = alice
        .encrypt_payload(header, &serde_json::to_vec(&plaintext).unwrap())
        .unwrap();
    let envelope = arkret_sdk::mls::encrypted_envelope_from_payload(&encrypted).unwrap();
    let strand_id = arkret_sdk::StrandId::from_event_id(&event(62));
    let mut strand = arkret_sdk::Strand::discussion(
        strand_id.clone(),
        realm_id.clone(),
        "",
        fixture::account_actor("did:web:alice.example"),
    );
    strand.metadata = None;
    strand.encrypted_metadata = Some(envelope.clone());
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let revision = arkret_sdk::CurrentRevision {
        commit_id: arkret_sdk::StreamCommitId::from_digest([65; 32]),
        stream_position: 65,
    };
    let source_ref = arkret_sdk::CommittedEventRef {
        event_id: event(63),
        commit_id: arkret_sdk::StreamCommitId::from_digest([63; 32]),
        stream_ref: stream.clone(),
        stream_position: 63,
    };
    let source = arkret_wire::CalendarScheduleSourceValue {
        effective_scope: scope.clone(),
        source: Some(source_ref.clone()),
        strand_revision: revision.clone(),
        metadata_context: Some(arkret_wire::CalendarMetadataContext {
            source: source_ref,
            event_kind: arkret_sdk::EventKind::StrandUpdate,
            signer_id: fixture::account_actor("did:web:alice.example"),
            payload_digest: envelope.payload_digest().unwrap(),
        }),
    };
    let rows = vec![
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Strand {
                strand_id: strand_id.clone(),
            },
            revision: revision.clone(),
            value: serde_json::to_value(strand).unwrap(),
        },
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::CalendarScheduleSource {
                strand_id: strand_id.clone(),
            },
            revision: revision.clone(),
            value: serde_json::to_value(source).unwrap(),
        },
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::MlsGroup {
                scope_ref: scope.clone(),
            },
            revision,
            value: serde_json::to_value(accepted_mls_base_current(
                &scope,
                event(60),
                group_ref,
                snapshot.epoch,
            ))
            .unwrap(),
        },
    ];
    fixture::install_current_entries(&mut state, realm, rows.clone());
    assert!(state.load().raw_operations.is_empty());
    assert!(
        state
            .mls_decrypted_plaintext_for(realm, envelope.payload_digest().unwrap().as_str())
            .is_none()
    );
    let open = |state: &crate::state::LocalStateStore, keys: &MemorySecureKeyStore| {
        crate::identity::metadata::open_metadata_with_secure_store(
            state,
            realm,
            strand_id.as_str(),
            &envelope,
            &fixture::authority(bob_actor),
            &fixture::device_id(bob_device),
            keys,
        )
    };
    let mut bad = rows.clone();
    let arkret_wire::CurrentState::Value { value, .. } = &mut bad[1];
    value["metadata_context"]["signer_actor_id"] =
        json!(fixture::account_actor("did:web:mallory.example"));
    fixture::install_current_entries(&mut state, realm, bad);
    assert!(open(&state, &secure).is_none());
    fixture::install_current_entries(&mut state, realm, rows);
    assert!(open(&state, &MemorySecureKeyStore::new()).is_none());
    assert!(
        open(&state, &secure).is_none(),
        "a current source selector omits the original E, producer and root context; fetch the actual original before opening"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ordinary_recovery_refreezes_received_private_base_after_proof() {
    use super::super::artifact_consumer::{
        refreeze_recovery_base, require_unchanged_recovery_base,
    };
    let mut state = temp_state_store("recovery-refreeze-private-base");
    let secure = MemorySecureKeyStore::new();
    let realm = "ak:realm:AQSS_m6w3ODdIeq8Yzac2ghmcQVOGLXWA5PXFcSnVcgN";
    let bob_actor = "did:web:bob.example";
    let bob_device = "ak:device:01904100-0000-7000-8000-0000000000b2";
    let (mut alice, _) =
        two_member_group_with_bob_snapshot(&mut state, &secure, realm, bob_actor, bob_device);
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm).unwrap(),
    };
    let reference = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x61; 32]);
    let mut requested = state.mls_checkpoint_for(realm).unwrap();
    let secret = load_device_checkpoint_secret(
        &secure,
        &fixture::authority(bob_actor),
        &fixture::device_id(bob_device),
    )
    .unwrap();
    requested
        .rebind(&secret, requested.epoch, Some(reference.clone()))
        .unwrap();
    let mut bob = crate::mls::persistence::restore_envelope(&requested, &secret, 1).unwrap();
    let first = alice
        .encrypt_payload(test_message_header(&alice, realm), b"first")
        .unwrap();
    let second = alice
        .encrypt_payload(test_message_header(&alice, realm), b"second")
        .unwrap();
    // A legitimate receive runs while the bounded source proof is in flight.
    assert_eq!(bob.decrypt_payload(&second).unwrap(), b"second");
    let received_state = bob.export_state_record().unwrap();
    let mut received = garth::mls::checkpoint::encrypt_state(
        realm,
        &received_state.group_id,
        received_state.epoch,
        &serde_json::to_vec(&received_state).unwrap(),
        &secret,
        &[0x62; 16],
    )
    .unwrap();
    received
        .rebind(&secret, received.epoch, Some(reference.clone()))
        .unwrap();
    assert_ne!(received.ciphertext_hex, requested.ciphertext_hex);
    assert!(require_unchanged_recovery_base(&received, &requested, &reference, 1).is_err());
    let frozen = refreeze_recovery_base(&received, &requested).unwrap();
    assert_eq!(frozen, received);
    let mut recovered = crate::mls::persistence::restore_envelope(&frozen, &secret, 1).unwrap();
    // Retained epoch content remains readable after provider serialization.
    assert_eq!(recovered.decrypt_payload(&first).unwrap(), b"first");
    let changed_state = recovered.export_state_record().unwrap();
    let mut changed = garth::mls::checkpoint::encrypt_state(
        realm,
        &changed_state.group_id,
        changed_state.epoch,
        &serde_json::to_vec(&changed_state).unwrap(),
        &secret,
        &[0x63; 16],
    )
    .unwrap();
    changed
        .rebind(&secret, changed.epoch, Some(reference.clone()))
        .unwrap();
    // A receive after freezing still fences installation: the durable candidate
    // remains byte-for-byte untouched by this rejected installation attempt.
    let before = changed.clone();
    assert!(require_unchanged_recovery_base(&changed, &frozen, &reference, 1).is_err());
    assert_eq!(changed, before);
    let binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        scope.clone(),
        Some(reference.clone()),
        1,
        2,
        0,
    )
    .unwrap();
    let commit = alice
        .self_update_commit_with_governance_binding(&binding)
        .unwrap();
    let accepted = crate::test_support::accepted_mls_commit(
        &scope,
        fixture::account_actor("did:web:alice.example"),
        &commit,
        reference.clone(),
        0x64,
        alice
            .pending_public_group_state_bytes(&commit, &binding)
            .unwrap(),
    );
    // Consume the actual accepted RFC Commit from the refrozen provider, rather
    // than authoring a new rotation to compensate for the public current.
    let mut recovered = crate::mls::persistence::restore_envelope(&frozen, &secret, 1).unwrap();
    require_unchanged_recovery_base(&received, &frozen, &reference, 1).unwrap();
    recovered
        .install_recovered_remote_commit(&accepted, &reference)
        .unwrap();
    assert_eq!(recovered.epoch(), 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn installed_winning_epoch_reconciles_only_covered_background_and_manual_removals() {
    use crate::state::MoveSubmissionState::PendingMlsBinding;
    use crate::sync_engine::installed_removal::finish_installed_removal;

    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let mut state = temp_state_store("installed-removal");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let authority = fixture::authority(actor);
    let device = fixture::device_id("ak:device:01904100-0000-7000-8000-000000000001");
    state
        .switch_active_account(
            &fixture::AccountFixture::new(actor)
                .device(device.as_str())
                .build(),
        )
        .unwrap();
    let seed: arkret_sdk::RealmId = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
        .parse()
        .unwrap();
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
        realm_id: realm.parse().unwrap(),
    };
    let group = scope.canonical_mls_group_id().unwrap();
    super::seed_human_creator_authorization(actor, device.as_str());
    seed_complete_rfc9420_projection(&mut state, realm, actor);
    ensure_creator_mls_checkpoint(&mut state, &secure, realm, &authority, &device).unwrap();
    super::seed_current_group_state_ref(&mut state, realm);
    let mut prior = state.current_mls_group_for_scope(&scope).unwrap();
    prior.current_key_access_revision = 1;
    let binding = crate::mls::governance_proof::binding_for_current_transition(&prior).unwrap();
    let staged =
        force_epoch_rotation_commit_with_binding(&state, &secure, &binding, &authority, &device)
            .unwrap();

    let accepted = fixture::accepted_mls_commit_with_binding(
        fixture::account_actor(actor),
        &staged.envelope,
        binding,
        80,
        staged.public_material,
    );
    let secret = load_device_checkpoint_secret(&secure, &authority, &device).unwrap();
    let mut restored =
        crate::mls::persistence::restore_envelope(&staged.staged_checkpoint, &secret, 0).unwrap();
    let previous = restored.verified_leaf_bindings().unwrap();
    restored
        .install_recovered_own_commit(&accepted, &prior.current_mls_commit_event_ref)
        .unwrap();
    crate::mls::governance_proof::install_post_transition_leaf_bindings(
        &mut restored,
        &previous,
        &[],
    )
    .unwrap();
    let checkpoint = garth::mls::checkpoint::encrypt_state(
        realm,
        &restored.group_id(),
        restored.epoch(),
        &serde_json::to_vec(&restored.export_state_record().unwrap()).unwrap(),
        &secret,
        &[82; 16],
    )
    .unwrap();

    // Model the order of delivery, not the outcome of our own submission.
    // A public winning Commit alone cannot settle an out-of-date private group.
    let marker = format!("mls-removal:{realm}:{group}");
    state.record_move_submission(
        &marker,
        realm,
        "mls_member_remove",
        PendingMlsBinding,
        None,
        None,
    );
    let admin = state.record_move_submission(
        "mls-binding:kick",
        realm,
        "mls_member_remove",
        PendingMlsBinding,
        None,
        None,
    );
    fixture::install_accepted_mls_group_at_epoch(&mut state, &scope, 1, 1);
    let mut rows = state.realm_current_state_entries(realm);
    for arkret_wire::CurrentState::Value {
        selector, value, ..
    } in &mut rows
    {
        if matches!(selector, arkret_wire::CurrentSelector::MlsGroup { .. }) {
            value["current_mls_commit_event_id"] = json!(accepted.event.event_id);
        }
    }
    fixture::install_current_entries(&mut state, realm, rows);
    let current = state.current_mls_group_for_scope(&scope).unwrap();
    let check = |store: &mut crate::state::LocalStateStore| {
        finish_installed_removal(store, &secure, &authority, &device, &current)
    };
    assert!(!check(&mut state));
    state
        .save_mls_checkpoint_for_scope(&scope, checkpoint)
        .unwrap();
    state
        .record_mls_group_state_ref_for_scope(
            &scope,
            &restored.group_id(),
            1,
            accepted.event.event_id.clone(),
        )
        .unwrap();
    fixture::install_complete_joined_members(
        &mut state,
        realm,
        vec![
            fixture::account_actor(actor),
            fixture::account_actor("did:web:bob.example"),
        ],
    );
    assert!(!check(&mut state), "roster mismatch");
    fixture::install_complete_joined_members(
        &mut state,
        realm,
        vec![fixture::account_actor(actor)],
    );
    let lock = crate::mls::admission::mls_admission_authoring_lock(realm);
    let guard = lock.try_lock().unwrap();
    assert!(!check(&mut state), "do not race another author");
    drop(guard);
    assert!(!finish_installed_removal(
        &mut state, &secure, &authority, &device, &prior
    ));
    assert!(state.pending_removal_reconciliation(realm, group.as_str()));
    assert!(check(&mut state));
    assert!(
        !check(&mut state),
        "idempotent on the next maintenance tick"
    );
    assert!(!state.pending_removal_reconciliation(realm, group.as_str()));
    assert!(state.all_move_submissions().contains(&admin));

    // No new background marker exists when our own Remove succeeded.
    // The same installed-epoch check must now settle only the manual
    // receipts that have reached the selected Realm's complete cut.
    check_manual_removal_receipts(&mut state, seed, realm_id, check);
    assert!(
        state.all_move_submissions().contains(&admin),
        "unproven legacy marker"
    );
}

#[cfg(not(target_arch = "wasm32"))]
fn check_manual_removal_receipts(
    state: &mut crate::state::LocalStateStore,
    seed: arkret_sdk::RealmId,
    realm: arkret_sdk::RealmId,
    check: impl Fn(&mut crate::state::LocalStateStore) -> bool,
) {
    use arkret_models_kernel::governance::membership_invite::{
        MembershipPayload, MembershipPayloadState,
    };
    use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState, MembershipState};
    let removals = [
        (
            "admin_kick",
            fixture::account_actor("did:web:bob.example"),
            MembershipState::Leave,
        ),
        (
            "admin_ban",
            fixture::account_actor("did:web:carol.example"),
            MembershipState::Ban,
        ),
        (
            "controller_remove_agent",
            fixture::account_actor("did:web:agent.example"),
            MembershipState::Leave,
        ),
    ];
    let signed = fixture::committed_event::verified_realm_items(
        seed,
        removals
            .iter()
            .map(|(reason, target, membership)| {
                let op = if *membership == MembershipState::Ban {
                    MembershipPayloadState::Ban
                } else {
                    MembershipPayloadState::Leave
                };
                let payload = MembershipPayload::transition(op, target.clone(), *reason)
                    .with_realm_id(realm.clone());
                (
                    arkret_sdk::EventKind::MemberState.as_str().to_owned(),
                    json!(payload),
                )
            })
            .collect(),
    );
    let mut rows = Vec::new();
    for ((_, actor, membership), accepted) in removals.iter().zip(&signed) {
        let outcome = crate::models::EventSubmissionProgress::committed(
            accepted.event.event_id.to_string(),
            accepted.commit.clone(),
        );
        state.record_pending_member_removal(
            realm.as_str(),
            &serde_json::to_string(actor).unwrap(),
            *membership,
            &outcome,
            None,
        );
        assert!(
            !state.apply_move_submission_result(&outcome),
            "an ordinary event acknowledgment cannot settle MLS"
        );
        rows.push(CurrentState::Value {
            selector: CurrentSelector::MemberState {
                actor_id: actor.clone(),
            },
            revision: CurrentRevision {
                commit_id: accepted.commit.commit_id.clone(),
                stream_position: accepted.commit.stream_position,
            },
            value: json!({"membership":membership}),
        });
    }
    let base = state.current_product_view().unwrap();
    let install = |state: &mut crate::state::LocalStateStore, head, extra: &[CurrentState]| {
        let mut view = base.clone();
        view.entries.extend_from_slice(extra);
        view.realm_stream_position = Some(head);
        state.install_current_product_view(view).unwrap();
    };
    let settled = |state: &crate::state::LocalStateStore, index: usize| {
        let id = format!("mls-binding:{}", signed[index].event.event_id);
        state.all_move_submissions().iter().any(|row| {
            row.move_id == id && row.state == crate::state::MoveSubmissionState::Effective
        })
    };
    assert!(
        !check(state),
        "old matching rosters without a verified head"
    );
    let first = signed[0].commit.stream_position;
    let last = signed[2].commit.stream_position;
    install(state, first - 1, &rows[..1]);
    assert!(!check(state), "head behind the removal");
    install(state, last, &[]);
    assert!(!check(state), "head alone does not identify the target");
    let mut wrong = rows[0].clone();
    let CurrentState::Value { revision, .. } = &mut wrong;
    revision.commit_id = signed[1].commit.commit_id.clone();
    install(state, last, &[wrong]);
    assert!(!check(state), "same position, different Commit");
    let mut wrong = rows[0].clone();
    let CurrentState::Value { value, .. } = &mut wrong;
    *value = json!({"membership":"ban"});
    install(state, last, &[wrong]);
    assert!(!check(state), "wrong action at the accepted revision");
    let mut wrong = rows[0].clone();
    let CurrentState::Value { selector, .. } = &mut wrong;
    *selector = CurrentSelector::MemberState {
        actor_id: arkret_sdk::ActorId::account(fixture::authority_at_station(
            "did:web:bob.example",
            "ak:did_core:web:other.example",
        )),
    };
    install(state, last, &[wrong]);
    assert!(!check(state), "same principal at another Station");
    install(state, first, &rows[..1]);
    assert!(check(state));
    assert!(settled(state, 0) && !settled(state, 1) && !settled(state, 2));
    install(state, last, &rows);
    assert!(check(state));
    assert!((0..3).all(|i| settled(state, i)));
    assert!(!check(state), "repeat is idempotent");

    // A valid Commit belonging to a different Event cannot provide a
    // receipt even if the current target row matches that Commit.
    let mismatch = crate::models::EventSubmissionProgress::committed(
        signed[1].event.event_id.to_string(),
        signed[0].commit.clone(),
    );
    state.record_pending_member_removal(
        realm.as_str(),
        &serde_json::to_string(&removals[0].1).unwrap(),
        MembershipState::Leave,
        &mismatch,
        None,
    );
    assert!(!check(state));
    assert!(!settled(state, 1));
}
