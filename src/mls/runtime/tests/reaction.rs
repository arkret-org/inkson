//! Tests for §2.9 E2EE reaction sealing and routing-tag derivation.

use crate::mls::runtime::*;
use crate::secure_key_store::MemorySecureKeyStore;
use crate::state::isolated_store_for_tests as temp_state_store;
use crate::test_support as fixture;

#[allow(clippy::too_many_arguments)]
fn encrypt_reaction_with_device_snapshot(
    state: &mut crate::state::LocalStateStore,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    realm: &str,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    target: &arkret_sdk::MessageId,
    at: arkret_canonical::Timestamp,
    emoji: &str,
) -> Result<EncryptedReaction, MlsRuntimeError> {
    let scope = fixture::content::scope(realm, None);
    let reference = state
        .mls_checkpoint_for_scope(&scope)
        .and_then(|s| s.group_state_event_id)
        .unwrap_or_else(|| target.event_id());
    let mut material = fixture::content::checkpoint_material(
        state,
        secure,
        account,
        device,
        &scope,
        arkret_wire::event_kind_str::REACTION_ADD,
        &reference,
    );
    material.outer_event["created_at"] =
        serde_json::json!(arkret_sdk::canonical::format_timestamp_canonical(at));
    let reaction = garth::event_authoring::reaction::EncryptedAdd::new(emoji).unwrap();
    crate::mls::runtime::encrypt_reaction_with_device_snapshot(
        state, secure, realm, account, device, target, at, &reaction, material,
    )
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn non_minimal_reaction_never_forces_commit_and_persists_in_place() {
    // Creator fixtures share the session tests' exact device-directory cache.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    // Control: a non-minimal Realm with an equally-old epoch never forces a
    // commit; the reaction rides the current epoch and persists immediately.
    let mut state = temp_state_store("non-minimal-reaction");
    let secure = MemorySecureKeyStore::new();
    let actor = "did:web:alice.example";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let realm = "ak:realm:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy";

    state.save_realm_tree_projection(
        realm,
        serde_json::json!({
            "member_roster_entries_limited": false,
            "member_roster_entries": [{
                "actor_id": crate::mls_api_helpers::local_account_actor_id(actor).unwrap(),
                "membership": "join"
            }]
        }),
    );
    fixture::install_accepted_mls_group(
        &mut state,
        &arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm.to_owned()).unwrap(),
        },
    );
    super::seed_human_creator_authorization(actor, device);
    ensure_creator_mls_checkpoint(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
    )
    .unwrap();
    super::seed_current_group_state_ref(&mut state, realm);
    let base_epoch = state.mls_checkpoint_for(realm).unwrap().epoch;
    let mut overdue = state.mls_checkpoint_for(realm).unwrap();
    overdue.epoch_started_at =
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_hours(2);
    state.save_mls_checkpoint(realm, overdue).unwrap();

    let target = arkret_sdk::MessageId::from_event_id(
        &arkret_sdk::EventId::new("ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM").unwrap(),
    );
    let sealed = encrypt_reaction_with_device_snapshot(
        &mut state,
        &secure,
        realm,
        &fixture::authority(actor),
        &fixture::device_id(device),
        &target,
        arkret_canonical::Timestamp::now(),
        "👍",
    )
    .unwrap();
    let envelope =
        arkret_sdk::mls::encrypted_envelope_from_payload(&sealed.encrypted_payload).unwrap();
    assert_eq!(envelope.content_type, "application/json");
    // Same epoch persisted in place (no skew), epoch clock carried forward.
    let after = state.mls_checkpoint_for(realm).unwrap();
    assert_eq!(after.epoch, base_epoch);
}
