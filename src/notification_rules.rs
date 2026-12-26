//! Decryption adapter for actor-private notification account data.

pub use arkret_sdk::push_rule_core::WatchLevel;
use arkret_wire::AccountDataKey;
pub use chime::{
    DndPeriod, DndSchedule, DndSettings, DndSettingsRejection, NotificationDecision,
    NotificationEvalContext, NotificationSound, PushCondition, PushRule, PushRulesConfiguration,
    PushRulesRejection, evaluate_notification, parse_dnd_settings, parse_push_rules,
};
use serde_json::Value;

/// None means no replacement, including on decryption and validation errors.
pub(crate) fn verified_push_rules_update(
    authority: &arkret_sdk::AccountId,
    entries: &[arkret_sdk::Event],
) -> Option<PushRulesConfiguration> {
    let value = encrypted_account_data_content(authority, entries, AccountDataKey::PUSH_RULES)?;
    match parse_push_rules(&value) {
        Ok(config) => Some(config),
        Err(rejection) => {
            let code = rejection.wire_code();
            let reason = match &rejection {
                PushRulesRejection::UnsupportedFeature { reason }
                | PushRulesRejection::ParamInvalid { reason }
                | PushRulesRejection::Malformed { reason } => reason.as_str(),
            };
            tracing::warn!(
                %code,
                %reason,
                "ignoring unusable ak.push_rules account_data; retaining last verified notification policy"
            );
            None
        }
    }
}

fn encrypted_account_data_content(
    authority: &arkret_sdk::AccountId,
    entries: &[arkret_sdk::Event],
    account_data_key: &str,
) -> Option<Value> {
    let entry = entries
        .iter()
        .find(|entry| entry.payload.get("key").and_then(Value::as_str) == Some(account_data_key))?;
    match crate::account_data::decrypt_account_data_entry(
        authority,
        account_data_key,
        &entry.payload,
    ) {
        Ok(value) => Some(value),
        Err(error) => {
            tracing::warn!(%error, %account_data_key, "ignoring undecryptable notification account_data");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use serde_json::json;

    use crate::state::LocalStateStore;

    #[test]
    fn invalid_decrypted_dnd_never_replaces_a_verified_schedule() {
        let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
            std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
        );
        let directory = tempfile::tempdir().unwrap();
        let open = || LocalStateStore::with_path(directory.path().join("state.json"));
        let mut store = open();
        let authority = crate::test_support::authority("did:web:dnd.example");
        let actor = arkret_sdk::ActorId::account(authority.clone());
        let key = arkret_wire::AccountDataKey::DND_SCHEDULE;
        crate::mls::runtime::store_account_mls_secret(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
            &authority,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
        )
        .unwrap();
        let valid = json!({"dnd":{"enabled":true,"schedule":{"timezone":"Etc/UTC","all_day":true,"periods":[]},"exceptions":[]}});
        let expected = chime::parse_dnd_settings(&valid).unwrap();
        for (revision, doc) in [
            valid["dnd"].clone(),
            valid.clone(),
            json!({"dnd":valid["dnd"],"extra":true}),
            json!({"dnd":{"enabled":false}}),
            valid["dnd"].clone(),
            valid.clone(),
        ]
        .into_iter()
        .enumerate()
        {
            let encrypted = arkret_sdk::account_data_crypto::seal_account_data_value(
                &[7; 32], &actor, key, &doc,
            )
            .unwrap();
            let event: arkret_sdk::Event = serde_json::from_value(json!({
                "event_id":"ak:event:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy",
                "kind":"ak.account_data.set",
                "scope_ref":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
                "actor_id":actor,
                "created_at":"2026-09-27T00:00:00.000Z",
                "payload":{"key":key,"expected_server_revision":revision.to_string(),"encrypted_payload":encrypted}
            })).unwrap();
            crate::sync_engine::apply_account_data_entries(&mut store, &[event], &authority)
                .unwrap();
            assert_eq!(
                store.dnd_repair_for.as_ref(),
                (doc != valid).then_some(&authority)
            );
            assert_eq!(
                open().notification_dnd_settings().as_ref(),
                (revision > 0).then_some(&expected)
            );
        }
    }

    #[test]
    fn invalid_push_updates_preserve_durable_mute_until_authorized_delete() {
        let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
            std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
        );
        let directory = tempfile::tempdir().unwrap();
        let open = || LocalStateStore::with_path(directory.path().join("state.json"));
        let authority = crate::test_support::authority("did:web:push-rules.example");
        let actor = arkret_sdk::ActorId::account(authority.clone());
        let key = arkret_wire::AccountDataKey::PUSH_RULES;
        crate::mls::runtime::store_account_mls_secret(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
            &authority,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
        )
        .unwrap();
        let apply = |payload: serde_json::Value| {
            let event: arkret_sdk::Event = serde_json::from_value(json!({
                "event_id":"ak:event:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy",
                "kind":"ak.account_data.set",
                "scope_ref":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
                "actor_id":actor,
                "created_at":"2026-09-27T00:00:00.000Z",
                "payload":payload
            })).unwrap();
            crate::sync_engine::apply_account_data_entries(&mut open(), &[event], &authority)
                .unwrap();
        };
        let mute = json!({"rules":[{"rule_key":"mute","kind":"override","enabled":true,"evaluation_locus":"client","conditions":[],"actions":["dont_notify"]}]});
        for (revision, (secret, doc)) in [
            (7, mute.clone()),
            (7, json!({"rules":[{}]})),
            (8, json!({"rules":[]})),
        ]
        .into_iter()
        .enumerate()
        {
            let encrypted = arkret_sdk::account_data_crypto::seal_account_data_value(
                &[secret; 32],
                &actor,
                key,
                &doc,
            )
            .unwrap();
            apply(
                json!({"key":key,"expected_server_revision":(revision).to_string(),"encrypted_payload":encrypted}),
            );
            assert_eq!(
                open().load().notification_push_rules,
                Some(chime::parse_push_rules(&mute).unwrap())
            );
        }
        apply(json!({"key":key,"expected_server_revision":"3","tombstone":true}));
        assert!(open().load().notification_push_rules.is_none());
    }
}
