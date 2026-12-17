use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;

const ACCOUNT_DATA_NAMESPACE_INFO: &[u8] = b"secret_storage/account_data_namespace/v1";

/// Derive the account-data namespace subkey shared by the holder's devices.
/// The subkey is domain-separated from value-encryption use of the account
/// secret and is never sent to the server.
pub fn account_data_namespace_key_from_secret(account_secret: &str) -> anyhow::Result<[u8; 32]> {
    let secret = URL_SAFE_NO_PAD
        .decode(account_secret.trim())
        .map_err(|error| anyhow::anyhow!("account secret base64url: {error}"))?;
    if secret.len() != 32 {
        anyhow::bail!("account secret must be 32 bytes");
    }
    namespace_from_bytes(&secret)
}

fn namespace_from_bytes(secret: &[u8]) -> anyhow::Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, secret);
    let mut namespace_key = [0u8; 32];
    hk.expand(ACCOUNT_DATA_NAMESPACE_INFO, &mut namespace_key)
        .map_err(|_| anyhow::anyhow!("account-data namespace HKDF expand failed"))?;
    Ok(namespace_key)
}

pub fn account_data_namespace_key(authority: &arkret_sdk::AccountId) -> anyhow::Result<[u8; 32]> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let secret = crate::mls::runtime::load_account_mls_secret(secure_store.as_ref(), authority)?
        .ok_or_else(|| anyhow::anyhow!("account secret is unavailable"))?;
    account_data_namespace_key_from_secret(&secret.secret)
}

/// Seal `plaintext` for `account_data_key` under the account authority's secret.
///
/// The envelope AAD binds the complete Station account actor and `account_data_key`, so a value
/// cannot be replayed under another key or another account.
pub fn encrypt_account_data_value(
    authority: &arkret_sdk::AccountId,
    account_data_key: &str,
    plaintext: &Value,
) -> anyhow::Result<Value> {
    if account_data_key == arkret_wire::AccountDataKey::PUSH_RULES {
        let rules: crate::notification_rules::PushRulesConfiguration =
            serde_json::from_value(plaintext.clone())?;
        rules.validate().map_err(anyhow::Error::msg)?;
    }
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let account_secret =
        crate::mls::runtime::load_account_mls_secret(secure_store.as_ref(), authority)?
            .ok_or_else(|| anyhow::anyhow!("account secret recovery is required"))?
            .secret;
    let secret = URL_SAFE_NO_PAD
        .decode(account_secret)
        .map_err(|error| anyhow::anyhow!("account secret base64url: {error}"))?;
    let secret: [u8; 32] = secret
        .try_into()
        .map_err(|_| anyhow::anyhow!("account secret must be 32 bytes"))?;
    validate_index_manifest(&secret, account_data_key, plaintext)?;
    let envelope = arkret_sdk::account_data_crypto::seal_account_data_value(
        &secret,
        &arkret_sdk::ActorId::account(authority.clone()),
        account_data_key,
        plaintext,
    )?;
    serde_json::to_value(envelope)
        .map_err(|error| anyhow::anyhow!("account-data encrypted value: {error}"))
}

pub fn decrypt_account_data_value(
    authority: &arkret_sdk::AccountId,
    account_data_key: &str,
    value: &Value,
) -> anyhow::Result<Value> {
    let envelope: arkret_sdk::account_data_crypto::AccountDataEncryptedValue =
        serde_json::from_value(value.clone())?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let account_secret =
        crate::mls::runtime::load_account_mls_secret(secure_store.as_ref(), authority)?
            .ok_or_else(|| anyhow::anyhow!("account secret is unavailable"))?;
    let secret = URL_SAFE_NO_PAD
        .decode(account_secret.secret)
        .map_err(|error| anyhow::anyhow!("account secret base64url: {error}"))?;
    let secret: [u8; 32] = secret
        .try_into()
        .map_err(|_| anyhow::anyhow!("account secret must be 32 bytes"))?;
    let plaintext = arkret_sdk::account_data_crypto::open_account_data_value(
        &secret,
        &arkret_sdk::ActorId::account(authority.clone()),
        account_data_key,
        &envelope,
    )?;
    validate_index_manifest(&secret, account_data_key, &plaintext)?;
    Ok(plaintext)
}

fn validate_index_manifest(secret: &[u8; 32], key: &str, value: &Value) -> anyhow::Result<()> {
    if super::private_account_data_key_prefix(key)
        == Some(arkret_wire::AccountDataKey::SEARCH_INDEX_MANIFEST_V1)
    {
        let manifest: arkret_models_collaboration::objects::productivity::EncryptedIndexManifest =
            serde_json::from_value(value.clone())?;
        manifest.validate_for_account_data_key(&namespace_from_bytes(secret)?, key)?;
    }
    Ok(())
}

pub fn decrypt_account_data_entry<T: Serialize>(
    authority: &arkret_sdk::AccountId,
    account_data_key: &str,
    entry: &T,
) -> anyhow::Result<Value> {
    let entry = serde_json::to_value(entry)?;
    let value = match (entry.get("account_data_key"), entry.get("key")) {
        (Some(key), None) if key.as_str() == Some(account_data_key) => entry.get("content"),
        (None, Some(key)) if key.as_str() == Some(account_data_key) => {
            entry.get("encrypted_payload")
        }
        _ => anyhow::bail!("account data key does not match authenticated context"),
    }
    .ok_or_else(|| anyhow::anyhow!("account_data entry has no encrypted value"))?;
    decrypt_account_data_value(authority, account_data_key, value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support as fixture;

    #[test]
    fn missing_encrypted_value_fails_closed() {
        assert!(
            decrypt_account_data_entry(
                &fixture::authority_at_station(
                    "ak:did_core:web:alice.example",
                    fixture::SERVER_STATION_ID,
                ),
                "ak.dnd_schedule",
                &serde_json::json!({"content": {"dnd": {"enabled": true}}}),
            )
            .is_err()
        );
    }
}

#[test]
fn account_index_preserves_both_upload_references_for_the_chat_scope() {
    let secret = [47_u8; 32];
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::new(
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        )
        .unwrap(),
    };
    let key = super::search_index_manifest_account_data_key(
        &namespace_from_bytes(&secret).unwrap(),
        &scope,
    )
    .unwrap();
    let manifest = serde_json::json!({"scope_ref":scope,"index_generation":1,"updated_hlc":"2026-01-01T00:00:00.000Z",
        "shards":[{"shard_key":"first_opaque_key_0001","blob_ref":format!("ak:blob:sha256:{}","14".repeat(32))},
        {"shard_key":"second_opaque_key_0002","blob_ref":format!("ak:blob:blake3:{}","23".repeat(32))}]});
    let actor = arkret_sdk::ActorId::account(crate::test_support::authority_at_station(
        "ak:did_core:web:alice.example",
        crate::test_support::SERVER_STATION_ID,
    ));
    validate_index_manifest(&secret, &key, &manifest).unwrap();
    let envelope =
        arkret_sdk::account_data_crypto::seal_account_data_value(&secret, &actor, &key, &manifest)
            .unwrap();
    let opened =
        arkret_sdk::account_data_crypto::open_account_data_value(&secret, &actor, &key, &envelope)
            .unwrap();
    validate_index_manifest(&secret, &key, &opened).unwrap();
    assert_eq!(opened, manifest);
}
