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
    let secret = zeroize::Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(account_secret.trim())
            .map_err(|error| anyhow::anyhow!("account secret base64url: {error}"))?,
    );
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

pub(crate) const NAMESPACE_SECRET_ID: &str = "inkson_account_data_namespace.v1";
pub(crate) const PRODUCTIVITY_NAMESPACE_SECRET_ID: &str = "inkson_productivity_namespace.v1";

fn namespace_store_key(authority: &arkret_sdk::AccountId) -> anyhow::Result<String> {
    Ok(format!(
        "inkson.account_data.namespace.v1.{}",
        garth::account_id_storage_digest(authority)?
    ))
}

fn namespace_key_bytes(keys: &[[u8; 32]; 2]) -> zeroize::Zeroizing<[u8; 64]> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 64]);
    bytes[..32].copy_from_slice(&keys[0]);
    bytes[32..].copy_from_slice(&keys[1]);
    bytes
}

pub(crate) fn account_data_namespace_keys(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<zeroize::Zeroizing<[[u8; 32]; 2]>> {
    let key = namespace_store_key(authority)?;
    if let Some(bytes) = store.get_secret_bytes(&key)? {
        anyhow::ensure!(
            bytes.as_slice().len() == 64,
            "invalid account data namespace keybag"
        );
        let mut keys = zeroize::Zeroizing::new([[0u8; 32]; 2]);
        keys[0].copy_from_slice(&bytes.as_slice()[..32]);
        keys[1].copy_from_slice(&bytes.as_slice()[32..]);
        return Ok(keys);
    }
    let secrets = crate::mls::runtime::load_account_mls_secret_versions(store, authority)?;
    let first = secrets
        .first()
        .ok_or_else(|| anyhow::anyhow!("account secret is unavailable"))?;
    let keys = zeroize::Zeroizing::new([
        account_data_namespace_key_from_secret(&first.secret)?,
        super::productivity_account_data_namespace_key(&first.secret)?,
    ]);
    store.store_secret_bytes(&key, &*namespace_key_bytes(&keys))?;
    Ok(keys)
}

pub(crate) async fn store_account_data_namespace_keys(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    keys: &[[u8; 32]; 2],
) -> anyhow::Result<()> {
    store
        .store_secret_bytes_durable(
            &namespace_store_key(authority)?,
            &*namespace_key_bytes(keys),
        )
        .await?;
    Ok(())
}

pub fn account_data_namespace_key(authority: &arkret_sdk::AccountId) -> anyhow::Result<[u8; 32]> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    Ok(account_data_namespace_keys(secure_store.as_ref(), authority)?[0])
}

/// Read every live encrypted holder register through the authoritative list.
pub(crate) async fn encrypted_account_data_entries(
    http: &arkret_sdk::http_client::Client,
) -> anyhow::Result<Vec<arkret_sdk::AccountDataEntry>> {
    let mut cursor = None;
    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    loop {
        let page = http
            .account_data_list(&arkret_wire::cursor::PageQuery {
                cursor,
                limit: Some(200),
            })
            .await?;
        entries.extend(page.account_data_entries.into_iter().filter(|entry| {
            arkret_schema::account_data_pattern(&entry.account_data_key).is_some_and(|row| {
                row.storage == "encrypted_account_data"
                    && row.holder_self_operations.contains(&"put")
            })
        }));
        let Some(next) = page.next_cursor else { break };
        anyhow::ensure!(
            seen.insert(next.clone()),
            "account data list repeated a cursor"
        );
        cursor = Some(next);
    }
    Ok(entries)
}

/// A recovery package retains the newest generation and every generation
/// still referenced by a live account-data register. The Station rechecks the
/// same condition atomically during PUT, so a racing old write can never be lost.
pub(crate) async fn account_secret_generations_for_backup(
    http: &arkret_sdk::http_client::Client,
    store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<Vec<crate::mls::runtime::StoredAccountMlsSecret>> {
    let mut refs = std::collections::BTreeSet::new();
    for entry in encrypted_account_data_entries(http).await? {
        let envelope: arkret_models_crypto::AccountDataEncryptedValue =
            serde_json::from_value(entry.content)?;
        refs.insert(envelope.key_ref);
    }
    let available = crate::mls::runtime::load_account_mls_secret_versions(store, authority)?;
    let latest = available
        .last()
        .ok_or_else(|| anyhow::anyhow!("account secret is unavailable"))?
        .version;
    let mut selected = Vec::new();
    for item in available {
        let raw = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.decode(item.secret.as_bytes())?);
        let secret = <&[u8; 32]>::try_from(raw.as_slice())
            .map_err(|_| anyhow::anyhow!("invalid account secret"))?;
        let reference = arkret_models_crypto::core_item_key_ref_mls_account_secret(secret);
        let in_use = refs.remove(&reference);
        if in_use || item.version == latest {
            selected.push(item);
        }
    }
    anyhow::ensure!(
        refs.is_empty(),
        "account data has a live core generation missing from the local keybag"
    );
    Ok(selected)
}

/// Re-encrypt each original value at its current signed CAS revision. A race
/// with another device is retried against the authoritative current value.
pub(crate) async fn migrate_account_data_core_generation(
    submitter: &crate::event_submit::EventSubmitter,
    store: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<()> {
    use crate::transport::account::AccountDataMergeDecision;
    let latest = crate::mls::runtime::load_account_mls_secret(store, authority)?
        .ok_or_else(|| anyhow::anyhow!("account secret is unavailable"))?;
    let raw = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.decode(latest.secret.as_bytes())?);
    let new_secret = <&[u8; 32]>::try_from(raw.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid account secret"))?;
    let new_ref = arkret_models_crypto::core_item_key_ref_mls_account_secret(new_secret);
    let actor = arkret_sdk::ActorId::account(authority.clone());
    for entry in encrypted_account_data_entries(submitter.http()).await? {
        let key = entry.account_data_key;
        crate::transport::account::update_account_data_with_conditional_merge(
            submitter,
            &key,
            |snapshot| {
                let Some(entry) = snapshot.entry.as_ref() else {
                    return Ok(AccountDataMergeDecision::Delete);
                };
                let envelope: arkret_models_crypto::AccountDataEncryptedValue =
                    serde_json::from_value(entry.content.clone())?;
                if envelope.key_ref == new_ref {
                    return Ok(AccountDataMergeDecision::KeepCurrent);
                }
                let old = crate::mls::runtime::load_account_mls_secret_by_ref(
                    store,
                    authority,
                    &envelope.key_ref,
                )?
                .ok_or_else(|| {
                    anyhow::anyhow!("missing recovery material for account data {key}")
                })?;
                let old = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.decode(old.as_bytes())?);
                let old_secret = <&[u8; 32]>::try_from(old.as_slice())
                    .map_err(|_| anyhow::anyhow!("invalid old account secret"))?;
                let value = arkret_sdk::account_data_crypto::open_account_data_value(
                    old_secret, &actor, &key, &envelope,
                )?;
                let new = arkret_sdk::account_data_crypto::seal_account_data_value(
                    new_secret, &actor, &key, &value,
                )?;
                Ok(AccountDataMergeDecision::Replace(serde_json::to_value(
                    new,
                )?))
            },
        )
        .await?;
    }
    Ok(())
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
        crate::notification_rules::parse_push_rules(plaintext)
            .map_err(|rejection| anyhow::anyhow!("{}", rejection.wire_code()))?;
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
    validate_current_index_manifest(authority, account_data_key, plaintext)?;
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
    let account_secret = crate::mls::runtime::load_account_mls_secret_by_ref(
        secure_store.as_ref(),
        authority,
        &envelope.key_ref,
    )?
    .ok_or_else(|| anyhow::anyhow!("account secret recovery is required for this key_ref"))?;
    let decoded = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.decode(account_secret.as_bytes())?);
    let secret = zeroize::Zeroizing::new(
        <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| anyhow::anyhow!("account secret must be 32 bytes"))?,
    );
    let plaintext = arkret_sdk::account_data_crypto::open_account_data_value(
        &secret,
        &arkret_sdk::ActorId::account(authority.clone()),
        account_data_key,
        &envelope,
    )?;
    validate_current_index_manifest(authority, account_data_key, &plaintext)?;
    Ok(plaintext)
}

fn validate_current_index_manifest(
    authority: &arkret_sdk::AccountId,
    key: &str,
    value: &Value,
) -> anyhow::Result<()> {
    if super::private_account_data_key_prefix(key)
        == Some(arkret_wire::AccountDataKey::SEARCH_INDEX_MANIFEST)
    {
        let manifest: arkret_models_collaboration::objects::productivity::EncryptedIndexManifest =
            serde_json::from_value(value.clone())?;
        manifest.validate_for_account_data_key(&account_data_namespace_key(authority)?, key)?;
    }
    Ok(())
}

/// Validate a decrypted search index manifest against the exact local chat
/// stream identity, rejecting PCR scopes and parent-Realm-for-Sidecar substitution.
pub fn validate_index_manifest_for_chat_scope(
    authority: &arkret_sdk::AccountId,
    key: &str,
    value: &Value,
    expected_realm_id: &arkret_sdk::RealmId,
    is_pcr_scope: bool,
) -> anyhow::Result<()> {
    let manifest: arkret_models_collaboration::objects::productivity::EncryptedIndexManifest =
        serde_json::from_value(value.clone())?;
    manifest.validate_for_known_chat_scope(
        &account_data_namespace_key(authority)?,
        key,
        expected_realm_id,
        is_pcr_scope,
    )?;
    Ok(())
}

#[cfg(test)]
fn validate_index_manifest(secret: &[u8; 32], key: &str, value: &Value) -> anyhow::Result<()> {
    if super::private_account_data_key_prefix(key)
        == Some(arkret_wire::AccountDataKey::SEARCH_INDEX_MANIFEST)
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
    let manifest = serde_json::json!({"scope_ref":scope,"index_generation":1,"updated_hlc":"000001900000-0000-00000001",
        "shards":[{"shard_key":"first_opaque_key_0001","format_name":"test-v1","key_base64url":arkret_sdk::base64url_encode([1u8;32]),"nonce_base64url":arkret_sdk::base64url_encode([1u8;24]),"blob_ref":arkret_sdk::BlobRef::from_sha256([0x14;32])},
        {"shard_key":"second_opaque_key_0002","format_name":"test-v1","key_base64url":arkret_sdk::base64url_encode([2u8;32]),"nonce_base64url":arkret_sdk::base64url_encode([2u8;24]),"blob_ref":arkret_sdk::BlobRef::from_blake3([0x23;32])}]});
    let mut bad_hlc = manifest.clone();
    bad_hlc["updated_hlc"] = serde_json::json!("2026-01-01T00:00:00.000Z");
    assert!(
        validate_index_manifest(&secret, &key, &bad_hlc).is_err(),
        "ISO timestamp in updated_hlc must be rejected under time.schema.json#/$defs/hlc"
    );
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
