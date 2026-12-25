//! Build, decrypt, and classify the on-wire account-recovery backup envelopes.

use anyhow::{Result, anyhow};
use arkret_models_crypto::{
    KeyBackup, SecretStorageContentIndex, SecretStorageItemKind, SecretStorageSecret,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::key_backup::{
    BackupKind, build_passphrase_kdf_backup_body, open_passphrase_kdf_backup_body,
};
use crate::recovery_crypto::VaultKek;

/// `item_kind` carried by the account MLS snapshot secret backup.
///
/// Both coland's validator
/// (`coland/src/routing/identity/key_backup.rs::KEY_BACKUP_CONTENT_TYPES`)
/// and the inkson client validator
/// (`key_backup::item_kind_allowed_for_class`) allowlist this dedicated
/// content type under the `secret_storage` class, so it is the primary
/// discriminator for the recovery import path. `secret_id` is still carried
/// for human-readable disambiguation.
pub const MLS_ACCOUNT_SECRET_ITEM_KIND: SecretStorageItemKind =
    SecretStorageItemKind::MlsAccountSecret;
/// `secret_id` carried by the account MLS snapshot secret backup. This is the
/// stable discriminator the recovery import path matches against.
pub const MLS_ACCOUNT_SECRET_SECRET_ID: &str = "inkson_mls_account_secret";

fn raw_account_secret(secret: &str) -> Result<Zeroizing<[u8; 32]>> {
    let raw = Zeroizing::new(B64.decode(secret.as_bytes())?);
    let bytes: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("account secret must decode to 32 bytes"))?;
    anyhow::ensure!(
        B64.encode(bytes) == secret,
        "account secret must use canonical unpadded base64url"
    );
    Ok(Zeroizing::new(bytes))
}

fn account_secret_index(secret: &[u8; 32], generation: u64) -> SecretStorageContentIndex {
    SecretStorageContentIndex {
        item_kind: MLS_ACCOUNT_SECRET_ITEM_KIND,
        capture_segment: None,
        secret_key: Some(format!("{MLS_ACCOUNT_SECRET_SECRET_ID}.{generation}")),
        key_ref: Some(arkret_models_crypto::core_item_key_ref_mls_account_secret(
            secret,
        )),
        root_ref: None,
        root_context: None,
    }
}

/// Build a `secret_storage` PUT body that wraps the account MLS snapshot secret
/// behind an already-derived recovery KEK.
///
/// The envelope shape comes from [`crate::key_backup::build_passphrase_kdf_backup_body`]
/// (the `secret_storage` / `passphrase_kdf` / argon2id+xchacha20poly1305 shape
/// that coland already validates). The plaintext account secret is encrypted
/// with the supplied KEK; only the ciphertext, salt and nonce travel on the
/// wire. The `item_kind` / `secret_id` are the MLS-secret identifiers.
///
/// NOTE: the KEK MUST be derived from the user's Recovery Key (the same
/// source `decrypt_mls_account_secret_backup` stretches on restore), never from
/// the account secret itself — wrapping the account secret under a KEK derived
/// from that same account secret would make the backup self-referential and
/// undecryptable by the recovery flow. (A former `build_mls_account_secret_backup_body`
/// helper that derived the KEK from the account secret was removed for this
/// reason; it was dead code and a latent footgun.)
pub fn build_mls_account_secret_backup_body_with_kek(
    backup_id: &str,
    account_id: &arkret_sdk::AccountId,
    device_id: &str,
    kek: &VaultKek,
    account_secret: &str,
    auth: &arkret_crypto::backup::KeyBackupAuthorizationBinding,
    sign: arkret_crypto::backup::KeyBackupSignFn<'_>,
    source_commit_ref: Option<arkret_sdk::KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    build_mls_account_secret_backup_body_with_kek_and_version(
        backup_id,
        account_id,
        device_id,
        kek,
        account_secret,
        crate::mls::runtime::ACCOUNT_MLS_SECRET_CURRENT_VERSION,
        auth,
        sign,
        source_commit_ref,
    )
}

/// Variant of [`build_mls_account_secret_backup_body_with_kek`] that records
/// the account-secret generation only inside the encrypted plaintext.
pub fn build_mls_account_secret_backup_body_with_kek_and_version(
    backup_id: &str,
    account_id: &arkret_sdk::AccountId,
    device_id: &str,
    kek: &VaultKek,
    account_secret: &str,
    account_secret_version: u64,
    auth: &arkret_crypto::backup::KeyBackupAuthorizationBinding,
    sign: arkret_crypto::backup::KeyBackupSignFn<'_>,
    source_commit_ref: Option<arkret_sdk::KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    // Spec §7.5: item identifiers are set before sealing so the SDK-derived
    // AAD binds the real `mls_account_secret` item. Post-seal relabeling would
    // desynchronize the derived AAD from the ciphertext.
    let raw = raw_account_secret(account_secret)?;
    build_passphrase_kdf_backup_body(
        backup_id,
        &arkret_sdk::ActorId::account(account_id.clone()),
        device_id,
        kek,
        &*raw,
        BackupKind::SecretStorage,
        &account_secret_index(&raw, account_secret_version),
        Some(account_secret_version),
        auth,
        sign,
        source_commit_ref,
    )
}

/// Build the next passphrase-recoverable account-secret envelope after the
/// predecessor series and optional accepted source checkpoint have been resolved.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn build_mls_account_secret_backup_successor_body_with_kek_and_version(
    backup_id: &str,
    predecessor: &KeyBackup,
    device_id: &str,
    kek: &VaultKek,
    account_secret: &str,
    account_secret_version: u64,
    auth: &arkret_crypto::backup::KeyBackupAuthorizationBinding,
    sign: arkret_crypto::backup::KeyBackupSignFn<'_>,
    source_commit_ref: Option<arkret_sdk::KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    let raw = raw_account_secret(account_secret)?;
    crate::key_backup::build_passphrase_kdf_backup_successor_body(
        backup_id,
        predecessor,
        device_id,
        kek,
        &*raw,
        &account_secret_index(&raw, account_secret_version),
        Some(account_secret_version),
        auth,
        sign,
        source_commit_ref,
    )
}

/// Decrypt a downloaded `mls_account_secret` backup body with the user's
/// recovery passphrase and return the account snapshot secret bytes.
///
/// Delegates to [`crate::key_backup::open_passphrase_kdf_backup_body`]: verifies
/// `key_commitment`, recomputes the spec §7.5 deterministic nonce, binds the
/// AEAD AAD, then decrypts.
pub fn decrypt_mls_account_secret_backup(
    trusted_key: &ed25519_dalek::VerifyingKey,
    passphrase: &[u8],
    body: &Value,
) -> Result<(Vec<u8>, u64)> {
    let items = decrypt_account_secret_keybag(trusted_key, passphrase, body)?;
    let latest = items
        .secrets
        .last()
        .ok_or_else(|| anyhow!("empty account-secret keybag"))?;
    Ok((latest.secret.as_bytes().to_vec(), latest.version))
}

/// Build an HPKE account-secret backup that extends `previous_series_tail`.
///
/// Series metadata is part of the HPKE `info`, so the successor link must be
/// attached before sealing. Mutating `series_id`, `series_sequence`, or
/// `supersedes_id` afterwards makes the final envelope undecryptable.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn build_mls_account_secret_recovery_public_key_backup_in_series(
    backup_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &str,
    recovery_public_key: &[u8],
    recovery_key_ref: &str,
    account_secret: &str,
    account_secret_version: u64,
    recovery_policy_ref: (&str, u64),
    previous_series_tail: Option<&Value>,
    auth: &arkret_crypto::backup::KeyBackupAuthorizationBinding,
    sign: arkret_crypto::backup::KeyBackupSignFn<'_>,
    source_commit_ref: Option<arkret_sdk::KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    let raw = raw_account_secret(account_secret)?;
    crate::key_backup::build_recovery_public_key_backup_body_in_series(
        backup_id,
        &arkret_sdk::ActorId::account(authority.clone()),
        device_id,
        recovery_public_key,
        recovery_key_ref,
        crate::key_backup::BackupKind::SecretStorage,
        &account_secret_index(&raw, account_secret_version),
        &*raw,
        Some(account_secret_version),
        recovery_policy_ref,
        None,
        previous_series_tail,
        auth,
        sign,
        source_commit_ref,
    )
}

/// SEC-05: verify a `recovery_public_key` account-secret backup envelope's
/// `recovery_policy_ref` against the actor's currently-accepted policy before it
/// is opened. The envelope's ref must be present and match so a compromised
/// server cannot replay a backup minted under an old policy or frontier.
pub fn ensure_recovery_public_key_backup_policy_matches(
    body: &Value,
    expected_recovery_policy_ref: (&str, u64),
) -> Result<()> {
    let (expected_id, expected_version) = expected_recovery_policy_ref;
    let policy_ref = body.get("recovery_policy_ref").ok_or_else(|| {
        anyhow!(
            "recovery_public_key account-secret backup carries no recovery_policy_ref; \
             refusing to import against accepted policy {expected_id} v{expected_version}"
        )
    })?;
    let actual_id = policy_ref
        .get("policy_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let actual_version = policy_ref
        .get("policy_revision")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    if actual_id != expected_id || actual_version != expected_version {
        return Err(anyhow!(
            "recovery_public_key account-secret backup recovery_policy_ref ({actual_id} v{actual_version}) \
             does not match accepted policy ({expected_id} v{expected_version})"
        ));
    }
    Ok(())
}

/// Open the HPKE `recovery_public_key` account-secret backup with the recovery
/// private key, returning `(secret, version)`.
///
/// The envelope's `recovery_policy_ref` must match the accepted policy before
/// the HPKE open.
pub fn open_mls_account_secret_recovery_public_key_backup(
    trusted_key: &ed25519_dalek::VerifyingKey,
    recovery_private_key: &[u8],
    body: &Value,
    expected_recovery_policy_ref: (&str, u64),
) -> Result<(String, u64)> {
    let items = open_account_secret_keybag(
        trusted_key,
        recovery_private_key,
        body,
        expected_recovery_policy_ref,
    )?;
    let latest = items
        .secrets
        .last()
        .ok_or_else(|| anyhow!("empty account-secret keybag"))?;
    Ok((latest.secret.clone(), latest.version))
}

fn account_secret_generation(item: &SecretStorageSecret) -> Result<u64> {
    anyhow::ensure!(
        item.item_kind == MLS_ACCOUNT_SECRET_ITEM_KIND,
        "account-secret backup contains a different secret class"
    );
    let generation = item
        .secret_generation
        .ok_or_else(|| anyhow!("decrypted MLS account secret has no secret_generation"))?;
    anyhow::ensure!(
        generation <= 9_007_199_254_740_991,
        "decrypted MLS account secret generation exceeds protocol bound"
    );
    Ok(generation)
}

use crate::mls::runtime::StoredAccountMlsSecret;

pub(super) struct RecoveredAccountKeybag {
    pub secrets: Vec<StoredAccountMlsSecret>,
    pub namespace_keys: Option<Zeroizing<[[u8; 32]; 2]>>,
}

fn account_secret_keybag(
    plaintext: arkret_sdk::KeyBackupPlaintext,
) -> Result<RecoveredAccountKeybag> {
    let mut secrets = Vec::new();
    let mut namespace_keys = Zeroizing::new([[0u8; 32]; 2]);
    let mut namespace_present = [false; 2];
    for entry in plaintext.items {
        if let arkret_models_crypto::SecretStorageEntry::Secret(item) = entry {
            if item.item_kind == MLS_ACCOUNT_SECRET_ITEM_KIND {
                let version = account_secret_generation(&item)?;
                item.core_key_ref()?;
                secrets.push(StoredAccountMlsSecret {
                    version,
                    secret: item.secret_base64url.to_string(),
                });
            } else if item.item_kind == SecretStorageItemKind::AccountDataNamespaceKey {
                let slot = match item.secret_key.as_str() {
                    crate::account_data::NAMESPACE_SECRET_ID => 0,
                    crate::account_data::PRODUCTIVITY_NAMESPACE_SECRET_ID => 1,
                    _ => continue,
                };
                namespace_keys[slot] = *raw_account_secret(item.secret_base64url.as_str())?;
                namespace_present[slot] = true;
            }
        }
    }
    anyhow::ensure!(
        !secrets.is_empty(),
        "backup contains no account core secret"
    );
    anyhow::ensure!(
        namespace_present[0] == namespace_present[1],
        "account namespace keybag is incomplete"
    );
    secrets.sort_by_key(|item| item.version);
    Ok(RecoveredAccountKeybag {
        secrets,
        namespace_keys: namespace_present[0].then_some(namespace_keys),
    })
}

pub(super) fn decrypt_account_secret_keybag(
    trusted_key: &ed25519_dalek::VerifyingKey,
    passphrase: &[u8],
    body: &Value,
) -> Result<RecoveredAccountKeybag> {
    account_secret_keybag(open_passphrase_kdf_backup_body(
        trusted_key,
        passphrase,
        body,
    )?)
}

pub(super) fn open_account_secret_keybag(
    trusted_key: &ed25519_dalek::VerifyingKey,
    private_key: &[u8],
    body: &Value,
    policy: (&str, u64),
) -> Result<RecoveredAccountKeybag> {
    ensure_recovery_public_key_backup_policy_matches(body, policy)?;
    account_secret_keybag(crate::key_backup::open_recovery_public_key_backup_body(
        trusted_key,
        private_key,
        body,
    )?)
}

pub(super) fn account_secret_items(
    secrets: &[StoredAccountMlsSecret],
    namespace_keys: &[[u8; 32]; 2],
) -> Result<Vec<SecretStorageSecret>> {
    let mut items = secrets
        .iter()
        .map(|item| {
            raw_account_secret(&item.secret)?;
            Ok(SecretStorageSecret {
                item_kind: MLS_ACCOUNT_SECRET_ITEM_KIND,
                secret_key: format!("{MLS_ACCOUNT_SECRET_SECRET_ID}.{}", item.version),
                secret_base64url: arkret_wire::Base64UrlString::new(item.secret.clone())
                    .map_err(anyhow::Error::msg)?,
                secret_generation: Some(item.version),
                extra: Default::default(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    for (index, id) in [
        crate::account_data::NAMESPACE_SECRET_ID,
        crate::account_data::PRODUCTIVITY_NAMESPACE_SECRET_ID,
    ]
    .into_iter()
    .enumerate()
    {
        items.push(SecretStorageSecret {
            item_kind: SecretStorageItemKind::AccountDataNamespaceKey,
            secret_key: id.to_owned(),
            secret_base64url: arkret_wire::Base64UrlString::new(B64.encode(namespace_keys[index]))
                .map_err(anyhow::Error::msg)?,
            secret_generation: None,
            extra: Default::default(),
        });
    }
    Ok(items)
}

pub(super) fn build_account_secret_keybag(
    backup_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &str,
    kek: &VaultKek,
    secrets: &[StoredAccountMlsSecret],
    namespace_keys: &[[u8; 32]; 2],
    predecessor: Option<&KeyBackup>,
    auth: &arkret_crypto::backup::KeyBackupAuthorizationBinding,
    sign: arkret_crypto::backup::KeyBackupSignFn<'_>,
    source_commit_ref: Option<arkret_sdk::KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    let backup_id = arkret_sdk::BackupId::new(backup_id)?;
    let device_id = Some(arkret_sdk::DeviceId::new(device_id)?);
    let items = account_secret_items(secrets, namespace_keys)?;
    if let Some(predecessor) = predecessor {
        Ok(arkret_crypto::backup::build_key_backup_successor_envelope(
            backup_id,
            predecessor,
            device_id,
            "kb_1",
            kek,
            items,
            auth,
            sign,
            source_commit_ref,
        )?)
    } else {
        Ok(
            arkret_crypto::backup::build_key_backup_envelope_with_extensions(
                backup_id,
                arkret_sdk::ActorId::account(authority.clone()),
                device_id,
                BackupKind::SecretStorage,
                "kb_1",
                "key_backup",
                Default::default(),
                kek,
                items,
                auth,
                sign,
                source_commit_ref,
            )?,
        )
    }
}
