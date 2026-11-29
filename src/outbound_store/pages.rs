//! A root and its owned pages change together under the account/lane CAS.
//! Legacy single-record queues migrate on their first actual mutation.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::*;

const WIDTH: usize = 8;
const INLINE_METADATA_LIMIT: usize = 2048;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Root {
    pages: Vec<String>,
    pub(super) metadata: String,
    commit_position: u64,
}

fn page_key(root: &str, index: usize) -> String {
    format!("{root}.page.{index}")
}

pub(super) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

async fn checked_bytes(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    name: &str,
    hash: &str,
) -> garth::Result<arkret_sdk::KeyBytes> {
    let bytes = store
        .read_secret_bytes_durable(name)
        .await
        .map_err(|e| garth::Error::Storage(format!("read outbound page: {e}")))?
        .ok_or_else(|| garth::Error::Storage("missing committed outbound page".into()))?;
    if digest(bytes.as_slice()) != hash {
        return Err(garth::Error::Storage(
            "outbound page differs from committed root".into(),
        ));
    }
    Ok(bytes)
}

pub(super) async fn decode(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    storage_key: &str,
    raw: &str,
    owner: Option<&arkret_sdk::AccountId>,
) -> garth::Result<(DurableOutboundState, bool)> {
    let Ok(root) = serde_json::from_str::<Root>(raw) else {
        return creator_quarantine::decode_for_recovery(Some(raw), owner);
    };
    let metadata = checked_bytes(store, &format!("{storage_key}.metadata"), &root.metadata).await?;
    let mut state: serde_json::Value = serde_json::from_slice(metadata.as_slice())?;
    if state.get("commit_position").and_then(|v| v.as_u64()) != Some(0)
        || !state
            .get("items")
            .and_then(|v| v.as_array())
            .is_some_and(Vec::is_empty)
    {
        return Err(garth::Error::Storage(
            "invalid outbound queue metadata".into(),
        ));
    }
    state["commit_position"] = root.commit_position.into();
    let mut items = Vec::new();
    for (i, hash) in root.pages.iter().enumerate() {
        let bytes = checked_bytes(store, &page_key(storage_key, i), hash).await?;
        let mut page = serde_json::from_slice::<Vec<serde_json::Value>>(bytes.as_slice())?;
        if page.is_empty()
            || page.len() > WIDTH
            || (i + 1 < root.pages.len() && page.len() != WIDTH)
        {
            return Err(garth::Error::Storage("invalid outbound page length".into()));
        }
        items.append(&mut page);
    }
    state["items"] = serde_json::Value::Array(items);
    creator_quarantine::decode_for_recovery(Some(&serde_json::to_string(&state)?), owner)
}

// Only the root owns commit_position. A status transition cannot dirty the
// checkpoint, placement, creator and attachment records merely by bumping it.
pub(super) fn metadata(state: &mut DurableOutboundState) -> garth::Result<Vec<u8>> {
    let items = std::mem::take(&mut state.items);
    let position = std::mem::take(&mut state.commit_position);
    let encoded = serde_json::to_vec(&*state);
    state.items = items;
    state.commit_position = position;
    Ok(encoded?)
}

pub(super) struct Replacement {
    pub root: Vec<u8>,
    pub records: Vec<(String, Option<Vec<u8>>)>,
}

pub(super) async fn encode(
    store: &dyn crate::secure_key_store::SecureKeyStore,
    key: &str,
    original: Option<&Root>,
    baseline: &DurableOutboundState,
    state: &DurableOutboundState,
    metadata: Vec<u8>,
    repaired: bool,
) -> garth::Result<Replacement> {
    if original.is_none() && state.items.len() <= WIDTH && metadata.len() <= INLINE_METADATA_LIMIT {
        return Ok(Replacement {
            root: serde_json::to_vec(state)?,
            records: vec![],
        });
    }
    let mut records = Vec::new();
    let metadata_hash = digest(&metadata);
    if original
        .as_ref()
        .is_none_or(|r| r.metadata != metadata_hash)
    {
        let name = format!("{key}.metadata");
        if let Some(old) = original {
            checked_bytes(store, &name, &old.metadata).await?;
        }
        records.push((name, Some(metadata)));
    }
    let previous = original.as_ref().map_or(&[][..], |r| r.pages.as_slice());
    let mut pages = Vec::new();
    for (i, chunk) in state.items.chunks(WIDTH).enumerate() {
        if !repaired
            && let Some(hash) = previous.get(i)
            && baseline.items.chunks(WIDTH).nth(i) == Some(chunk)
        {
            pages.push(hash.clone());
        } else {
            let bytes = serde_json::to_vec(chunk)?;
            pages.push(digest(&bytes));
            let name = page_key(key, i);
            if let Some(hash) = previous.get(i) {
                checked_bytes(store, &name, hash).await?;
            }
            records.push((name, Some(bytes)));
        }
    }
    for (i, hash) in previous.iter().enumerate().skip(pages.len()) {
        let name = page_key(key, i);
        checked_bytes(store, &name, hash).await?;
        records.push((name, None));
    }
    let root = serde_json::to_vec(&Root {
        pages,
        metadata: metadata_hash,
        commit_position: state.commit_position,
    })?;
    Ok(Replacement { root, records })
}
