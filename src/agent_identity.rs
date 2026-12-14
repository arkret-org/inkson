//! Device-owned Agent birth key and durable local custody.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::secure_key_store::{SecureKeyStore, SecureKeyStoreError};

pub(crate) const MANAGED_AGENT_DID_KEYS: &str = "agent.did.keys";

pub(crate) mod provision;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct AgentDidKeys {
    pub(crate) local_id: String,
    binding_seed_hex: String,
}

impl AgentDidKeys {
    fn seed(value: &str, label: &str) -> anyhow::Result<[u8; 32]> {
        let bytes = crate::canonical::hex_decode(value)
            .ok_or_else(|| anyhow::anyhow!("{label} hex decode failed"))?;
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            anyhow::anyhow!("{label} has {} bytes, expected 32", bytes.len())
        })
    }

    fn binding_seed(&self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        Ok(Zeroizing::new(Self::seed(
            &self.binding_seed_hex,
            "Agent binding seed",
        )?))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct AgentBirth {
    pub(crate) did: String,
    pub(crate) local_id: String,
}

fn storage_key(did: &str) -> String {
    format!(
        "{MANAGED_AGENT_DID_KEYS}.{}",
        URL_SAFE_NO_PAD.encode(did.as_bytes())
    )
}

fn random_seed() -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|error| anyhow::anyhow!("secure random generation failed: {error}"))?;
    Ok(Zeroizing::new(seed))
}

pub(crate) fn prepare_inception(
    principal_endpoint: &str,
    local_id: &str,
    _controller_principal_id: &arkret_sdk::DidCoreId,
) -> anyhow::Result<(AgentBirth, AgentDidKeys)> {
    anyhow::ensure!(
        url::Url::parse(principal_endpoint)?.scheme() == "https",
        "invalid Agent endpoint"
    );
    let seed = random_seed()?;
    let public = arkret_sdk::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
    );
    let birth = AgentBirth {
        did: format!("did:key:{public}"),
        local_id: local_id.to_owned(),
    };
    let keys = AgentDidKeys {
        local_id: local_id.to_owned(),
        binding_seed_hex: crate::canonical::hex_encode(&seed[..]),
    };
    Ok((birth, keys))
}

pub(crate) async fn store_keys_durable(
    store: &dyn SecureKeyStore,
    did: &str,
    keys: &AgentDidKeys,
) -> Result<(), SecureKeyStoreError> {
    let encoded = serde_json::to_string(keys)
        .map_err(|error| SecureKeyStoreError::Backend(error.to_string()))?;
    store
        .store_secret_durable(&storage_key(did), &encoded)
        .await
}

#[test]
fn birth_key_projects_to_its_device_generated_did() {
    let owner = arkret_sdk::DidCoreId::new("ak:did_core:web:controller.example").unwrap();
    let (birth, keys) = prepare_inception("https://station.example", "agent", &owner).unwrap();
    let key = SigningKey::from_bytes(&keys.binding_seed().unwrap());
    let public = arkret_sdk::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    assert_eq!(birth.did, format!("did:key:{public}"));
}
