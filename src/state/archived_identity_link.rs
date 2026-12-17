//! Frozen historical cache layout only. Current MLS traffic cannot establish
//! new links. Stored bytes carry no current disclosure authority.
use arkret_wire::{
    Base64UrlString, DeviceId, DidCoreId, DidUrl, Hash, PolicyId, RealmId, StrandId, TrustDomainId,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
pub(crate) const RETIRED_CONTENT_TYPE: &str = "application/vnd.arkret.identity-link+json";
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IdentityLinkStatus {
    Active,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum IdentityLinkResponseSigningAlgorithm {
    Ed25519,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityLink {
    pub(crate) schema: String,
    pub(crate) status: IdentityLinkStatus,
    pub(crate) pairwise_id: DidCoreId,
    pub(crate) principal_id: DidCoreId,
    pub(crate) device_id: DeviceId,
    pub(crate) realm_id: RealmId,
    pub(crate) trust_domain: TrustDomainId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "arkret_sdk::canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(crate) strand_id: Option<StrandId>,
    #[serde(
        rename = "track_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[serde(
        deserialize_with = "arkret_sdk::canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(crate) track: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "arkret_sdk::canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(crate) mls_group_id: Option<String>,
    pub(crate) mls_leaf_index: u64,
    #[serde(with = "arkret_sdk::canonical::serde_helpers::uint64_decimal")]
    pub(crate) mls_epoch: u64,
    pub(crate) response_signing_verification_method: DidUrl,
    pub(crate) response_signing_algorithm: IdentityLinkResponseSigningAlgorithm,
    pub(crate) response_signing_public_key_base64url: Base64UrlString,
    pub(crate) response_signing_public_key_digest: Hash,
    #[serde(with = "arkret_sdk::canonical::serde_helpers::canonical_timestamp")]
    pub(crate) effective_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_sdk::canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_sdk::canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub(crate) expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "arkret_sdk::canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(crate) disclosure_policy_id: Option<PolicyId>,
    pub(crate) proof: IdentityLinkProof,
}

/// Counterpart: `identity-link.schema.json#/$defs/proof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityLinkProof {
    pub(crate) verification_method: DidUrl,
    pub(crate) signature_algorithm: String,
    pub(crate) payload_digest: Hash,
    pub(crate) signature: String,
}

#[cfg(test)]
impl IdentityLink {
    pub(crate) const SCHEMA: &'static str = "ak.schema.identity_link.v1";
    pub(crate) fn canonical_proof_input(&self) -> anyhow::Result<Vec<u8>> {
        let mut value = serde_json::to_value(self)?;
        let proof = value["proof"]
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("missing historical proof"))?;
        proof.remove("payload_digest");
        proof.remove("signature");
        let mut input = b"ak.identity_link.v1\n".to_vec();
        input.extend(arkret_sdk::canonical::canonical_json_bytes(&value)?);
        Ok(input)
    }
}
