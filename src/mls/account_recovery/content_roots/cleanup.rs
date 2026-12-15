//! Independently reconstruct each eligible scope's winning recovery result.
use anyhow::{Context as _, Result, ensure};
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{
    ContentCleanupInventory, ContentEndpoint, ContentRecoveryBinding,
    ContentRecoveryInventoryEntry, ContentRecoveryScopeCleanupRequestBody,
    ContentRecoveryScopeCleanupResponseBody, ContentRecoveryScopeCleanupSelfResponseBody,
    ContentScopeCleanup, ContentScopeRetirementProof,
};
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use arkret_sdk::{CommittedEventFullView, CommittedEventRef, DidCoreId, EventId};
use garth::mls::content_roots::ContentRootVault;
use garth::own_station_results::{HumanPcrCoverage, OwnStationHumanPcrGenesis};

use crate::runtime::input::StateStoreHandle;

async fn original(
    source: &OwnStationStateClient,
    pcr: &OwnStationHumanPcrGenesis,
    entry: &ContentRecoveryInventoryEntry,
    id: &EventId,
) -> Result<CommittedEventFullView> {
    let full = if entry.effective_scope == arkret_sdk::ScopeRef::realm(pcr.realm()?.clone()) {
        pcr.read_original(id)
            .await
            .map_err(|_| anyhow::Error::new(super::UnavailableHistoryItem::Original(id.clone())))?
            .full()?
            .clone()
    } else {
        garth::own_station_results::read_window_dependency_by_event_id(source, id)
            .await
            .map_err(|_| anyhow::Error::new(super::UnavailableHistoryItem::Original(id.clone())))?
            .full()?
            .clone()
    };
    ensure!(
        full.event.event_id == *id && full.event.scope_ref == entry.effective_scope,
        "recovery Commit belongs to another scope"
    );
    Ok(full)
}

async fn rekeyed(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    pcr: &OwnStationHumanPcrGenesis,
    coverage: &HumanPcrCoverage,
    vault: &ContentRootVault<'_>,
    entry: &ContentRecoveryInventoryEntry,
    digest: &arkret_sdk::Hash,
) -> Result<ContentScopeCleanup> {
    let scope = &entry.effective_scope;
    let current = crate::mls::send_gate::read_durable_mls_current(
        &crate::mls::send_gate::MlsSendGateInput::capture(state, scope),
        scope,
    )
    .await?
    .context("group current or retirement proof pending")?;
    ensure!(
        current.genesis_event_ref == entry.genesis_event_ref && current.effective_scope == *scope,
        "group differs from inventory"
    );
    ensure!(
        current.epoch >= 2,
        "group has not finished both recovery Commits"
    );
    let mut epoch = current.epoch;
    let mut id = current.current_mls_commit_event_ref;
    let winner = loop {
        let full = original(source, pcr, entry, &id).await?;
        let commit = full.event.as_mls_commit()?;
        ensure!(
            commit.next_epoch() == epoch && commit.base_epoch().checked_add(1) == Some(epoch),
            "broken recovery epoch chain"
        );
        let expected = ContentRecoveryBinding {
            replacement: coverage.inventory.replacement.clone(),
            authorization_event_ref: coverage.inventory.authorization_event_ref.clone(),
            base_group_state_ref: commit.base_group_state_ref().clone(),
            expected_epoch: commit.base_epoch(),
            inventory_digest: digest.clone(),
        };
        if commit.recovery_binding() == Some(&expected)
            && full.event.actual_signer() == &expected.replacement.actor_id
        {
            break full;
        }
        ensure!(
            commit.base_epoch() > 0,
            "group has not finished both recovery Commits"
        );
        epoch = commit.base_epoch();
        id = commit.base_group_state_ref().clone();
    };
    let remove = winner.event.as_mls_commit()?;
    let remove_epoch = remove.next_epoch();
    let external = original(source, pcr, entry, remove.base_group_state_ref()).await?;
    let join = external.event.as_mls_commit()?;
    ensure!(
        join.next_epoch() == remove.base_epoch(),
        "winning pair differs from original recovery baseline"
    );
    for (event, payload) in [(&external.event, &join), (&winner.event, &remove)] {
        let expected = ContentRecoveryBinding {
            replacement: coverage.inventory.replacement.clone(),
            authorization_event_ref: coverage.inventory.authorization_event_ref.clone(),
            base_group_state_ref: payload.base_group_state_ref().clone(),
            expected_epoch: payload.base_epoch(),
            inventory_digest: digest.clone(),
        };
        ensure!(
            payload.recovery_binding() == Some(&expected)
                && event.actual_signer() == &expected.replacement.actor_id,
            "winning Commit differs from the native replacement and inventory"
        );
    }
    let root = vault
        .root_for_group_state(scope, &winner.event.event_id)
        .await?
        .ok_or_else(|| {
            anyhow::Error::new(super::UnavailableHistoryItem::Root {
                root: digest.clone(),
                event: winner.event.event_id.clone(),
            })
        })?;
    ensure!(
        root.root_context.genesis_event_ref == entry.genesis_event_ref
            && root.root_context.epoch == remove_epoch
            && root.root_context.cipher_suite == current.cipher_suite.as_str(),
        "root differs from winning epoch"
    );
    let backup_refs = vault
        .published_backup_refs(&root)
        .await?
        .context("native backup receipt for the winning root is pending")?;
    let mut base = root.root_context.clone();
    base.epoch = join.base_epoch();
    base.group_state_ref = join.base_group_state_ref().clone();
    let mut joined = base.clone();
    joined.epoch = join.next_epoch();
    joined.group_state_ref = external.event.event_id.clone();
    let before = crate::mls::historical_content::read_public_epoch(source, state, &base).await?;
    let middle = crate::mls::historical_content::read_public_epoch(source, state, &joined).await?;
    let after =
        crate::mls::historical_content::read_public_epoch(source, state, &root.root_context)
            .await?;
    before
        .verify_human_recovery_leaves(&middle, &after, entry, &coverage.inventory.replacement)
        .map_err(anyhow::Error::msg)?;
    Ok(ContentScopeCleanup::Rekeyed {
        state: arkret_models_crypto::content_history::RekeyedState::Rekeyed,
        effective_scope: scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        winning_commit: CommittedEventRef {
            event_id: winner.event.event_id,
            commit_id: winner.commit.commit_id,
            stream_ref: winner.commit.stream_ref,
            stream_position: winner.commit.stream_position,
        },
        remaining_old_leaf_count: 0,
        root_refs: vec![root.root_ref],
        backup_refs,
    })
}

fn decode_ed25519_key(encoded: &str) -> Result<Vec<u8>> {
    let bytes = arkret_sdk::canonical::base64url_decode(encoded)?;
    ensure!(bytes.len() == 32, "unexpected Ed25519 key length");
    Ok(bytes)
}

fn verify_retired_response(
    response: ContentRecoveryScopeCleanupSelfResponseBody,
    request: &ContentRecoveryScopeCleanupRequestBody,
    replacement: &ContentEndpoint,
    entry: &ContentRecoveryInventoryEntry,
    inventory_digest: &arkret_sdk::Hash,
    home_station_id: &DidCoreId,
    verified_at: chrono::DateTime<chrono::Utc>,
) -> Result<ContentScopeCleanup> {
    response.validate_for_request(request)?;
    let ContentRecoveryScopeCleanupResponseBody::Retired(retired) = response.delivery else {
        anyhow::bail!("retirement proof delivery is still pending");
    };
    let attestor_key = response
        .attestor_signing_key
        .as_ref()
        .context("retirement attestor signing key missing")?;
    let delivery_key = response
        .delivery_signing_key
        .as_ref()
        .context("retirement delivery signing key missing")?;
    let proof = &retired.cleanup.retirement_proof;
    let delivery = &retired.delivery_attestation;
    let delivery_ttl = delivery
        .expires_at
        .signed_duration_since(delivery.attested_at);
    ensure!(
        delivery_ttl > chrono::Duration::zero()
            && delivery_ttl <= chrono::Duration::seconds(300)
            && verified_at >= delivery.attested_at
            && verified_at < delivery.expires_at,
        "retirement delivery attestation expired or outside bounded validity window"
    );
    ensure!(
        &delivery.recipient_service_id == home_station_id,
        "retirement delivery targets another Station"
    );
    let expected_entry_digest =
        arkret_sdk::Hash::new(arkret_sdk::canonical::canonical_sha256(entry)?)?;
    let (
        proof_replacement,
        proof_digest,
        proof_entry_digest,
        proof_scope,
        proof_genesis,
        proof_sig,
    ) = match proof {
        ContentScopeRetirementProof::Removed {
            replacement,
            inventory_digest,
            inventory_entry_digest,
            effective_scope,
            genesis_event_ref,
            remaining_old_leaf_count,
            signature,
            ..
        } => {
            ensure!(
                *remaining_old_leaf_count == 0,
                "removed proof retains displaced endpoint leaves"
            );
            (
                replacement,
                inventory_digest,
                inventory_entry_digest,
                effective_scope,
                genesis_event_ref,
                signature,
            )
        }
        ContentScopeRetirementProof::Terminated {
            replacement,
            inventory_digest,
            inventory_entry_digest,
            effective_scope,
            genesis_event_ref,
            signature,
            ..
        } => (
            replacement,
            inventory_digest,
            inventory_entry_digest,
            effective_scope,
            genesis_event_ref,
            signature,
        ),
    };
    ensure!(
        proof_replacement == replacement
            && proof_digest == inventory_digest
            && *proof_entry_digest == expected_entry_digest
            && proof_scope == &entry.effective_scope
            && proof_genesis == &entry.genesis_event_ref,
        "retirement proof differs from frozen inventory entry"
    );
    let attestor_bytes = decode_ed25519_key(attestor_key.public_key_base64url.as_str())?;
    let proof_signing_bytes = proof.signing_bytes()?;
    ensure!(
        arkret_signatures::verify_detached_ed25519_signature(
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: attestor_bytes
            },
            &proof_signing_bytes,
            proof_sig.signature.as_str(),
        ),
        "retirement proof Ed25519 signature invalid"
    );
    let delivery_bytes = decode_ed25519_key(delivery_key.public_key_base64url.as_str())?;
    let delivery_signing_bytes = delivery.signing_bytes()?;
    ensure!(
        arkret_signatures::verify_detached_ed25519_signature(
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: delivery_bytes
            },
            &delivery_signing_bytes,
            delivery.signature.signature.as_str(),
        ),
        "retirement delivery attestation Ed25519 signature invalid"
    );
    Ok(ContentScopeCleanup::Retired(Box::new(retired.cleanup)))
}

async fn retired(
    source: &OwnStationStateClient,
    coverage: &HumanPcrCoverage,
    entry: &ContentRecoveryInventoryEntry,
    digest: &arkret_sdk::Hash,
) -> Result<ContentScopeCleanup> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|err| anyhow::anyhow!("getrandom nonce: {err}"))?;
    let mut delivery_challenge = [0u8; 32];
    getrandom::fill(&mut delivery_challenge)
        .map_err(|err| anyhow::anyhow!("getrandom delivery challenge: {err}"))?;
    let request = ContentRecoveryScopeCleanupRequestBody {
        authorization_event_ref: coverage.inventory.authorization_event_ref.clone(),
        inventory_digest: digest.clone(),
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        nonce_base64url: arkret_sdk::canonical::base64url_encode(nonce),
        delivery_challenge_base64url: arkret_sdk::canonical::base64url_encode(delivery_challenge),
    };
    let response = source
        .http_client()?
        .self_mls_reconcile_recovery_scope(&request)
        .await?;
    source.check_session()?;
    let home_station_id = &source.session()?.account_id().station_id;
    verify_retired_response(
        response,
        &request,
        &coverage.inventory.replacement,
        entry,
        digest,
        home_station_id,
        crate::clock::now_utc(),
    )
}

pub(super) async fn verify(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    pcr: &OwnStationHumanPcrGenesis,
    coverage: &HumanPcrCoverage,
    vault: &ContentRootVault<'_>,
) -> Result<(arkret_sdk::BlobRef, arkret_sdk::Hash)> {
    let digest = arkret_crypto::content_history::recovery_inventory_digest(&coverage.inventory)?;
    let mut results = Vec::new();
    let mut pending = Vec::new();
    for entry in &coverage.inventory.entries {
        source.check_session()?;
        match rekeyed(source, state, pcr, coverage, vault, entry, &digest).await {
            Ok(result) => results.push(result),
            Err(rekey_error) => match retired(source, coverage, entry, &digest).await {
                Ok(result) => results.push(result),
                Err(retired_error) => pending.push(format!(
                    "{}: {rekey_error:#}; retired: {retired_error:#}",
                    entry.genesis_event_ref
                )),
            },
        }
    }
    ensure!(pending.is_empty(), "{}", pending.join(", "));
    let cleanup = ContentCleanupInventory {
        inventory_digest: digest.clone(),
        scope_cleanups: results,
    };
    cleanup.validate_for_inventory(&coverage.inventory, &digest)?;
    let digest =
        arkret_crypto::content_history::recovery_cleanup_digest(&coverage.inventory, &cleanup)?;
    let bytes = arkret_sdk::canonical::canonical_json_bytes(&cleanup)?;
    let reference = arkret_sdk::BlobRef::from_bytes(&bytes);
    let received = source
        .http_client()?
        .blob_download(&reference, None)
        .await?;
    source.check_session()?;
    ensure!(
        received == bytes,
        "private cleanup evidence differs from locally verified scope results"
    );
    vault.retain_recovery_blob(&reference, &received).await?;
    Ok((reference, digest))
}

#[cfg(test)]
mod tests {
    use arkret_models_crypto::{
        ContentRecoveryScopeCleanupAuthorization, ContentRecoveryScopeCleanupPending,
        ContentRecoveryScopeCleanupResponseBody, ContentRecoveryScopeCleanupSelfResponseBody,
        ContentScopeCleanupPendingState,
    };
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn test_self_retirement(
        terminated: bool,
    ) -> (
        ContentRecoveryScopeCleanupSelfResponseBody,
        ContentRecoveryScopeCleanupRequestBody,
        ContentRecoveryScopeCleanupAuthorization,
    ) {
        let f =
            arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
                .unwrap();
        let f = &f["scope_retirement"];
        let source: ContentRecoveryScopeCleanupAuthorization =
            serde_json::from_value(f["authorization"].clone()).unwrap();
        let mut response: ContentRecoveryScopeCleanupSelfResponseBody =
            serde_json::from_value(f["self_deliveries"]["removed"].clone()).unwrap();
        let request = ContentRecoveryScopeCleanupRequestBody {
            authorization_event_ref: source.replacement.authorization_event_ref.clone(),
            inventory_digest: source.inventory_digest.clone(),
            effective_scope: source.inventory_entry.effective_scope.clone(),
            genesis_event_ref: source.inventory_entry.genesis_event_ref.clone(),
            nonce_base64url: source.nonce_base64url.clone(),
            delivery_challenge_base64url: source.delivery_challenge_base64url.clone(),
        };
        if terminated {
            let signing_key = SigningKey::from_bytes(&[0x31; 32]);
            let ContentRecoveryScopeCleanupResponseBody::Retired(mut retired) = response.delivery
            else {
                unreachable!();
            };
            let ContentScopeRetirementProof::Removed {
                replacement,
                inventory_digest,
                inventory_entry_digest,
                request_digest,
                effective_scope,
                genesis_event_ref,
                governance_station_id,
                governance_generation,
                scope_cut,
                group_state_ref,
                epoch,
                nonce_base64url,
                attested_at,
                verification_method,
                ..
            } = retired.cleanup.retirement_proof
            else {
                unreachable!();
            };
            let terminal_source_digest =
                arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(b"terminal")).unwrap();
            let mut proof = ContentScopeRetirementProof::Terminated {
                replacement,
                inventory_digest,
                inventory_entry_digest,
                request_digest,
                effective_scope,
                genesis_event_ref,
                governance_station_id,
                governance_generation,
                scope_cut,
                group_state_ref,
                epoch,
                nonce_base64url,
                attested_at,
                verification_method: verification_method.clone(),
                terminal_source_digest,
                signature: arkret_models_crypto::KeyOperationSignature {
                    kid: arkret_sdk::NonEmptyString::new(verification_method.as_str()).unwrap(),
                    signature_algorithm: Some(arkret_sdk::NonEmptyString::new("Ed25519").unwrap()),
                    signature: arkret_sdk::Base64UrlString::new(
                        arkret_sdk::canonical::base64url_encode([0u8; 64]),
                    )
                    .unwrap(),
                },
            };
            let proof_sig = signing_key.sign(&proof.signing_bytes().unwrap());
            if let ContentScopeRetirementProof::Terminated { signature, .. } = &mut proof {
                signature.signature = arkret_sdk::Base64UrlString::new(
                    arkret_sdk::canonical::base64url_encode(proof_sig.to_bytes()),
                )
                .unwrap();
            }
            let proof_digest =
                arkret_sdk::Hash::new(arkret_sdk::canonical::canonical_sha256(&proof).unwrap())
                    .unwrap();
            retired.cleanup.retirement_proof = proof;
            retired.delivery_attestation.proof_digest = proof_digest.clone();
            let deliv_sig =
                signing_key.sign(&retired.delivery_attestation.signing_bytes().unwrap());
            retired.delivery_attestation.signature.signature = arkret_sdk::Base64UrlString::new(
                arkret_sdk::canonical::base64url_encode(deliv_sig.to_bytes()),
            )
            .unwrap();
            let delivery_digest = arkret_sdk::Hash::new(
                arkret_sdk::canonical::canonical_sha256(&retired.delivery_attestation).unwrap(),
            )
            .unwrap();
            let pk_b64 = arkret_sdk::Base64UrlString::new(arkret_sdk::canonical::base64url_encode(
                signing_key.verifying_key().to_bytes(),
            ))
            .unwrap();
            response = ContentRecoveryScopeCleanupSelfResponseBody {
                delivery: ContentRecoveryScopeCleanupResponseBody::Retired(retired),
                attestor_signing_key: Some(
                    arkret_models_crypto::ContentScopeRetirementSigningKey {
                        proof_digest,
                        verification_method,
                        public_key_base64url: pk_b64.clone(),
                    },
                ),
                delivery_signing_key: Some(
                    arkret_models_crypto::ContentScopeRetirementDeliverySigningKey {
                        delivery_digest,
                        verification_method: response
                            .delivery_signing_key
                            .unwrap()
                            .verification_method,
                        public_key_base64url: pk_b64,
                    },
                ),
            };
        }
        (response, request, source)
    }

    #[test]
    fn verify_retired_response_accepts_signed_removed_and_terminated_proofs() {
        for terminated in [false, true] {
            let (response, request, source) = test_self_retirement(terminated);
            let home_station_id = source
                .replacement
                .actor_id
                .as_account_id()
                .unwrap()
                .station_id
                .clone();
            let attested_at = match &response.delivery {
                ContentRecoveryScopeCleanupResponseBody::Retired(retired) => {
                    retired.delivery_attestation.attested_at
                }
                ContentRecoveryScopeCleanupResponseBody::Pending(_) => unreachable!(),
            };
            let cleanup = verify_retired_response(
                response,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &home_station_id,
                attested_at,
            )
            .expect("valid signed retirement proof should yield ContentScopeCleanup::Retired");
            assert!(matches!(cleanup, ContentScopeCleanup::Retired(_)));
        }
    }

    #[test]
    fn verify_retired_response_rejects_pending_and_invalid_signature() {
        let (mut response, request, source) = test_self_retirement(false);
        let home_station_id = source
            .replacement
            .actor_id
            .as_account_id()
            .unwrap()
            .station_id
            .clone();
        let attested_at = match &response.delivery {
            ContentRecoveryScopeCleanupResponseBody::Retired(retired) => {
                retired.delivery_attestation.attested_at
            }
            ContentRecoveryScopeCleanupResponseBody::Pending(_) => unreachable!(),
        };
        if let ContentRecoveryScopeCleanupResponseBody::Retired(ref mut retired) = response.delivery
        {
            if let ContentScopeRetirementProof::Removed { signature, .. } =
                &mut retired.cleanup.retirement_proof
            {
                signature.signature = arkret_sdk::Base64UrlString::new(
                    arkret_sdk::canonical::base64url_encode([0x11u8; 64]),
                )
                .unwrap();
            }
        }
        assert!(
            verify_retired_response(
                response,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &home_station_id,
                attested_at,
            )
            .is_err()
        );
        let (expired_response, ..) = test_self_retirement(false);
        let expired_at = match &expired_response.delivery {
            ContentRecoveryScopeCleanupResponseBody::Retired(retired) => {
                retired.delivery_attestation.expires_at
            }
            ContentRecoveryScopeCleanupResponseBody::Pending(_) => unreachable!(),
        };
        assert!(
            verify_retired_response(
                expired_response,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &home_station_id,
                expired_at,
            )
            .is_err()
        );
        let pending = ContentRecoveryScopeCleanupSelfResponseBody {
            delivery: ContentRecoveryScopeCleanupResponseBody::Pending(
                ContentRecoveryScopeCleanupPending {
                    state: ContentScopeCleanupPendingState::Pending,
                },
            ),
            attestor_signing_key: None,
            delivery_signing_key: None,
        };
        assert!(
            verify_retired_response(
                pending,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &home_station_id,
                attested_at,
            )
            .is_err()
        );
    }
}
