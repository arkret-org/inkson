//! Independently reconstruct each eligible scope's winning recovery result.
use anyhow::{Context as _, Result, ensure};
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{
    ContentCleanupInventory, ContentEndpoint, ContentRecoveryBinding,
    ContentRecoveryInventoryEntry, ContentRecoveryScopeCleanupAuthorization,
    ContentRecoveryScopeCleanupRequestBody, ContentRecoveryScopeCleanupSelfDelivery,
    ContentRecoveryScopeCleanupSelfResponseBody, ContentScopeCleanup, ContentScopeRetirementProof,
};
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use arkret_sdk::{CommittedEventFullView, CommittedEventRef, DidCoreId, EventId};
use garth::mls::content_roots::ContentRootVault;
use garth::own_station_results::{HumanPcrCoverage, OwnStationHumanPcrGenesis};

use crate::runtime::input::StateStoreHandle;

mod rekey;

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
    vault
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
    verified_at: arkret_canonical::Timestamp,
) -> Result<ContentScopeCleanup> {
    response.validate_for_request(request)?;
    let ContentRecoveryScopeCleanupSelfDelivery::Retired(retired) = response.delivery else {
        anyhow::bail!("retirement proof delivery is still pending");
    };
    let attestor_key = response
        .attestor_signing_key
        .as_ref()
        .context("retirement attestor signing key missing")?;
    let proof = &retired.cleanup.retirement_proof;
    ensure!(
        replacement
            .actor_id
            .as_account_id()
            .is_some_and(|account| &account.station_id == home_station_id),
        "retirement proof targets another Station"
    );
    let proof_attested_at = match proof {
        ContentScopeRetirementProof::Removed { attested_at, .. }
        | ContentScopeRetirementProof::Terminated { attested_at, .. } => *attested_at,
    };
    ensure!(
        arkret_wire::ProtocolTimeToleranceScenario::ContentRetirement
            .accepts_at(proof_attested_at, verified_at),
        "retirement proof exceeds the allowed clock skew"
    );
    proof.validate_binding(replacement, entry, inventory_digest)?;
    let (proof_sig, intent) = match proof {
        ContentScopeRetirementProof::Removed {
            signature,
            request_digest,
            ..
        }
        | ContentScopeRetirementProof::Terminated {
            signature,
            request_digest,
            ..
        } => (signature, request_digest),
    };
    ensure!(
        *intent
            == ContentRecoveryScopeCleanupAuthorization::intent_digest_for(
                replacement,
                inventory_digest,
                entry,
                &request.nonce_base64url,
            )?,
        "retirement proof differs from the reserved cleanup intent"
    );
    let attestor_bytes = decode_ed25519_key(attestor_key.public_key_base64url.as_str())?;
    let proof_signing_bytes = proof.signing_bytes()?;
    ensure!(
        arkret_signatures::verify_detached_ed25519_signature(
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: attestor_bytes
            },
            &proof_signing_bytes,
            proof_sig.as_str(),
        ),
        "retirement proof Ed25519 signature invalid"
    );
    Ok(ContentScopeCleanup::Retired(Box::new(retired.cleanup)))
}

enum Retirement {
    Verified(ContentScopeCleanup),
    StillEligible,
}

// Only this operation's typed refusal may start the ordinary rekey path.
// Errors from reserving the intent, session checks or verifying a proof
// must stay pending even if a nested error carries an identical status.
fn still_eligible(error: &arkret_sdk::http_client::Error) -> bool {
    matches!(
        error,
        arkret_sdk::http_client::Error::Api { status: 409, .. }
    ) && error.error_code() == Some(arkret_wire::ErrorCode::FailedPrecondition)
}

async fn retired(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    coverage: &HumanPcrCoverage,
    entry: &ContentRecoveryInventoryEntry,
    digest: &arkret_sdk::Hash,
) -> Result<Retirement> {
    source.check_session()?;
    let account = source.session()?.account_id().clone();
    let (request, durable) = state.write(|store| {
        store.reserve_recovery_scope_intent(&account, &coverage.inventory, entry, digest)
    })?;
    durable.wait().await?;
    source.check_session()?;
    let response = source
        .http_client()?
        .self_mls_reconcile_recovery_scope(&request)
        .await;
    source.check_session()?;
    let response = match response {
        Err(error) if still_eligible(&error) => return Ok(Retirement::StillEligible),
        other => other?,
    };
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
    .map(Retirement::Verified)
}

fn require_all_scopes(mut pending: Vec<anyhow::Error>) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let count = pending.len();
    // Keep a typed cause for the recovery panel even when multiple groups
    // are pending. No partial inventory is eligible for publication.
    let index = pending
        .iter()
        .position(|error| error.is::<super::UnavailableHistoryItem>())
        .unwrap_or(0);
    Err(pending
        .swap_remove(index)
        .context(format!("{count} recovery scopes pending")))
}

pub(super) async fn verify(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    pcr: &OwnStationHumanPcrGenesis,
    coverage: &HumanPcrCoverage,
    vault: &ContentRootVault<'_>,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
) -> Result<(arkret_sdk::BlobRef, arkret_sdk::Hash)> {
    let digest = arkret_crypto::content_history::recovery_inventory_digest(&coverage.inventory)?;
    let mut results = Vec::new();
    let mut pending = Vec::new();
    for entry in &coverage.inventory.entries {
        source.check_session()?;
        match rekeyed(source, state, pcr, coverage, vault, entry, &digest).await {
            Ok(result) => results.push(result),
            Err(rekey_error) => match retired(source, state, coverage, entry, &digest).await {
                Ok(Retirement::Verified(result)) => results.push(result),
                Ok(Retirement::StillEligible) => {
                    let advanced =
                        rekey::advance(source, state, secure, pcr, coverage, entry, &digest).await;
                    let result = match advanced {
                        Ok(_) => rekeyed(source, state, pcr, coverage, vault, entry, &digest).await,
                        Err(error) => Err(error),
                    };
                    match result {
                        Ok(result) => results.push(result),
                        Err(error) => pending.push(error.context(format!(
                            "{}: ordinary rekey pending",
                            entry.genesis_event_ref
                        ))),
                    }
                }
                Err(retired_error) => pending.push(rekey_error.context(format!(
                    "{}: retirement pending: {retired_error:#}",
                    entry.genesis_event_ref
                ))),
            },
        }
    }
    require_all_scopes(pending)?;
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
        ContentRecoveryScopeCleanupPending, ContentScopeCleanupPendingState,
    };

    use super::*;

    #[test]
    fn recovery_scope_ordinary_rekey_requires_typed_eligibility_refusal() {
        use arkret_sdk::http_client::Error;
        let api = |status, code| Error::Api {
            status,
            error: Box::new(arkret_sdk::Problem::from_code(code, "failed_precondition")),
            retry_after: None,
        };
        assert!(still_eligible(&api(409, "failed_precondition")));
        for status in [401, 403, 404, 503] {
            assert!(!still_eligible(&api(status, "failed_precondition")));
        }
        assert!(!still_eligible(&api(409, "not_found")));
        assert!(!still_eligible(&Error::Http(
            "409 failed_precondition".into()
        )));
    }

    #[test]
    fn recovery_scope_partial_cleanup_preserves_missing_material() {
        let (_, request, _) = test_self_retirement(false);
        let missing = super::super::UnavailableHistoryItem::Original(request.genesis_event_ref);
        let error = require_all_scopes(vec![
            anyhow::anyhow!("other scope pending"),
            anyhow::Error::new(missing).context("rekey pending"),
        ])
        .unwrap_err();
        assert!(error.is::<super::super::UnavailableHistoryItem>());
        require_all_scopes(Vec::new()).unwrap();
    }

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
        let state = if terminated { "terminated" } else { "removed" };
        let original = &f["self_deliveries"][state];
        let response = serde_json::from_value(serde_json::json!({
            "delivery": { "cleanup": original["delivery"]["cleanup"] },
            "attestor_signing_key": original["attestor_signing_key"],
        }))
        .unwrap();
        let request = ContentRecoveryScopeCleanupRequestBody {
            authorization_event_ref: source.replacement.authorization_event_ref.clone(),
            inventory_digest: source.inventory_digest.clone(),
            effective_scope: source.inventory_entry.effective_scope.clone(),
            genesis_event_ref: source.inventory_entry.genesis_event_ref.clone(),
            nonce_base64url: source.nonce_base64url.clone(),
        };
        (response, request, source)
    }

    #[test]
    fn verify_retired_response_accepts_signed_removed_and_terminated_proofs() {
        for terminated in [false, true] {
            let (response, request, source) = test_self_retirement(terminated);
            let cleanup = verify_retired_response(
                response,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &source
                    .replacement
                    .actor_id
                    .as_account_id()
                    .unwrap()
                    .station_id,
                source.expires_at,
            )
            .expect("valid signed retirement proof should yield ContentScopeCleanup::Retired");
            assert!(matches!(cleanup, ContentScopeCleanup::Retired(_)));
        }
    }

    #[test]
    fn retirement_proof_observation_uses_the_registered_clock_bound() {
        for terminated in [false, true] {
            let (response, request, source) = test_self_retirement(terminated);
            let ContentRecoveryScopeCleanupSelfDelivery::Retired(retired) = &response.delivery
            else {
                panic!("expected retirement proof")
            };
            let observed = match &retired.cleanup.retirement_proof {
                ContentScopeRetirementProof::Removed { attested_at, .. }
                | ContentScopeRetirementProof::Terminated { attested_at, .. } => *attested_at,
            };
            for (ahead_ms, accepted) in [(30_000, true), (30_001, false)] {
                let result = verify_retired_response(
                    response.clone(),
                    &request,
                    &source.replacement,
                    &source.inventory_entry,
                    &source.inventory_digest,
                    &source
                        .replacement
                        .actor_id
                        .as_account_id()
                        .unwrap()
                        .station_id,
                    observed - jiff::SignedDuration::from_millis(ahead_ms),
                );
                assert_eq!(result.is_ok(), accepted);
            }
        }
    }

    #[test]
    fn verify_retired_response_rejects_pending_and_invalid_signature() {
        let (mut response, request, source) = test_self_retirement(false);
        if let ContentRecoveryScopeCleanupSelfDelivery::Retired(ref mut retired) = response.delivery
            && let ContentScopeRetirementProof::Removed { signature, .. } =
                &mut retired.cleanup.retirement_proof
        {
            *signature = arkret_sdk::Base64UrlString::new(arkret_sdk::canonical::base64url_encode(
                [0x11u8; 64],
            ))
            .unwrap();
            // Keep the projected digest valid so this exercises signature verification.
            response.attestor_signing_key.as_mut().unwrap().proof_digest = arkret_sdk::Hash::new(
                arkret_sdk::canonical::canonical_sha256(&retired.cleanup.retirement_proof).unwrap(),
            )
            .unwrap();
        }
        response.validate_for_request(&request).unwrap();
        assert!(
            verify_retired_response(
                response,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &source
                    .replacement
                    .actor_id
                    .as_account_id()
                    .unwrap()
                    .station_id,
                source.expires_at,
            )
            .is_err()
        );
        let (mut wrong_digest, ..) = test_self_retirement(false);
        wrong_digest
            .attestor_signing_key
            .as_mut()
            .unwrap()
            .proof_digest = source.inventory_digest.clone();
        assert!(
            verify_retired_response(
                wrong_digest,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &source
                    .replacement
                    .actor_id
                    .as_account_id()
                    .unwrap()
                    .station_id,
                source.expires_at,
            )
            .is_err()
        );
        let pending = ContentRecoveryScopeCleanupSelfResponseBody {
            delivery: ContentRecoveryScopeCleanupSelfDelivery::Pending(
                ContentRecoveryScopeCleanupPending {
                    state: ContentScopeCleanupPendingState::Pending,
                },
            ),
            attestor_signing_key: None,
        };
        assert!(
            verify_retired_response(
                pending,
                &request,
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
                &source
                    .replacement
                    .actor_id
                    .as_account_id()
                    .unwrap()
                    .station_id,
                source.expires_at,
            )
            .is_err()
        );
    }
}
