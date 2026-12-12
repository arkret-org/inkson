//! Independently reconstruct each eligible scope's winning recovery result.
use anyhow::{Context as _, Result, ensure};
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{
    ContentCleanupInventory, ContentRecoveryBinding, ContentRecoveryInventoryEntry,
    ContentScopeCleanup,
};
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use arkret_sdk::{CommittedEventFullView, CommittedEventRef, EventId};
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
        pcr.read_original(id).await?.full()?.clone()
    } else {
        garth::own_station_results::read_window_dependency_by_event_id(source, id)
            .await?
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
        .context("winning epoch root has not been recovered locally")?;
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
            Err(error) => pending.push(format!("{}: {error:#}", entry.genesis_event_ref)),
        }
    }
    ensure!(pending.is_empty(), "{}", pending.join(", "));
    let cleanup = ContentCleanupInventory {
        inventory_digest: digest,
        scope_cleanups: results,
    };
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
