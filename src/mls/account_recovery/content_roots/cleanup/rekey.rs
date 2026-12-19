//! Author the ordinary recovery pair using the replacement's own private state.
use anyhow::{Context as _, Result, ensure};
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{ContentRecoveryBinding, ContentRecoveryInventoryEntry};
use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use arkret_sdk::{
    BlobRef, CommittedEventFullView, EventId, MlsCommitPayload, MlsGovernanceBindingPayload,
    MlsGroupStateMaterialResponseBody, MlsGroupValue, MlsMemberGroupStateMaterialReadRequestBody,
    MlsMemberRosterAuthorityReadRequestBody, MlsVerifiedLeafBinding,
    PreparedMlsRecoveryExternalCommit,
};
use arkret_wire::{MlsCommitSubmission, MlsGroupStateMaterial};
use garth::own_station_results::{HumanPcrCoverage, OwnStationHumanPcrGenesis};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::runtime::input::StateStoreHandle;
use crate::secure_key_store::SecureKeyStore;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalJournal {
    base: MlsGroupValue,
    binding: ContentRecoveryBinding,
    submission: MlsCommitSubmission,
    candidate: Vec<u8>,
}
impl Drop for ExternalJournal {
    fn drop(&mut self) {
        self.candidate.zeroize();
    }
}

struct VerifiedRoster {
    material: MlsGroupStateMaterialResponseBody,
    leaves: Vec<MlsVerifiedLeafBinding>,
    station: arkret_sdk::DidCoreId,
}

fn binding(
    coverage: &HumanPcrCoverage,
    digest: &arkret_sdk::Hash,
    base: &MlsGroupValue,
) -> ContentRecoveryBinding {
    ContentRecoveryBinding {
        replacement: coverage.inventory.replacement.clone(),
        authorization_event_ref: coverage.inventory.authorization_event_ref.clone(),
        inventory_digest: digest.clone(),
        base_group_state_ref: base.current_mls_commit_event_ref.clone(),
        expected_epoch: base.epoch,
    }
}

async fn verified_roster(
    source: &OwnStationStateClient,
    current: &MlsGroupValue,
    original: &CommittedEventFullView,
) -> Result<VerifiedRoster> {
    let request = MlsMemberRosterAuthorityReadRequestBody {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: current.effective_scope.clone(),
        target_commit_event_ref: current.current_mls_commit_event_ref.clone(),
        target_epoch: current.epoch,
        caller_actor_id: arkret_sdk::ActorId::account(source.session()?.account_id().clone()),
        cursor: None,
    };
    let mut next = request.clone();
    let mut pages = Vec::new();
    let mut cursors = std::collections::BTreeSet::new();
    loop {
        let page = source
            .self_mls_roster_authority(&next)
            .await?
            .into_value()?;
        let count = page.roster.manifest.page_count;
        ensure!(
            page.roster.page_index == pages.len() as u64 && page.roster.page_index < count,
            "recovery roster page differs from the accepted cut"
        );
        let continuation = page.roster.next_cursor.clone();
        pages.push(page);
        match continuation {
            Some(cursor) if (pages.len() as u64) < count && cursors.insert(cursor.clone()) => {
                next.cursor = Some(cursor)
            }
            None if pages.len() as u64 == count => break,
            _ => anyhow::bail!("recovery roster pagination is incomplete"),
        }
    }
    crate::mls::roster_history::verify_roster_pins(&pages).map_err(anyhow::Error::msg)?;
    let verified = arkret_sdk::VerifiedMlsMemberRoster::verify(&pages, &request)?;
    let peer = verified.peer_request();
    let manifest = &pages[0].roster.manifest;
    let genesis_request = arkret_sdk::mls_roster_genesis_material_request(peer, manifest);
    let genesis = source
        .self_mls_group_state_material(&genesis_request)
        .await?
        .into_value()?;
    let material = if current.epoch == 0 {
        genesis.clone()
    } else {
        let payload = original.event.as_mls_commit()?;
        let selector = MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            epoch: current.epoch,
            group_state_event_id: original.event.event_id.clone(),
            caller_actor_id: request.caller_actor_id.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            group_info_ref: payload.group_info_ref().clone(),
            ratchet_tree_ref: payload.ratchet_tree_ref().clone(),
            max_response_bytes: None,
        };
        source
            .self_mls_group_state_material(&selector)
            .await?
            .into_value()?
    };
    let mut recovery = std::collections::BTreeMap::new();
    for record in pages.iter().flat_map(|page| &page.roster.records) {
        if let MlsRosterRecord::Recovery { commit_event, .. } = record {
            let selector = arkret_sdk::mls_roster_recovery_material_request(record, peer)?;
            let material = source
                .self_mls_group_state_material(&selector)
                .await?
                .into_value()?;
            ensure!(
                recovery
                    .insert(commit_event.event_id.clone(), material)
                    .is_none(),
                "recovery roster repeats a base"
            );
        }
    }
    let leaves = arkret_sdk::verify_mls_current_roster_bindings(
        &request, &pages, current, original, &material, &genesis, &recovery,
    )
    .map_err(anyhow::Error::msg)?;
    source.check_session()?;
    Ok(VerifiedRoster {
        material,
        leaves,
        station: manifest.governance_station_id.clone(),
    })
}

fn governance(base: &MlsGroupValue) -> Result<MlsGovernanceBindingPayload> {
    Ok(MlsGovernanceBindingPayload::new(
        base.effective_scope.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch
            .checked_add(1)
            .context("recovery MLS epoch overflow")?,
        base.current_key_access_revision,
    )?)
}

async fn author(
    submitter: &crate::event_submit::EventSubmitter,
    base: &MlsGroupValue,
    envelope: &arkret_sdk::MlsCommitEnvelope,
    governance: MlsGovernanceBindingPayload,
    binding: ContentRecoveryBinding,
    material: &(Vec<u8>, Vec<u8>),
) -> Result<arkret_sdk::AuthoredEvent> {
    let actor = binding.replacement.actor_id.clone();
    let payload = MlsCommitPayload::new(
        base.current_mls_commit_event_ref.clone(),
        base.current_key_access_revision,
        envelope,
        governance,
        BlobRef::from_bytes(&material.0),
        BlobRef::from_bytes(&material.1),
    )?
    .with_recovery_binding(binding)?;
    let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
        arkret_sdk::event_spec::MlsCommit,
    >(base.effective_scope.clone(), actor, payload)
    .target_ref(envelope.group_id.as_str())
    .build_sdk_event("inkson")?;
    submitter.author_for_direct_submission(&operation).await
}

fn journal_key(
    coverage: &HumanPcrCoverage,
    entry: &ContentRecoveryInventoryEntry,
    digest: &arkret_sdk::Hash,
) -> Result<String> {
    // This namespace is protected by the existing durable content-history
    // checkpoint policy, including on the browser secure-store backend.
    Ok(format!(
        "content-history-checkpoint/v1/external/{}",
        arkret_canonical::canonical_sha256(&(
            &coverage.inventory.replacement,
            &coverage.inventory.authorization_event_ref,
            entry,
            digest
        ))?
    ))
}

async fn current(
    state: &StateStoreHandle,
    entry: &ContentRecoveryInventoryEntry,
) -> Result<MlsGroupValue> {
    let scope = &entry.effective_scope;
    let current = crate::mls::send_gate::read_durable_mls_current(
        &crate::mls::send_gate::MlsSendGateInput::capture(state, scope),
        scope,
    )
    .await?
    .context("recovery group current is pending")?;
    ensure!(
        current.genesis_event_ref == entry.genesis_event_ref && current.effective_scope == *scope,
        "recovery group differs from the frozen inventory"
    );
    Ok(current)
}

#[allow(clippy::too_many_arguments)]
async fn prepare_external(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    pcr: &OwnStationHumanPcrGenesis,
    coverage: &HumanPcrCoverage,
    entry: &ContentRecoveryInventoryEntry,
    digest: &arkret_sdk::Hash,
    cut: &MlsGroupValue,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    submitter: &crate::event_submit::EventSubmitter,
) -> Result<ExternalJournal> {
    let scope = &entry.effective_scope;
    let original = super::original(source, pcr, entry, &cut.current_mls_commit_event_ref).await?;
    if let Ok(payload) = original.event.as_mls_commit()
        && payload.recovery_binding().is_some_and(|b| {
            b.replacement == coverage.inventory.replacement && b.inventory_digest == *digest
        })
    {
        anyhow::bail!(
            "accepted recovery has no retained private candidate; waiting for its original recovery state"
        );
    }
    ensure!(
        state.read(|s| s.mls_checkpoint_for_scope(scope).is_none()),
        "replacement already has a local MLS checkpoint"
    );
    let roster = verified_roster(source, cut, &original).await?;
    let recovery = binding(coverage, digest, cut);
    let governance = governance(cut)?;
    let identity = crate::mls_api_helpers::ordinary_mls_identity(account.clone(), device.clone())
        .map_err(anyhow::Error::msg)?;
    let candidate = PreparedMlsRecoveryExternalCommit::prepare(
        identity,
        &original,
        &roster.material,
        cut,
        &recovery,
        &governance,
    )?;
    let material = candidate.public_group_state_bytes()?;
    let authored = author(
        submitter,
        cut,
        candidate.commit(),
        governance,
        recovery.clone(),
        &material,
    )
    .await?;
    let submission = MlsCommitSubmission {
        commit_event: authored.event().clone(),
        welcomes: Vec::new(),
        idempotency_key: arkret_wire::UuidV7::new(arkret_sdk::identifiers::uuid_v7_at(
            crate::clock::now_unix_ms(),
        ))?,
        approval_signatures: None,
        recovery_source: None,
        mls_group_state_material: Some(MlsGroupStateMaterial::from_bytes(&material.0, &material.1)),
    };
    Ok(ExternalJournal {
        base: cut.clone(),
        binding: recovery,
        submission,
        candidate: candidate.export_private_state()?.to_vec(),
    })
}

/// Prove the accepted chain extends our saved base without skipping the exact
/// candidate. A same-epoch changed revision also invalidates the old binding,
/// but a different same-epoch Commit is conflicting native evidence.
async fn chain_contains_external(
    source: &OwnStationStateClient,
    pcr: &OwnStationHumanPcrGenesis,
    entry: &ContentRecoveryInventoryEntry,
    cut: &MlsGroupValue,
    previous: &ExternalJournal,
) -> Result<bool> {
    let mut id = cut.current_mls_commit_event_ref.clone();
    let mut epoch = cut.epoch;
    ensure!(
        epoch >= previous.base.epoch,
        "recovery current epoch rolled back"
    );
    while epoch > previous.base.epoch {
        let original = super::original(source, pcr, entry, &id).await?;
        if original.event == previous.submission.commit_event {
            return Ok(true);
        }
        let payload = original.event.as_mls_commit()?;
        ensure!(
            payload.next_epoch() == epoch && payload.base_epoch().checked_add(1) == Some(epoch),
            "recovery current ancestry is inconsistent"
        );
        epoch = payload.base_epoch();
        id = payload.base_group_state_ref().clone();
    }
    ensure!(
        id == previous.base.current_mls_commit_event_ref,
        "recovery current no longer extends its verified base"
    );
    Ok(false)
}

/// The caller has durably reserved the exact private reconcile intent and
/// received the still-eligible domain refusal. No other denial can enter here.
pub(super) async fn advance(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    secure: &dyn SecureKeyStore,
    pcr: &OwnStationHumanPcrGenesis,
    coverage: &HumanPcrCoverage,
    entry: &ContentRecoveryInventoryEntry,
    digest: &arkret_sdk::Hash,
) -> Result<()> {
    let scope = &entry.effective_scope;
    let active = crate::secure_key_store::active_device_seed_scope()
        .context("active recovery endpoint unavailable")?;
    let account = &active.authority;
    let device = &active.device_id;
    let endpoint = arkret_sdk::EndpointId::Device {
        device_id: device.clone(),
    };
    let actor = arkret_sdk::ActorId::account(account.clone());
    let local_endpoint =
        arkret_sdk::MlsEndpointIdentity::human_device(account.principal_id.clone(), device.clone());
    ensure!(
        source.session()?.account_id() == account
            && coverage.inventory.replacement.actor_id == actor
            && coverage.inventory.replacement.endpoint == endpoint,
        "recovery author differs from the current replacement endpoint"
    );
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let lock = crate::mls::admission::mls_admission_authoring_lock(scope.effective_scope_key()?);
    let _guard = lock.lock().await;
    let http = source.http_client()?;
    let submitter = crate::event_submit::EventSubmitter::new(http.clone())
        .with_authority(account.clone())
        .with_state_store(state.clone());
    submitter.drain_mls_outbound().await?;
    fence.check_session_identity()?;
    source.check_session()?;
    ensure!(
        !state.read(|s| s.roster_history_frozen(scope, None)),
        "recovery roster is frozen"
    );
    if submitter
        .has_pending_mls_admission_for_realm(scope.require_realm_id()?.as_str())
        .await?
    {
        return Ok(());
    }
    let mut cut = current(state, entry).await?;
    let key = journal_key(coverage, entry, digest)?;
    let mut held = secure.read_secret_bytes_durable(&key).await?;
    // An old journal may be superseded only when the independently accepted
    // current chain proves its exact External was never accepted. Keep the
    // identical journal through transport failures and ambiguous outcomes.
    let replace = if let Some(bytes) = held.as_ref() {
        let previous: ExternalJournal = serde_json::from_slice(bytes)?;
        ensure!(
            previous.binding == binding(coverage, digest, &previous.base)
                && previous.base.effective_scope == *scope
                && previous.base.genesis_event_ref == entry.genesis_event_ref,
            "retained external recovery differs from the frozen episode"
        );
        if cut == previous.base
            || cut.current_mls_commit_event_ref == previous.submission.commit_event.event_id
        {
            false
        } else if chain_contains_external(source, pcr, entry, &cut, &previous).await? {
            return Ok(());
        } else {
            true
        }
    } else {
        true
    };
    if replace {
        let journal = prepare_external(
            source, state, pcr, coverage, entry, digest, &cut, account, device, &submitter,
        )
        .await?;
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&journal)?);
        fence.check_session_identity()?;
        source.check_session()?;
        secure
            .compare_exchange_secret_bytes_durable(
                &key,
                held.as_ref().map(|bytes| bytes.as_slice()),
                &bytes,
            )
            .await?;
        held = secure.read_secret_bytes_durable(&key).await?;
    }
    let held = held.context("external recovery candidate did not become durable")?;
    let journal: ExternalJournal = serde_json::from_slice(&held)?;
    ensure!(
        journal.binding == binding(coverage, digest, &journal.base)
            && journal.base.effective_scope == *scope
            && journal.base.genesis_event_ref == entry.genesis_event_ref,
        "retained external recovery differs from the frozen episode"
    );
    let candidate = PreparedMlsRecoveryExternalCommit::restore_private_state(
        &journal.candidate,
        &actor,
        &local_endpoint,
        &journal.binding,
        &journal.base,
    )?;
    let payload = journal.submission.commit_event.as_mls_commit()?;
    let material = candidate.public_group_state_bytes()?;
    ensure!(
        payload.commit_envelope()? == *candidate.commit()
            && payload.recovery_binding() == Some(&journal.binding)
            && payload.group_info_ref().matches_bytes(&material.0)
            && payload.ratchet_tree_ref().matches_bytes(&material.1),
        "retained External Event differs from its private candidate"
    );
    let unit = submitter.verify_publication(journal.submission.clone())?;
    fence.check_session_identity()?;
    let reference = &journal.submission.commit_event.event_id;
    if cut.current_mls_commit_event_ref != *reference {
        // A later winning cleanup or an advanced group belongs to the existing
        // verification path. Never create another External on that state.
        if cut.epoch > journal.base.epoch {
            return Ok(());
        }
        ensure!(
            cut == journal.base,
            "external recovery's frozen base changed"
        );
        match http.submit_mls_commit(&unit).await? {
            arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } => {
                ensure!(
                    commit.event_ref == *reference,
                    "external recovery accepted another original"
                );
            }
            arkret_wire::AuthoritySubmitResponseBody::Rejected { reason_code, .. } => {
                anyhow::bail!("frozen external recovery rejected by authority: {reason_code}");
            }
        }
        source.check_session()?;
        cut = current(state, entry).await?;
        if cut.current_mls_commit_event_ref != *reference {
            return Ok(());
        }
    }
    let accepted = super::original(source, pcr, entry, reference).await?;
    ensure!(
        accepted.event == journal.submission.commit_event,
        "accepted External differs from its frozen signed original"
    );
    let roster = verified_roster(source, &cut, &accepted).await?;
    let mut group = candidate.install_accepted(&accepted, roster.leaves)?;
    let secret = crate::mls::runtime::load_device_checkpoint_secret(secure, account, device)?;
    let local = state.read(|s| s.mls_checkpoint_for_scope(scope));
    if local.is_none() {
        let record = group.export_state_record()?;
        let checkpoint = encrypt_checkpoint(scope, &record, &secret, reference)?;
        let barrier = state.write(|store| {
            fence.check_session_identity()?;
            ensure!(
                store.active_authority().as_ref() == Some(account)
                    && !store.current_reset_required()
                    && store.mls_checkpoint_for_scope(scope).is_none(),
                "recovery account or local checkpoint changed"
            );
            store
                .save_signal_mls_checkpoint(scope, checkpoint)
                .map_err(anyhow::Error::msg)
        })?;
        barrier.wait().await?;
    } else {
        let local = local.context("local MLS checkpoint unavailable")?;
        ensure!(
            local.epoch == cut.epoch && local.group_state_event_id.as_ref() == Some(reference),
            "local recovery checkpoint differs from winning External"
        );
        group = crate::mls::persistence::restore_envelope(&local, &secret, local.epoch)?;
    }
    let leaves = group.verified_leaf_bindings()?;
    let local_leaf = leaves
        .iter()
        .find(|leaf| {
            leaf.actor_id == actor
                && leaf.endpoint == local_endpoint
                && leaf.device_authorize_event_id.as_ref()
                    == Some(&coverage.inventory.authorization_event_ref)
        })
        .context("winning External omitted replacement leaf")?;
    let request = arkret_sdk::MlsRemovalTargetsReadRequestBody {
        effective_scope: scope.clone(),
        genesis_event_ref: cut.genesis_event_ref.clone(),
        current_mls_commit_event_ref: reference.clone(),
        caller_actor_id: actor.clone(),
        endpoint,
        authorization_event_ref: coverage.inventory.authorization_event_ref.clone(),
        recovery_authorization_event_ref: Some(coverage.inventory.authorization_event_ref.clone()),
    };
    let response = http.self_mls_removal_targets(&request).await?;
    let (station, generation) =
        crate::mls::call::resolve_mls_governance_station(&http, scope, account).await?;
    ensure!(
        station == roster.station,
        "recovery removal governor differs from the verified roster"
    );
    arkret_sdk::verify_mls_removal_targets(
        &response,
        &request,
        &arkret_sdk::MlsRemovalTargetsContext {
            station_id: &roster.station,
            governance_generation: generation,
            public_tree_ref: &cut.public_tree_ref,
            epoch: cut.epoch,
            current_key_access_revision: cut.current_key_access_revision,
            covered_key_access_revision: cut.covered_key_access_revision,
        },
    )?;
    ensure!(
        !response.removal_leaf_indices.is_empty()
            && !response
                .removal_leaf_indices
                .contains(&local_leaf.leaf_index)
            && response.removal_leaf_indices.iter().all(|index| leaves
                .iter()
                .any(|leaf| leaf.leaf_index == *index && leaf.actor_id == actor)),
        "native recovery removal targets differ from the occupied replacement roster"
    );
    let governance = governance(&cut)?;
    let commit = group
        .remove_members_by_leaf_indices_with_governance_binding(
            &response.removal_leaf_indices,
            &governance,
        )?
        .commit;
    let material = group.pending_public_group_state_bytes(&commit, &governance)?;
    let checkpoint = encrypt_checkpoint(scope, &group.export_state_record()?, &secret, reference)?;
    let authored = author(
        &submitter,
        &cut,
        &commit,
        governance,
        binding(coverage, digest, &cut),
        &material,
    )
    .await?;
    fence.check_session_identity()?;
    ensure!(
        current(state, entry).await? == cut,
        "recovery group advanced before its Remove"
    );
    submitter
        .submit_mls_commit(
            authored,
            Vec::new(),
            device.clone(),
            Vec::new(),
            state,
            material,
            checkpoint,
        )
        .await?;
    Ok(())
}

fn encrypt_checkpoint(
    scope: &arkret_sdk::ScopeRef,
    record: &arkret_models_crypto::MlsGroupStateRecord,
    secret: &str,
    reference: &EventId,
) -> Result<garth::mls::checkpoint::MlsLocalCheckpointEnvelope> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt)?;
    let serialized = zeroize::Zeroizing::new(serde_json::to_vec(record)?);
    let mut checkpoint = garth::mls::checkpoint::encrypt_state(
        scope.effective_scope_key()?,
        &record.group_id,
        record.epoch,
        &serialized,
        secret,
        &salt,
    );
    checkpoint.group_state_event_id = Some(reference.clone());
    checkpoint.admission_epoch = record.epoch;
    Ok(checkpoint)
}
