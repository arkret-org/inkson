//! Exact history exchanges through accepted own-Station Events. Public leaf
//! selection, native authorization and secret custody remain separate gates.

mod idle;
mod list_titles;
pub(crate) use list_titles::cached_title as cached_list_title;
mod pending;
mod selected;
use arkret_event_draft::{EventContentEnvelopesExt as _, EventPayloadExt as _};
use arkret_models_crypto::{HistoryGrant, HistoryGrantEntry, HistoryKeySelector, HistoryRequest};
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
use arkret_sdk::{
    ActorId, CommittedEventFullView, CommittedEventRef, Event, EventKind, RealmId, ScopeRef,
};
use garth::mls::content_history::{HistoryExchangeVault, PendingHistoryRequest};
pub(crate) use idle::IdleReconciliations;
pub(crate) use selected::read_attachment_key;

use crate::runtime::input::StateStoreHandle;

fn observe_exchange(stage: &'static str, controls: usize, source: Option<&arkret_sdk::EventId>) {
    #[cfg(any(
        feature = "spec-conformance",
        all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test")
    ))]
    tracing::warn!(stage, controls, source = ?source, "history key exchange checkpoint");
    #[cfg(not(any(
        feature = "spec-conformance",
        all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test")
    )))]
    let _ = (stage, controls, source);
}

fn reference(full: &CommittedEventFullView) -> CommittedEventRef {
    CommittedEventRef {
        event_id: full.event.event_id.clone(),
        commit_id: full.commit.commit_id.clone(),
        stream_ref: full.commit.stream_ref.clone(),
        stream_position: full.commit.stream_position,
    }
}

fn require_reader(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
) -> anyhow::Result<crate::secure_key_store::ActiveDeviceSeedScope> {
    let active = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| anyhow::anyhow!("history reader has no active Device"))?;
    anyhow::ensure!(
        source.session()?.account_id() == &active.authority
            && state.read(
                |store| store.active_authority().as_ref() == Some(&active.authority)
                    && !store.current_reset_required()
            ),
        "history reader session changed"
    );
    Ok(active)
}

async fn current_endpoint(
    source: &OwnStationStateClient,
    endpoint: &arkret_models_crypto::ContentEndpoint,
) -> anyhow::Result<arkret_models_kernel::events_payloads::key_backup::ControllerBackupTrustAnchor>
{
    source.check_session()?;
    let account = endpoint
        .actor_id
        .as_account_id()
        .ok_or_else(|| anyhow::anyhow!("history Device requires complete Account"))?;
    let arkret_sdk::EndpointId::Device { device_id } = &endpoint.endpoint else {
        anyhow::bail!("history Device native source unavailable");
    };
    let outcome =
        crate::transport::keys::query_keys(&source.http_client()?, account, device_id.as_str())
            .await?;
    let current =
        arkret_models_kernel::events_payloads::key_backup::resolve_controller_backup_trust_anchor(
            &outcome, account, device_id,
        )?;
    anyhow::ensure!(
        current.authorize_event_id == endpoint.authorization_event_ref,
        "history endpoint native authorization is no longer current"
    );
    source.check_session()?;
    Ok(current)
}

pub(crate) async fn context_for(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    scope: &ScopeRef,
    epoch: u64,
    group_state: &arkret_sdk::EventId,
) -> anyhow::Result<arkret_models_crypto::ContentRootContext> {
    require_reader(source, state)?;
    let current = crate::mls::send_gate::read_durable_mls_current(
        &crate::mls::send_gate::MlsSendGateInput::capture(state, scope),
        scope,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("history has no accepted MLS group"))?;
    anyhow::ensure!(epoch <= current.epoch, "history epoch exceeds current");
    crate::mls::content_roots::resolve_public_root_context(
        source,
        scope,
        &current.genesis_event_ref,
        epoch,
        group_state,
        current.cipher_suite.as_str(),
    )
    .await
}

pub(super) async fn publish(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    event: &Event,
) -> anyhow::Result<()> {
    let active = require_reader(source, state)?;
    anyhow::ensure!(
        event.actor_id == ActorId::account(active.authority.clone()),
        "history publisher differs"
    );
    let authored = arkret_sdk::AuthoredEvent::from_verified_with_digest_suite(
        event.clone(),
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    crate::event_submit::EventSubmitter::new(source.http_client()?)
        .with_state_store(state.clone())
        .with_authority(active.authority)
        .submit_signed_sdk_events_in_order(&[authored])
        .await?;
    source.check_session()?;
    Ok(())
}

/// Called only after a verified history/current transaction is durable. Each
/// control hint is read again through the live native original boundary.
pub(crate) async fn reconcile(
    source: &OwnStationStateClient,
    state: &StateStoreHandle,
    realm: &RealmId,
    snapshot: &crate::realm_events_engine::OwnRealmSnapshot,
    pages: &[garth::own_station_results::OwnStationScanPage],
) -> anyhow::Result<()> {
    let active = require_reader(source, state)?;
    let actor = ActorId::account(active.authority.clone());
    let endpoint = arkret_sdk::EndpointId::Device {
        device_id: active.device_id.clone(),
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let vault = HistoryExchangeVault::new(secure.as_ref(), &actor, &endpoint);
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    if state.read(|store| store.roster_history_frozen(&scope, None)) {
        return Ok(());
    }
    pending::expire_request(&vault, &scope, crate::clock::now_utc()).await?;
    let (cache, originals, mut controls) = state.read(|store| {
        (
            store.historical_content_rosters.clone(),
            store.encrypted_originals_for(realm.as_str()),
            store.history_control_originals(realm),
        )
    });
    anyhow::ensure!(
        &snapshot.value()?.realm_id == realm,
        "history current Realm differs"
    );
    let input = idle::Input::capture(source, state, snapshot, &originals)?;
    let Some(completed) = cache
        .idle_history_exchanges
        .begin(realm, &input, controls.is_empty())
    else {
        return Ok(());
    };
    let suffix = if controls.is_empty() {
        idle::message_suffix(&input, snapshot, pages, &originals)?
    } else {
        None
    };
    let incremental = suffix
        .as_ref()
        .is_some_and(|(prior, _)| completed.as_ref() == Some(prior));
    observe_exchange("accepted_controls_loaded", controls.len(), None);
    let mut missing = false;
    let mut cut = None::<CommittedEventRef>;
    let mut key_originals = Vec::new();
    for event in originals.iter().filter(|event| event.scope_ref == scope) {
        // Plain text is retained for presentation. Only an encrypted carrier
        // or an attachment key slot can participate in a history exchange.
        if event.event_content_envelopes()?.is_empty()
            && selected::plain_attachment_paths(event)?.is_empty()
        {
            continue;
        }
        key_originals.push(event);
        // These live pages already crossed native scan, signer and durable
        // checkpoint verification in this session. Never use a retained row
        // or a subscription hint as an independent original.
        let dependency;
        let full = if let Some(full) = suffix
            .as_ref()
            .and_then(|(_, added)| added.get(&event.event_id))
        {
            source.check_session()?;
            *full
        } else if incremental {
            continue;
        } else {
            dependency = garth::own_station_results::read_window_dependency_by_event_id(
                source,
                &event.event_id,
            )
            .await?;
            dependency.full()?
        };
        anyhow::ensure!(
            full.event == *event,
            "retained history differs from its native original"
        );
        let source_ref = reference(full);
        for path in selected::paths(
            source,
            state,
            &vault,
            &active.authority,
            &active.device_id,
            full,
        )
        .await?
        {
            if selected::held(
                source,
                state,
                &vault,
                &active.authority,
                &active.device_id,
                full,
                &path,
            )
            .await
            .is_err()
            {
                missing = true;
                if cut
                    .as_ref()
                    .is_none_or(|old| old.stream_position < source_ref.stream_position)
                {
                    cut = Some(source_ref.clone());
                }
            }
        }
    }
    let lists = list_titles::catalog(realm, &snapshot.value()?.current_state_entries);
    let missing_lists =
        list_titles::missing(state, realm, &lists, &active, secure.as_ref(), &vault).await;
    if !missing && missing_lists.as_ref().is_ok_and(Vec::is_empty) && controls.is_empty() {
        // A concurrent new original/key/current input must get its own pass.
        let latest = state.read(|store| store.encrypted_originals_for(realm.as_str()));
        if idle::Input::capture(source, state, snapshot, &latest)? == input {
            cache.idle_history_exchanges.finish(realm, input);
        }
        return Ok(());
    }
    let current = crate::mls::send_gate::read_durable_mls_current(
        &crate::mls::send_gate::MlsSendGateInput::capture(state, &scope),
        &scope,
    )
    .await?;
    let Some(current) = current else {
        return Ok(());
    };
    let context = context_for(
        source,
        state,
        &scope,
        current.epoch,
        &current.current_mls_commit_event_ref,
    )
    .await?;
    let roster = crate::mls::historical_content::read_public_epoch(source, state, &context).await?;
    let recipient = roster
        .content_endpoint_for_device(&actor, &active.device_id)
        .map_err(anyhow::Error::msg)?;
    current_endpoint(source, &recipient).await?;
    let title_requests = async {
        let missing_lists = missing_lists?;
        if missing_lists.is_empty() {
            return Ok::<_, anyhow::Error>(());
        }
        let dependency = garth::own_station_results::read_window_dependency_by_event_id(
            source,
            &current.current_mls_commit_event_ref,
        )
        .await?;
        let group_cut = reference(dependency.full()?);
        for ids in missing_lists.chunks(32) {
            list_titles::request(
                source, state, &vault, &scope, &recipient, ids, &group_cut, &controls,
            )
            .await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = title_requests {
        tracing::warn!(%error, "current List title request deferred");
        require_reader(source, state)?;
    }
    if missing && let Some(cut) = cut {
        let mut old = vault.request(&scope).await?;
        if let Some(previous) = &old
            && previous.has_private_key()
            && previous.event().as_mls_history_request()?.recipient != recipient
        {
            vault
                .consume_request(&scope, &previous.event().event_id)
                .await?;
            old = None;
        }
        let pending = if let Some(old) = old.filter(|old| {
            old.has_private_key()
                && old.event().as_mls_history_request().is_ok_and(|request| {
                    request.recipient == recipient
                        && request.history_cut.stream_position >= cut.stream_position
                        && request
                            .validate_at(old.event().created_at, crate::clock::now_utc())
                            .is_ok()
                })
        }) {
            old
        } else {
            let keys = arkret_crypto::hpke::generate_x25519_keypair()?;
            let payload = HistoryRequest {
                current_list_space_ids: None,
                recipient: recipient.clone(),
                recipient_hpke_key_base64url: arkret_sdk::canonical::base64url_encode(
                    keys.public_key(),
                ),
                history_cut: cut,
                expires_at: crate::clock::now_utc_millis() + jiff::SignedDuration::from_secs(900),
            };
            let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
                arkret_sdk::event_spec::MlsHistoryRequest,
            >(scope.clone(), actor.clone(), payload)
            .build_sdk_event("inkson")?;
            let authored = crate::event_submit::EventSubmitter::new(source.http_client()?)
                .with_state_store(state.clone())
                .with_authority(active.authority.clone())
                .author_for_direct_submission(&operation)
                .await?;
            vault
                .freeze_request(
                    PendingHistoryRequest::new(authored.event().clone(), keys.private_key())?,
                    crate::clock::now_utc(),
                )
                .await?
        };
        publish(source, state, pending.event()).await?;
    }
    controls.sort_by_key(|control| control.commit.stream_position);
    for control in controls.iter().filter(|control| {
        control.commit.stream_ref
            == arkret_sdk::StreamRef::Realm {
                realm_id: realm.clone(),
            }
    }) {
        let dependency = garth::own_station_results::read_window_dependency_by_event_id(
            source,
            &control.event.event_id,
        )
        .await?;
        let full = dependency.full()?;
        anyhow::ensure!(full == control, "history control original differs");
        match full.event.kind {
            EventKind::MlsHistoryRequest => {
                let request = full.event.as_mls_history_request()?;
                if request.recipient == recipient {
                    if let Some(ids) = &request.current_list_space_ids {
                        pending::expire_request(
                            &vault.for_list_selection(ids),
                            &scope,
                            crate::clock::now_utc(),
                        )
                        .await?;
                    }
                    continue;
                }
                if request.current_list_space_ids.is_none() && full.event.actor_id == actor {
                    continue;
                }
                let target = arkret_sdk::WireResourceSelector::realm(realm.clone());
                let preview = crate::current_projection::local_authorization_preview(
                    &snapshot.value()?.current_state_entries,
                    &actor,
                    EventKind::MlsHistoryGrant.as_str(),
                    &target,
                    crate::clock::now_utc(),
                );
                source.check_session()?;
                if preview.is_none() {
                    continue;
                }
                if request
                    .validate_at(full.event.created_at, crate::clock::now_utc())
                    .is_err()
                {
                    continue;
                }
                // Public current roster attribution is independent of the
                // backend's current native read and disclosure qualification.
                if roster.content_endpoint(&full.event).ok().as_ref() != Some(&request.recipient) {
                    continue;
                }
                if matches!(
                    request.recipient.endpoint,
                    arkret_sdk::EndpointId::Device { .. }
                ) {
                    current_endpoint(source, &request.recipient).await?;
                }
                // The accepted request and exact public runtime leaf select
                // the recipient without disclosing its private control PCR.
                // Grant admission atomically rechecks its current native key,
                // readable interval and every selected original before fanout.
                if request.current_list_space_ids.is_some() {
                    if let Err(error) = list_titles::grant(
                        source,
                        state,
                        &vault,
                        realm,
                        &lists,
                        &full.event,
                        &request,
                        &controls,
                    )
                    .await
                    {
                        tracing::warn!(%error, "current List title grant deferred");
                        require_reader(source, state)?;
                    }
                    continue;
                }
                for &event in &key_originals {
                    let original = garth::own_station_results::read_window_dependency_by_event_id(
                        source,
                        &event.event_id,
                    )
                    .await?;
                    let original = original.full()?;
                    if original.commit.stream_position > request.history_cut.stream_position {
                        continue;
                    }
                    let paths = selected::paths(
                        source,
                        state,
                        &vault,
                        &active.authority,
                        &active.device_id,
                        original,
                    )
                    .await?;
                    if paths.is_empty() {
                        continue;
                    }
                    let selectors: Vec<_> = paths
                        .iter()
                        .map(|path| HistoryKeySelector::ContentKey {
                            source_event_ref: event.event_id.clone(),
                            content_path: path.clone(),
                        })
                        .collect();
                    if let Some(frozen) = vault
                        .frozen_grant(&full.event.event_id, &selectors, None)
                        .await?
                    {
                        if !controls
                            .iter()
                            .any(|accepted| accepted.event.event_id == frozen.event_id)
                        {
                            publish(source, state, &frozen).await?;
                        }
                        continue;
                    }
                    let mut grant = HistoryGrant {
                        sealed_list_titles_base64url: None,
                        recipient: request.recipient.clone(),
                        recipient_hpke_key_base64url: request.recipient_hpke_key_base64url.clone(),
                        recipient_key_event_ref: full.event.event_id.clone(),
                        history_cut: request.history_cut.clone(),
                        expires_at: request.expires_at,
                        entries: vec![],
                    };
                    let mut complete = true;
                    for (path, selector) in paths.iter().zip(&selectors) {
                        let key = match selected::held(
                            source,
                            state,
                            &vault,
                            &active.authority,
                            &active.device_id,
                            original,
                            path,
                        )
                        .await
                        {
                            Ok(key) => key,
                            Err(_) => {
                                complete = false;
                                break;
                            }
                        };
                        let sealed = arkret_crypto::content_history::seal_history_key(
                            &grant,
                            selector,
                            &key.key()?,
                        )?;
                        grant.entries.push(HistoryGrantEntry {
                            selector: selector.clone(),
                            sealed_key_base64url: sealed,
                        });
                    }
                    if !complete {
                        continue;
                    }
                    grant.validate_for_request(&full.event.event_id, &request)?;
                    let operation = crate::operation::TypedOperationBuilder::new_for_actor::<
                        arkret_sdk::event_spec::MlsHistoryGrant,
                    >(scope.clone(), actor.clone(), grant)
                    .build_sdk_event("inkson")?;
                    let authored = crate::event_submit::EventSubmitter::new(source.http_client()?)
                        .with_state_store(state.clone())
                        .with_authority(active.authority.clone())
                        .author_for_direct_submission(&operation)
                        .await?;
                    let frozen = vault
                        .frozen_grant(&full.event.event_id, &selectors, Some(authored.event()))
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("history grant custody missing"))?;
                    publish(source, state, &frozen).await?;
                }
            }
            EventKind::MlsHistoryGrant => {
                let grant = full.event.as_mls_history_grant()?;
                if grant.recipient != recipient {
                    continue;
                }
                if grant.expires_at <= crate::clock::now_utc() {
                    continue;
                }
                if grant.sealed_list_titles_base64url.is_some() {
                    match list_titles::receive(
                        source,
                        state,
                        realm,
                        &lists,
                        &grant,
                        &vault,
                        secure.as_ref(),
                    )
                    .await
                    {
                        Ok(true) => cache.note_keys_changed(),
                        Ok(false) => {}
                        Err(error) => {
                            tracing::warn!(%error, "current List title receipt deferred");
                            require_reader(source, state)?;
                        }
                    }
                    continue;
                }
                let Some(pending) = vault.request(&scope).await? else {
                    continue;
                };
                if pending.event().event_id != grant.recipient_key_event_ref
                    || !pending.has_private_key()
                {
                    continue;
                }
                let request_original =
                    garth::own_station_results::read_window_dependency_by_event_id(
                        source,
                        &grant.recipient_key_event_ref,
                    )
                    .await?;
                anyhow::ensure!(
                    request_original.full()?.event == *pending.event(),
                    "history request original differs from local custody"
                );
                grant.validate_for_request(
                    &pending.event().event_id,
                    &pending.event().as_mls_history_request()?,
                )?;
                // Parents precede children regardless of entry order.
                let mut entries: Vec<_> = grant.entries.iter().collect();
                entries.sort_by_key(|entry| match &entry.selector {
                    HistoryKeySelector::ContentKey { content_path, .. } => {
                        content_path.matches('/').count()
                    }
                    _ => usize::MAX,
                });
                for entry in entries {
                    let HistoryKeySelector::ContentKey {
                        source_event_ref,
                        content_path,
                    } = &entry.selector
                    else {
                        continue;
                    };
                    let original = garth::own_station_results::read_window_dependency_by_event_id(
                        source,
                        source_event_ref,
                    )
                    .await?;
                    let full = original.full()?;
                    anyhow::ensure!(
                        full.event.scope_ref == scope
                            && full.commit.stream_ref == grant.history_cut.stream_ref
                            && full.commit.stream_position <= grant.history_cut.stream_position,
                        "granted source exceeds exact scope/cut"
                    );
                    let key = pending.open_entry(&grant, entry, crate::clock::now_utc())?;
                    let before = current_endpoint(source, &recipient).await?;
                    let retained = selected::verify(
                        source,
                        state,
                        &vault,
                        &active.authority,
                        &active.device_id,
                        full,
                        content_path,
                        &key,
                    )
                    .await?;
                    require_reader(source, state)?;
                    original.full()?;
                    anyhow::ensure!(
                        current_endpoint(source, &recipient).await? == before,
                        "history native recipient changed across selected-key verification"
                    );
                    let known = vault
                        .read_key(source_event_ref, content_path)
                        .await?
                        .is_some();
                    vault.retain_key(&retained).await?;
                    if !known {
                        cache.note_keys_changed();
                        observe_exchange(
                            "selected_key_durable",
                            controls.len(),
                            Some(source_event_ref),
                        );
                    }
                }
            }
            _ => {}
        }
    }
    pending::expire_request(&vault, &scope, crate::clock::now_utc()).await?;
    require_reader(source, state)?;
    Ok(())
}
