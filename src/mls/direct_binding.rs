//! Confirm the existing Direct Conversation once after exact-pair MLS admission.

/// Test-feature diagnostics contain fixed stage/outcome values only.
pub(crate) fn diagnostic_stage(stage: &'static str, outcome: &'static str) {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(stage, outcome, "Direct binding stage diagnostic");
    #[cfg(not(feature = "wasm-localstorage-secrets-test"))]
    let _ = (stage, outcome);
}

fn diagnostic_provisional(
    initial_present: bool,
    admission: arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission,
) {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    {
        use arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission;
        let peer_admission = match admission {
            DirectConversationPeerMlsAdmission::Missing => "missing",
            DirectConversationPeerMlsAdmission::Pending => "pending",
            DirectConversationPeerMlsAdmission::RepairRequired => "repair_required",
            DirectConversationPeerMlsAdmission::Durable => "durable",
        };
        tracing::warn!(
            initial_present,
            peer_admission,
            "Direct provisional stage diagnostic"
        );
    }
    #[cfg(not(feature = "wasm-localstorage-secrets-test"))]
    let _ = (initial_present, admission);
}

fn diagnostic_result<T, E>(
    stage: &'static str,
    result: Result<T, E>,
    success: &'static str,
    failure: &'static str,
) -> Result<T, E> {
    diagnostic_stage(stage, if result.is_ok() { success } else { failure });
    result
}

/// Read the last verified exact-pair binding for display and encryption.
pub(crate) fn message_authority(
    store: &crate::state::LocalStateStore,
    realm: &str,
    actor: &arkret_sdk::ActorId,
) -> Option<arkret_sdk::EventId> {
    store
        .direct_message_context(realm, actor)
        .map(|context| context.authority_event_ref)
}

static QUERY_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Complete producer-signed Direct authority before the Commit is addressed.
/// The caller supplies a nonce-verified genesis and its own Station's resolver.
pub(crate) fn mls_authoring_intent(
    intent: &crate::operation::EventIntent,
    genesis: &arkret_sdk::Event,
    outcome: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
) -> anyhow::Result<crate::operation::EventIntent> {
    use arkret_sdk::direct_conversation::DirectConversationResolveResponseBody;
    outcome.validate_shape()?;
    let realm = intent
        .realm_id_opt()
        .ok_or_else(|| anyhow::anyhow!("Direct MLS requires a Realm"))?;
    anyhow::ensure!(
        intent.kind() == &arkret_sdk::EventKind::MlsCommit
            && matches!(intent.scope_ref(), arkret_sdk::ScopeRef::Realm { realm_id } if realm_id == realm)
            && intent.executed_by().is_none()
            && genesis.kind == arkret_sdk::EventKind::RealmCreate
            && genesis.scope_ref == arkret_sdk::ScopeRef::RealmGenesis
            && genesis.require_realm_id()? == *realm
            && arkret_sdk::RealmId::from_event_id(&genesis.event_id) == *realm,
        "Direct MLS authoring and verified genesis differ"
    );
    let payload: arkret_sdk::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.payload)?)?;
    anyhow::ensure!(
        payload.object.purpose == arkret_sdk::RealmPurpose::DirectConversation,
        "Direct MLS requires Direct genesis"
    );
    let coordinates = outcome
        .coordinates()
        .ok_or_else(|| anyhow::anyhow!("Direct MLS coordinates are unavailable"))?;
    anyhow::ensure!(
        coordinates.realm_id == *realm,
        "Direct MLS resolver names another Realm"
    );
    let (source, reference) = match outcome {
        DirectConversationResolveResponseBody::Provisional { .. } => {
            anyhow::ensure!(
                outcome.provisional_history_send_allowed(),
                "Direct founding completion only permits its first binding confirmation"
            );
            anyhow::ensure!(
                intent.actor_id() == &genesis.actor_id,
                "only the Direct founder may author provisional MLS"
            );
            (
                arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1,
                genesis.event_id.clone(),
            )
        }
        DirectConversationResolveResponseBody::Found { .. } => (
            arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_PARTICIPANT_V1,
            coordinates
                .binding_event_ref
                .clone()
                .ok_or_else(|| anyhow::anyhow!("Direct binding is unavailable"))?,
        ),
        _ => anyhow::bail!("Direct MLS current authority is not ready"),
    };
    participant_authoring_intent(
        intent,
        arkret_wire::AuthoritySourceId::from_wire(source)
            .ok_or_else(|| anyhow::anyhow!("unknown Direct participant source"))?,
        &reference,
    )
}

pub(crate) fn participant_authoring_intent(
    intent: &crate::operation::EventIntent,
    source: arkret_wire::AuthoritySourceId,
    reference: &arkret_sdk::EventId,
) -> anyhow::Result<crate::operation::EventIntent> {
    let role = match source {
        arkret_wire::AuthoritySourceId::DirectConversationParticipantV1 => {
            "direct_conversation_binding"
        }
        arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1 => {
            "direct_conversation_founding_unit"
        }
        _ => anyhow::bail!("invalid Direct message or MLS source"),
    };
    anyhow::ensure!(
        matches!(
            intent.kind(),
            arkret_sdk::EventKind::MessageCreate
                | arkret_sdk::EventKind::MlsCommit
                | arkret_sdk::EventKind::StrandWatchSet
        ) || arkret_sdk::direct_conversation::direct_conversation_structure_action(intent.kind()),
        "Direct intent is not a participant action"
    );
    if intent.kind() == &arkret_sdk::EventKind::StrandWatchSet {
        intent.typed_payload::<arkret_sdk::event_spec::StrandWatchSet>()?;
        anyhow::ensure!(
            source == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
                && intent.actor_id().as_account_id().is_some(),
            "Direct watch requires a stable participant writing its own cell"
        );
    }
    anyhow::ensure!(
        intent.executed_by().is_none(),
        "Direct intent cannot delegate its producer"
    );
    let authorization =
        arkret_sdk::AuthorizationRef::new(source.as_str()).map_err(anyhow::Error::msg)?;
    let expected_ref = arkret_sdk::SemanticRef::new(reference.to_string(), role);
    let mut authority_refs = intent.semantic_refs().iter().filter(|reference| {
        reference.role == "direct_conversation_binding"
            || reference.role == "direct_conversation_founding_unit"
    });
    let first = authority_refs.next();
    if intent.authorization_ref().is_some() || first.is_some() {
        // Revalidation uses the caller's newly resolved native current. A
        // frozen ciphertext's outer bytes may never be silently rebound.
        anyhow::ensure!(
            intent.authorization_ref() == Some(&authorization)
                && first == Some(&expected_ref)
                && authority_refs.next().is_none(),
            "frozen Direct authority differs from its exact current participant source"
        );
        return Ok(intent.clone());
    }
    Ok(intent
        .clone()
        .with_authorization_ref(authorization)
        .with_semantic_ref(expected_ref))
}
static QUERIES: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<String, u64>>> =
    std::sync::OnceLock::new();
fn query_key(
    account: &arkret_sdk::AccountId,
    peer: &arkret_sdk::contact_operations::ContactPeer,
) -> anyhow::Result<String> {
    Ok(serde_json::to_string(&(account, peer))?)
}
pub(crate) fn query_lock(
    account: &arkret_sdk::AccountId,
    peer: &arkret_sdk::contact_operations::ContactPeer,
) -> anyhow::Result<std::sync::Arc<tokio::sync::Mutex<()>>> {
    use std::sync::{Arc, Mutex, OnceLock, Weak};
    type Locks = std::collections::BTreeMap<String, Weak<tokio::sync::Mutex<()>>>;
    static LOCKS: OnceLock<Mutex<Locks>> = OnceLock::new();
    let key = query_key(account, peer)?;
    let mut locks = LOCKS
        .get_or_init(Mutex::default)
        .lock()
        .map_err(|_| anyhow::anyhow!("Direct Conversation query lock poisoned"))?;
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return Ok(lock);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    Ok(lock)
}

// Hold the same pair lock through resolve and verified installation.
pub(crate) async fn coordinate_query(
    account: &arkret_sdk::AccountId,
    peer: &arkret_sdk::contact_operations::ContactPeer,
) -> anyhow::Result<tokio::sync::OwnedMutexGuard<()>> {
    Ok(query_lock(account, peer)?.lock_owned().await)
}
pub(crate) fn begin_query(
    account: &arkret_sdk::AccountId,
    peer: &arkret_sdk::contact_operations::ContactPeer,
) -> anyhow::Result<u64> {
    let sequence = QUERY_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut queries = QUERIES
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow::anyhow!("Direct Conversation query lock poisoned"))?;
    queries.insert(query_key(account, peer)?, sequence);
    while queries.len() > 64 {
        let key = queries
            .iter()
            .min_by_key(|(_, value)| *value)
            .ok_or_else(|| {
                anyhow::anyhow!("Direct Conversation query registry has no eviction candidate")
            })?
            .0
            .clone();
        queries.remove(&key);
    }
    Ok(sequence)
}
pub(crate) fn invalidate_query(
    account: &arkret_sdk::AccountId,
    peer: &arkret_sdk::contact_operations::ContactPeer,
) {
    if let Ok(key) = query_key(account, peer)
        && let Ok(mut queries) = QUERIES.get_or_init(Default::default).lock()
    {
        queries.remove(&key);
    }
}
pub(crate) fn query_is_current(
    account: &arkret_sdk::AccountId,
    peer: &arkret_sdk::contact_operations::ContactPeer,
    sequence: u64,
) -> bool {
    query_key(account, peer).ok().is_some_and(|key| {
        QUERIES
            .get_or_init(Default::default)
            .lock()
            .is_ok_and(|queries| queries.get(&key) == Some(&sequence))
    })
}

pub(crate) async fn install_resolved_message_context(
    http: &arkret_sdk::http_client::Client,
    store: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    epoch: u64,
    query_sequence: u64,
    peer: arkret_sdk::contact_operations::ContactPeer,
    outcome: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
) -> anyhow::Result<()> {
    use arkret_sdk::direct_conversation::DirectConversationResolveResponseBody;
    outcome.validate_shape()?;
    // A refresh in flight is not a revocation. Only a current authenticated
    // result may replace or invalidate an installed authoring context.
    store.write(|state| -> anyhow::Result<()> {
        anyhow::ensure!(
            state.active_authority().as_ref() == Some(account)
                && epoch == crate::identity::device_directory::session_cache_epoch()
                && query_is_current(account, &peer, query_sequence),
            "Direct Conversation account or query changed"
        );
        if matches!(
            outcome,
            DirectConversationResolveResponseBody::TemporarilyUnavailable { .. }
        ) {
            return Ok(());
        }
        let Some(coordinates) = outcome.coordinates() else {
            state.invalidate_direct_message_peer(account, &peer);
            return Ok(());
        };
        let realm = coordinates.realm_id.to_string();
        let retain = match outcome {
            DirectConversationResolveResponseBody::Found { send_blockers, .. } => {
                send_blockers.is_empty()
            }
            DirectConversationResolveResponseBody::Provisional {
                group_state_ref: Some(_),
                ..
            } if outcome.provisional_history_send_allowed()
                && !matches!(
                    peer,
                    arkret_sdk::contact_operations::ContactPeer::Agent { .. }
                ) =>
            {
                state
                    .direct_message_context(&realm, &arkret_sdk::ActorId::account(account.clone()))
                    .is_some_and(|context| {
                        context.authority_source
                        == arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1
                    })
            }
            _ => false,
        };
        if !retain {
            state.set_direct_message_context(realm.clone(), None);
        }
        state.save_direct_conversation_peer(realm, peer.clone())
    })?;
    let Some(coordinates) = outcome.coordinates() else {
        return Ok(());
    };
    let realm = coordinates.realm_id.clone();
    let (authority_source, authority_event_ref, group_state_ref, structure_only) = match outcome {
        DirectConversationResolveResponseBody::Found {
            coordinates,
            group_state_ref,
            send_blockers,
        } if send_blockers.is_empty() => {
            let reference = coordinates.binding_event_ref.clone().ok_or_else(|| {
                anyhow::anyhow!("Found Direct Conversation omits binding reference")
            })?;
            // A `Found` resolution is the current authority's own answer that
            // the binding Event is committed on the Realm stream, so there is
            // no separate confirmation state to read: finality is the commit.
            (
                arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
                reference,
                group_state_ref.clone(),
                false,
            )
        }
        DirectConversationResolveResponseBody::Suspended {
            coordinates,
            blockers,
            group_state_ref: Some(group_state_ref),
        } if blockers.as_slice()
            == [
                arkret_sdk::direct_conversation::DirectConversationSendBlocker::PeerNotJoinedMls,
            ] =>
        {
            // A peer leave blocks Messages, not the active participant's
            // structural authority. Its own membership is checked at the
            // complete current cut by direct_structure_context.
            let reference = coordinates.binding_event_ref.clone().ok_or_else(|| {
                anyhow::anyhow!("Suspended Direct Conversation omits binding reference")
            })?;
            (
                arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
                reference,
                group_state_ref.clone(),
                true,
            )
        }
        DirectConversationResolveResponseBody::Provisional {
            group_state_ref: Some(group_state_ref),
            ..
        } if outcome.provisional_history_send_allowed()
            && !matches!(
                peer,
                arkret_sdk::contact_operations::ContactPeer::Agent { .. }
            ) =>
        {
            let accepted =
                crate::transport::own_station_results::accepted_genesis(http, &realm).await?;
            let genesis = &accepted.event;
            let payload: arkret_sdk::RealmCreatePayload =
                serde_json::from_value(serde_json::to_value(&genesis.payload)?)?;
            anyhow::ensure!(
                payload.object.purpose == arkret_sdk::RealmPurpose::DirectConversation
                    && genesis.scope_ref == arkret_sdk::ScopeRef::RealmGenesis
                    && arkret_sdk::RealmId::from_event_id(&genesis.event_id) == realm,
                "provisional Direct result and verified genesis differ"
            );
            if genesis.actor_id != arkret_sdk::ActorId::account(account.clone()) {
                return Ok(());
            }
            (
                arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1,
                genesis.event_id.clone(),
                group_state_ref.clone(),
                false,
            )
        }
        _ => return Ok(()),
    };
    store.write(|state| -> anyhow::Result<()> {
        anyhow::ensure!(
            state.active_authority().as_ref() == Some(account)
                && epoch == crate::identity::device_directory::session_cache_epoch()
                && query_is_current(account, &peer, query_sequence)
                && state.direct_conversation_peer(realm.as_str()).as_ref() == Some(&peer),
            "Direct Conversation result arrived after session, query or peer changed"
        );
        state.set_direct_message_context(
            realm.to_string(),
            Some(crate::state::DirectMessageContext {
                account: account.clone(),
                session_epoch: epoch,
                query_sequence,
                authority_source,
                authority_event_ref,
                main_strand_id: coordinates.main_strand_id.clone(),
                group_state_ref,
                structure_only,
            }),
        );
        Ok(())
    })
}

pub(crate) fn accepted_pair_commit<'a>(
    events: &'a [arkret_sdk::Event],
    realm_id: &str,
    group_id: &str,
    epoch: u64,
) -> anyhow::Result<&'a arkret_sdk::Event> {
    let matches = events.iter().filter(|event| {
        event.realm_id().is_some_and(|id|id.as_str()==realm_id)
            && event.kind == arkret_sdk::EventKind::MlsCommit
            && serde_json::from_value::<arkret_sdk::MlsCommitPayload>(
                serde_json::to_value(&event.payload).unwrap_or_default(),
            ).is_ok_and(|payload| {
                payload.next_epoch() == epoch
                    && payload
                        .mls_group_id()
                        .is_ok_and(|payload_group_id| payload_group_id.as_str() == group_id)
                    && matches!(payload.governance_binding().effective_scope(),
                        arkret_sdk::ScopeRef::Realm { realm_id: scope_realm } if scope_realm.as_str() == realm_id)
            })
    }).collect::<Vec<_>>();
    anyhow::ensure!(
        matches.len() == 1,
        "waiting for one accepted MLS Commit matching the local Direct Conversation group and epoch; found {}",
        matches.len()
    );
    Ok(matches[0])
}

/// Only the genesis-prefix commits of this Realm stream may define the
/// founding digest. A time sort or a filtered founder-authored subset can
/// silently select later Events, especially when authored timestamps tie.
#[cfg(test)]
fn founding_genesis_prefix(
    backfill: &crate::models::BackfillView,
    realm_id: &str,
    bundle: &arkret_sdk::RealmAuthorityBundle,
    freshness: &arkret_identity::RealmAuthorityFreshness,
    keys: &arkret_identity::RealmAuthorityKeyMap,
) -> anyhow::Result<[arkret_sdk::Event; 4]> {
    let verified = arkret_identity::verify_realm_authority_bundle(bundle, freshness, keys)?;
    let expected_stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())?,
    };
    anyhow::ensure!(
        bundle.realm_id.as_str() == realm_id
            && bundle.genesis_commit.stream_ref == expected_stream
            && bundle.genesis_commit.stream_position == 0
            && bundle.genesis_commit.previous_commit_ref.is_none(),
        "Direct founding genesis is not this Realm's stream origin"
    );
    let mut exact = vec![bundle.genesis_event.clone()];
    let mut previous = bundle.genesis_commit.commit_id.clone();
    let mut founding = backfill.0.committed_events.iter();
    if founding
        .clone()
        .next()
        .is_some_and(|item| item.commit().stream_position == 0)
    {
        let item = founding.next().unwrap();
        anyhow::ensure!(
            item.commit() == &bundle.genesis_commit
                && item.reducer_input() == Some(&bundle.genesis_event),
            "readable genesis differs from verified authority"
        );
    }
    for position in 1..4 {
        let committed = founding.next().ok_or_else(|| {
            anyhow::anyhow!("accepted Direct Conversation founding unit is incomplete")
        })?;
        anyhow::ensure!(
            committed.commit().stream_ref == expected_stream
                && committed.commit().stream_position == position
                && committed.commit().previous_commit_ref.as_ref() == Some(&previous),
            "Direct Conversation founding unit is not the Realm stream genesis prefix"
        );
        let arkret_wire::CommittedEventView::Full(item) = committed else {
            anyhow::bail!("Direct Conversation founding Event is withheld");
        };
        verified.verify_committed_item(item, keys)?;
        previous = item.commit.commit_id.clone();
        exact.push(item.event.clone());
    }
    exact
        .try_into()
        .map_err(|_| anyhow::anyhow!("accepted Direct Conversation founding unit is incomplete"))
}

async fn founding_own_station_prefix_inner(
    http: &arkret_sdk::http_client::Client,
    backfill: &crate::models::BackfillView,
    realm: &arkret_sdk::RealmId,
) -> anyhow::Result<[arkret_sdk::Event; 4]> {
    let client = crate::transport::own_station_results::client_for_http(http).await?;
    let genesis = crate::transport::own_station_results::genesis_response(&client, realm).await?;
    let commit = genesis.value()?.commit();
    let reference = arkret_sdk::CommittedEventRef {
        event_id: commit.event_ref.clone(),
        commit_id: commit.commit_id.clone(),
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
    };
    let mut replica = garth::own_station_results::OwnStationReplica::new(realm.clone());
    let mut originals = vec![genesis.value()?.clone()];
    replica
        .restore_bound_anchor(&client, &reference, genesis)
        .await?;
    let request = arkret_sdk::StreamScanRequestBody {
        stream_ref: reference.stream_ref.clone(),
        direction: arkret_sdk::StreamScanDirection::After(Some(0)),
        limit: 3,
    };
    let page = replica
        .apply_bound_scan(&client, client.scan_commit_stream(&request).await?)
        .await?;
    anyhow::ensure!(
        page.rows()?.len() == 3,
        "accepted Direct founding prefix is incomplete"
    );
    originals.extend_from_slice(page.rows()?);
    let mut claimed = backfill.0.committed_events.iter();
    if claimed
        .clone()
        .next()
        .is_some_and(|row| row.commit().stream_position == 0)
    {
        anyhow::ensure!(
            claimed.next() == originals.first(),
            "Direct Genesis differs from the own Station original"
        );
    }
    for original in &originals[1..] {
        anyhow::ensure!(
            claimed.next() == Some(original),
            "Direct founding prefix differs from the exact accepted original"
        );
    }
    let events = originals
        .into_iter()
        .map(|row| match row {
            arkret_sdk::CommittedEventView::Full(full) => Ok(full.event),
            _ => Err(anyhow::anyhow!("Direct founding original is withheld")),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    events
        .try_into()
        .map_err(|_| anyhow::anyhow!("Direct founding prefix must contain exactly four originals"))
}

async fn founding_own_station_prefix(
    http: &arkret_sdk::http_client::Client,
    backfill: &crate::models::BackfillView,
    realm: &arkret_sdk::RealmId,
) -> anyhow::Result<[arkret_sdk::Event; 4]> {
    diagnostic_stage("founding_prefix", "entered");
    diagnostic_result(
        "founding_prefix",
        founding_own_station_prefix_inner(http, backfill, realm).await,
        "verified",
        "failed",
    )
}

pub(crate) async fn ensure_binding(
    api: &crate::transport::TransportClient,
    store: &crate::state::LocalStateStore,
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    backfill: &crate::models::BackfillView,
) -> anyhow::Result<()> {
    use arkret_sdk::{ActorId, EventKind};
    let events = backfill.events();
    if store.realm_collaboration_role(realm_id)
        != Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
        || events
            .iter()
            .any(|event| event.kind == EventKind::DirectConversationBound)
    {
        return Ok(());
    }
    let account = crate::presentation::require_current_context()?
        .active_account
        .get_untracked()
        .ok_or_else(|| anyhow::anyhow!("active account is unavailable"))?;
    let http = api.sdk_http_client()?;
    let realm = arkret_sdk::RealmId::new(realm_id.to_owned())?;
    let exact = founding_own_station_prefix(&http, backfill, &realm).await?;
    let create = &exact[0];
    // The four committed genesis-prefix Events, never timestamps or an
    // arbitrary founder-authored subset, bind the exact Realm/Strand unit.
    let plan = arkret_sdk::direct_conversation::DirectConversationFoundingPlan::from_events(
        exact.each_ref(),
    )?;
    let peer_membership: arkret_sdk::MembershipPayload =
        serde_json::from_value(serde_json::to_value(&exact[2].payload)?)?;
    let participants = vec![create.actor_id.clone(), peer_membership.member_id];
    let self_actor = ActorId::account(account.authority.clone());
    anyhow::ensure!(
        participants.contains(&self_actor),
        "binding confirmer is not a founding participant"
    );
    let peer = participants
        .iter()
        .find(|actor| **actor != self_actor)
        .ok_or_else(|| anyhow::anyhow!("Direct Conversation founders contain no peer"))?;
    diagnostic_stage("exact_pair", "entered");
    let snapshot = diagnostic_result(
        "exact_pair",
        (|| -> anyhow::Result<_> {
            let secure = crate::secure_key_store::default_secure_key_store("inkson");
            let members = crate::mls::runtime::mls_group_member_actor_ids_for_effective_scope(
                store,
                secure.as_ref(),
                realm_id,
                &account.authority,
                &account.device_id,
            )
            .ok_or_else(|| anyhow::anyhow!("waiting for the local exact-pair MLS state"))?;
            anyhow::ensure!(
                members
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    == participants.iter().cloned().collect(),
                "waiting for exact-pair MLS admission"
            );
            let snapshot = store
                .mls_checkpoint_for(realm_id)
                .ok_or_else(|| anyhow::anyhow!("MLS checkpoint is unavailable"))?;
            anyhow::ensure!(snapshot.epoch > 0, "waiting for the peer MLS Add");
            Ok(snapshot)
        })(),
        "ready",
        "not_ready",
    )?;
    // The current accepted Commit must match our installed state. Its epoch
    // does not select the immutable initial exact-pair binding reference.
    diagnostic_stage("accepted_pair_commit", "entered");
    diagnostic_result(
        "accepted_pair_commit",
        accepted_pair_commit(&events, realm_id, &snapshot.group_id, snapshot.epoch),
        "verified",
        "failed",
    )?;
    let peer_selector = store
        .direct_conversation_peer(realm_id)
        .ok_or_else(|| anyhow::anyhow!("waiting for the exact Direct Conversation peer"))?;
    anyhow::ensure!(
        peer_selector.contact_actor_id() == *peer,
        "cached Direct peer differs from accepted founding membership"
    );
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let session_epoch = crate::identity::device_directory::session_cache_epoch();
    let _pair_guard = coordinate_query(&account.authority, &peer_selector).await?;
    let sequence = begin_query(&account.authority, &peer_selector)?;
    fence.check()?;
    let resolved = http
        .direct_conversation_resolve(
            &arkret_sdk::direct_conversation::DirectConversationResolveRequestBody {
                peer: peer_selector.clone(),
            },
        )
        .await?;
    use arkret_sdk::direct_conversation::DirectConversationResolveResponseBody;
    resolved.validate_shape()?;
    let (coordinates, authorization_basis, initial_state_ref) = match resolved {
        DirectConversationResolveResponseBody::Found { .. } => {
            diagnostic_stage("resolve_response_body", "found");
            install_resolved_message_context(
                &http,
                state_store,
                &account.authority,
                session_epoch,
                sequence,
                peer_selector.clone(),
                &resolved,
            )
            .await?;
            fence.check()?;
            return Ok(());
        }
        DirectConversationResolveResponseBody::Provisional {
            coordinates,
            authorization_basis,
            initial_exact_pair_group_state_ref: Some(initial),
            peer_mls_admission:
                arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Durable,
            ..
        } => {
            diagnostic_stage("resolve_response_body", "provisional_ready");
            diagnostic_provisional(
                true,
                arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Durable,
            );
            (coordinates, authorization_basis, initial)
        }
        DirectConversationResolveResponseBody::Provisional {
            initial_exact_pair_group_state_ref,
            peer_mls_admission,
            ..
        } => {
            let initial_present = initial_exact_pair_group_state_ref.is_some();
            diagnostic_stage(
                "resolve_response_body",
                if initial_present {
                    "provisional_not_durable"
                } else {
                    "provisional_missing_initial"
                },
            );
            diagnostic_provisional(initial_present, peer_mls_admission);
            return Ok(());
        }
        _ => anyhow::bail!("Direct Conversation current authority is not ready for binding"),
    };
    anyhow::ensure!(
        coordinates.realm_id == plan.realm_id && coordinates.main_strand_id == plan.main_strand_id,
        "resolver and accepted founding coordinates differ"
    );
    authorization_basis.validate_shape()?;
    anyhow::ensure!(
        events
            .iter()
            .any(|event| event.event_id == initial_state_ref
                && event.realm_id().as_ref() == Some(&realm)
                && event.kind == EventKind::MlsCommit),
        "initial exact-pair reference is absent from accepted Realm history"
    );
    let payload = arkret_sdk::DirectConversationBoundPayload {
        pair_key: coordinates.pair_key,
        unordered_participant_ids: participants,
        main_strand_id: plan.main_strand_id,
        founding_unit_digest: plan.founding_unit_digest,
        authorization_basis,
        initial_exact_pair_group_state_ref: initial_state_ref,
    };
    let operation = crate::operation::TypedOperationBuilder::new::<
        arkret_sdk::event_spec::DirectConversationBound,
    >(realm_id, account.principal_id().as_str(), payload)
    .build_sdk_event("inkson")?;
    let operation = crate::operation::LocalOperation::new(
        operation
            .into_intent()
            .with_authorization_ref(
                arkret_sdk::AuthorizationRef::new(
                    arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1,
                )
                .map_err(anyhow::Error::msg)?,
            )
            .with_semantic_ref(arkret_sdk::SemanticRef::new(
                create.event_id.to_string(),
                "direct_conversation_founding_unit",
            )),
    );
    diagnostic_stage("binding_submit", "entered");
    let submitter = diagnostic_result(
        "binding_submit",
        api.event_submitter(),
        "submitter_ready",
        "failed",
    )?;
    fence.check()?;
    let result = submitter.submit_sdk_event(&operation).await;
    fence.check()?;
    if let Err(error) = result {
        if !crate::ephemeral::authority_rejected_for_reason(&error, "duplicate_conflict") {
            return Err(error);
        }
        // Another original Event won. Resolve its immutable reference; never
        // treat this losing Event as accepted or author another confirmation.
        let winner = http
            .direct_conversation_resolve(
                &arkret_sdk::direct_conversation::DirectConversationResolveRequestBody {
                    peer: peer_selector.clone(),
                },
            )
            .await?;
        fence.check()?;
        anyhow::ensure!(
            winner
                .coordinates()
                .is_some_and(|c| c.realm_id == realm && c.binding_event_ref.is_some()),
            "competing Direct confirmation has no accepted binding reference"
        );
        install_resolved_message_context(
            &http,
            state_store,
            &account.authority,
            session_epoch,
            sequence,
            peer_selector,
            &winner,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn direct_queries_coordinate_same_pair_without_weakening_invalidation() {
        let account = |name: &str| {
            arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:query-coordination-station.example")
                    .unwrap(),
            )
        };
        let owner = account("query-coordination-owner");
        let peer = arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: account("query-coordination-peer"),
        };
        let other = arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: account("query-coordination-other-peer"),
        };
        let first = coordinate_query(&owner, &peer).await.unwrap();
        let sequence = begin_query(&owner, &peer).unwrap();
        let waiting = coordinate_query(&owner, &peer);
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut waiting)
                .await
                .is_err()
        );
        assert!(query_is_current(&owner, &peer, sequence));
        let independent = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            coordinate_query(&owner, &other),
        )
        .await
        .unwrap()
        .unwrap();
        drop(independent);
        drop(first);
        let second = waiting.await.unwrap();
        let next = begin_query(&owner, &peer).unwrap();
        assert!(!query_is_current(&owner, &peer, sequence));
        assert!(query_is_current(&owner, &peer, next));
        invalidate_query(&owner, &peer);
        assert!(!query_is_current(&owner, &peer, next));
        drop(second);
    }

    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn direct_queries_serialize_same_pair_without_masking_invalidation() {
        let account = crate::test_support::authority_at_station(
            "ak:did_core:web:query-lock.example",
            crate::test_support::SERVER_STATION_ID,
        );
        let peer = arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: crate::test_support::authority_at_station(
                "ak:did_core:web:query-peer.example",
                crate::test_support::SERVER_STATION_ID,
            ),
        };
        let foreground = query_lock(&account, &peer).unwrap();
        let background = query_lock(&account, &peer).unwrap();
        assert!(std::sync::Arc::ptr_eq(&foreground, &background));
        let guard = foreground.lock().await;
        let first = begin_query(&account, &peer).unwrap();
        let waiting = background.lock();
        tokio::pin!(waiting);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        assert!(query_is_current(&account, &peer, first));

        let mut other_station = account.clone();
        other_station.station_id =
            arkret_sdk::DidCoreId::new("ak:did_core:web:query-other-station.example").unwrap();
        assert!(
            query_lock(&other_station, &peer)
                .unwrap()
                .try_lock()
                .is_ok()
        );
        invalidate_query(&account, &peer);
        assert!(!query_is_current(&account, &peer, first));
        drop(guard);
        let _next_guard = waiting.await;
        let second = begin_query(&account, &peer).unwrap();
        assert!(query_is_current(&account, &peer, second));
        assert!(!query_is_current(&account, &peer, first));
    }

    #[tokio::test]
    async fn cold_agent_chat_waits_for_binding_and_durable_peer_closes_human_bootstrap() {
        use arkret_sdk::direct_conversation::{
            DirectConversationPeerMlsAdmission as Admission,
            DirectConversationResolveResponseBody as Outcome,
        };
        let directory = tempfile::tempdir().unwrap();
        let account = crate::test_support::authority_at_station(
            "ak:did_core:web:cold-controller.example",
            crate::test_support::SERVER_STATION_ID,
        );
        let agent = crate::test_support::authority_at_station(
            "ak:did_core:web:cold-agent.example",
            crate::test_support::SERVER_STATION_ID,
        );
        let path = directory.path().join("state.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&crate::state::RootIndex {
                active_profile_id: Some("cold".into()),
                known_profiles: vec![crate::state::AccountIndexEntry {
                    profile_id: "cold".into(),
                    authority: account.clone(),
                }],
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let state = crate::state::LocalStateStore::with_path(path);
        let state = std::sync::Arc::new(std::sync::Mutex::new(state));
        let read = state.clone();
        let write = state.clone();
        let handle = crate::runtime::input::StateStoreHandle::new(
            move |callback| callback(&read.lock().unwrap()),
            move |callback| callback(&mut write.lock().unwrap()),
        );
        // No server is listening: completion must not fetch a founding prefix
        // and accidentally reinstall bootstrap application authority.
        let http = arkret_sdk::http_client::Client::builder("http://127.0.0.1:9/".parse().unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        let realm = "ak:realm:ASOv-EoZPg5yuM1Pv__u1K8vD3Q9342GxwoWmkKwjqOn";
        let founding =
            arkret_sdk::EventId::new("ak:event:ASOv-EoZPg5yuM1Pv__u1K8vD3Q9342GxwoWmkKwjqOn")
                .unwrap();
        let group = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [21; 32]);
        let binding = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [22; 32]);
        let actor = arkret_sdk::ActorId::account(account.clone());
        let epoch = crate::identity::device_directory::session_cache_epoch();
        for (peer, admission) in [
            (
                arkret_sdk::contact_operations::ContactPeer::Agent {
                    actor_id: arkret_sdk::ActorId::account(agent.clone()),
                    controller_account_id: account.clone(),
                },
                Admission::Pending,
            ),
            (
                arkret_sdk::contact_operations::ContactPeer::Agent {
                    actor_id: arkret_sdk::ActorId::account(agent.clone()),
                    controller_account_id: account.clone(),
                },
                Admission::Durable,
            ),
            (
                arkret_sdk::contact_operations::ContactPeer::Human {
                    account_id: agent.clone(),
                },
                Admission::Durable,
            ),
        ] {
            handle
                .write(|state| state.save_direct_conversation_peer(realm.into(), peer.clone()))
                .unwrap();
            let sequence = begin_query(&account, &peer).unwrap();
            handle.write(|state| state.set_direct_message_context(realm.into(), Some(crate::state::DirectMessageContext {
                account: account.clone(), session_epoch: epoch, query_sequence: sequence,
                authority_source: arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1,
                authority_event_ref: founding.clone(),
                main_strand_id: arkret_sdk::StrandId::from_event_id(&founding),
                group_state_ref: group.clone(), structure_only: false,
            })));
            let coordinates = serde_json::from_value(json!({
                "pair_key":format!("sha256:{}", "ab".repeat(32)), "realm_id":realm,
                "main_strand_id":"ak:strand:AcoR1oH31En1_7UqsmGtCAr0ByQ_638Axv43HIC06sGg"
            }))
            .unwrap();
            let provisional = Outcome::Provisional {
                coordinates,
                authorization_basis:
                    arkret_sdk::DirectConversationAuthorizationBasis::agent_controller(vec![
                        founding.clone(),
                        binding.clone(),
                    ]),
                group_state_ref: Some(group.clone()),
                initial_exact_pair_group_state_ref: Some(group.clone()),
                peer_mls_admission: admission,
            };
            install_resolved_message_context(
                &http,
                &handle,
                &account,
                epoch,
                sequence,
                peer.clone(),
                &provisional,
            )
            .await
            .unwrap();
            assert!(
                handle
                    .read(|state| state.direct_message_context(realm, &actor))
                    .is_none()
            );
            let mut coordinates = provisional.coordinates().unwrap().clone();
            coordinates.binding_event_ref = Some(binding.clone());
            let found = Outcome::Found {
                coordinates,
                group_state_ref: group.clone(),
                send_blockers: vec![],
            };
            install_resolved_message_context(
                &http, &handle, &account, epoch, sequence, peer, &found,
            )
            .await
            .unwrap();
            let context = handle
                .read(|state| state.direct_message_context(realm, &actor))
                .unwrap();
            assert_eq!(
                context.authority_source,
                arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
            );
            assert_eq!(context.authority_event_ref, binding);
            assert_eq!(
                context.main_strand_id,
                found.coordinates().unwrap().main_strand_id,
            );
        }
    }

    fn founding_fixture() -> (
        arkret_sdk::RealmAuthorityBundle,
        arkret_identity::RealmAuthorityKeyMap,
        arkret_identity::RealmAuthorityFreshness,
        crate::models::BackfillView,
    ) {
        let realm =
            arkret_sdk::RealmId::new("ak:realm:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3")
                .unwrap();
        let (bundle, keys, items) = crate::test_support::committed_event::verified_realm_fixture_as(
            realm,
            vec![
                ("ak.member.state".into(), json!({"membership":"join"})),
                ("ak.member.state".into(), json!({"membership":"join"})),
                ("ak.strand.create".into(), json!({})),
            ],
            "alice.example",
            "ak:device:0196419b-0000-7000-8000-000000000001",
        );
        let freshness = arkret_identity::RealmAuthorityFreshness::new(
            crate::test_support::committed_event::fixture_time(100),
            bundle.current_assertion.nonce.clone(),
        );
        let backfill = crate::models::BackfillView(arkret_wire::StreamScanResponseBody {
            endpoint_auth_bundles: vec![],
            committed_events: items
                .into_iter()
                .map(arkret_wire::CommittedEventView::Full)
                .collect(),
            readable_floor: None,
            truncated: false,
        });
        (bundle, keys, freshness, backfill)
    }

    #[test]
    fn direct_founding_combines_verified_genesis_with_the_readable_signed_chain() {
        let (bundle, keys, freshness, backfill) = founding_fixture();
        assert_eq!(backfill.0.committed_events[0].commit().stream_position, 1);
        let exact = founding_genesis_prefix(
            &backfill,
            bundle.realm_id.as_str(),
            &bundle,
            &freshness,
            &keys,
        )
        .unwrap();
        assert_eq!(exact[0], bundle.genesis_event);
        for (event, committed) in exact[1..].iter().zip(&backfill.0.committed_events) {
            assert_eq!(Some(event), committed.reducer_input());
        }
        let mut with_genesis = backfill.clone();
        with_genesis.0.committed_events.insert(
            0,
            arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView {
                commit: bundle.genesis_commit.clone(),
                event: bundle.genesis_event.clone(),
            }),
        );
        assert_eq!(
            founding_genesis_prefix(
                &with_genesis,
                bundle.realm_id.as_str(),
                &bundle,
                &freshness,
                &keys
            )
            .unwrap(),
            exact
        );
    }

    #[test]
    fn direct_founding_rejects_missing_reordered_tampered_and_signed_forked_history() {
        let (bundle, keys, freshness, backfill) = founding_fixture();
        let mut candidates = Vec::new();
        let mut missing = backfill.clone();
        missing.0.committed_events.remove(0);
        candidates.push(missing);
        let mut reversed = backfill.clone();
        reversed.0.committed_events.swap(0, 1);
        candidates.push(reversed);
        let mut tampered = backfill.clone();
        if let arkret_wire::CommittedEventView::Full(item) = &mut tampered.0.committed_events[1] {
            item.event
                .payload
                .insert("membership".into(), json!("leave"));
        }
        candidates.push(tampered);
        let mut invalid_commit = backfill.clone();
        if let arkret_wire::CommittedEventView::Full(item) =
            &mut invalid_commit.0.committed_events[2]
        {
            item.commit.commit_id = arkret_sdk::StreamCommitId::from_digest([99; 32]);
        }
        candidates.push(invalid_commit);
        let mut fork = backfill.clone();
        if let arkret_wire::CommittedEventView::Full(item) = &mut fork.0.committed_events[1] {
            item.commit.previous_commit_ref =
                Some(arkret_sdk::StreamCommitId::from_digest([98; 32]));
            item.commit = crate::test_support::committed_event::FixtureStation::did_web()
                .seal_commit(item.commit.clone());
        }
        candidates.push(fork);
        for candidate in candidates {
            assert!(
                founding_genesis_prefix(
                    &candidate,
                    bundle.realm_id.as_str(),
                    &bundle,
                    &freshness,
                    &keys
                )
                .is_err()
            );
        }
        let mut replay = freshness.clone();
        replay.expected_nonce =
            arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode([9; 32])).unwrap();
        assert!(
            founding_genesis_prefix(&backfill, bundle.realm_id.as_str(), &bundle, &replay, &keys)
                .is_err()
        );
        assert!(
            founding_genesis_prefix(
                &backfill,
                "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                &bundle,
                &freshness,
                &keys
            )
            .is_err()
        );
    }

    #[test]
    fn direct_mls_authority_tracks_founder_and_committed_binding_before_addressing() {
        let station = crate::test_support::committed_event::FixtureStation::did_web();
        let genesis = arkret_sdk::RealmGenesis::new(
            arkret_sdk::RealmPurpose::DirectConversation,
            arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
            arkret_sdk::SecurityClass::Standard,
            station.service_id().clone(),
            arkret_sdk::JoinRule::Closed,
            arkret_sdk::HistoryAccess::SinceJoin,
            arkret_sdk::Discoverability::InviteOnly,
            None,
            None,
        )
        .unwrap();
        let signer = arkret_test_kit::keys::seeded_signer(
            arkret_sdk::Did::new("did:web:alice.example").unwrap(),
            arkret_sdk::DidUrl::new("did:web:alice.example#device").unwrap(),
        );
        let founder = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            station.service_id().clone(),
        ));
        let create = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
            "ak.realm.create",
            arkret_sdk::ScopeRef::RealmGenesis,
            founder.clone(),
            json!({"object":genesis}),
        )
        .with_created_at(crate::test_support::committed_event::fixture_time(0))
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        let governance = arkret_sdk::MlsGovernanceBindingPayload::realm(
            create.require_realm_id().unwrap(),
            Some(create.event_id.clone()),
            0,
            1,
            0,
        )
        .unwrap();
        let bytes = [1_u8, 2, 3, 4];
        let envelope = arkret_sdk::MlsCommitEnvelope {
            group_id: governance.mls_group_id().unwrap(),
            epoch: 1,
            commit: arkret_sdk::base64url_encode(bytes),
            commit_digest: arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(bytes))
                .unwrap(),
            ratchet_tree: None,
        };
        let (info, tree) = crate::test_support::content::public_refs(b"group info", b"tree");
        let commit = arkret_sdk::MlsCommitPayload::new(
            create.event_id.clone(),
            0,
            &envelope,
            governance,
            info,
            tree,
        )
        .unwrap();
        let intent: crate::operation::EventIntent = serde_json::from_value(json!({
            "kind":"ak.mls.commit", "scope_ref":{"kind":"realm","realm_id":create.require_realm_id().unwrap()},
            "actor_id":founder, "created_at":"2026-05-19T00:00:00.000Z", "payload":commit
        }))
        .unwrap();
        let coordinates: arkret_sdk::direct_conversation::DirectConversationCoordinates =
            serde_json::from_value(json!({
                "pair_key": format!("sha256:{}", "ab".repeat(32)), "realm_id":create.require_realm_id().unwrap(),
                "main_strand_id":"ak:strand:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3"
            }))
            .unwrap();
        let provisional =
            arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Provisional {
                coordinates: coordinates.clone(),
                authorization_basis:
                    arkret_sdk::DirectConversationAuthorizationBasis::accepted_contact(vec![
                        create.event_id.clone(),
                        arkret_sdk::EventId::new(
                            "ak:event:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3",
                        )
                        .unwrap(),
                    ]),
                group_state_ref: Some(create.event_id.clone()),
                initial_exact_pair_group_state_ref: None,
                peer_mls_admission:
                    arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Missing,
            };
        let authorized = mls_authoring_intent(&intent, &create, &provisional).unwrap();
        assert_eq!(
            authorized.authorization_ref().unwrap().as_str(),
            arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1
        );
        assert_eq!(
            authorized.semantic_refs()[0],
            arkret_sdk::SemanticRef::new(
                create.event_id.to_string(),
                "direct_conversation_founding_unit"
            )
        );
        assert_ne!(
            authorized
                .clone()
                .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
                .unwrap()
                .event_id,
            intent
                .clone()
                .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
                .unwrap()
                .event_id
        );
        let revalidated = mls_authoring_intent(&authorized, &create, &provisional).unwrap();
        assert_eq!(
            revalidated
                .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
                .unwrap()
                .event_id,
            authorized
                .clone()
                .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
                .unwrap()
                .event_id
        );
        let mut completing = provisional.clone();
        if let arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Provisional {
            initial_exact_pair_group_state_ref,
            peer_mls_admission,
            ..
        } = &mut completing
        {
            *initial_exact_pair_group_state_ref = Some(create.event_id.clone());
            *peer_mls_admission =
                arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Durable;
        }
        assert!(mls_authoring_intent(&intent, &create, &completing).is_err());
        let mut other = create.clone();
        other.actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            station.service_id().clone(),
        ));
        assert!(mls_authoring_intent(&intent, &other, &provisional).is_err());
        let binding = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [3; 32]);
        let strand = coordinates.main_strand_id.clone();
        let mut bound_coordinates = coordinates;
        bound_coordinates.binding_event_ref = Some(binding.clone());
        let found = arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Found {
            coordinates: bound_coordinates,
            group_state_ref: binding.clone(),
            send_blockers: vec![],
        };
        let authorized = mls_authoring_intent(&intent, &create, &found).unwrap();
        assert_eq!(
            authorized.authorization_ref().unwrap().as_str(),
            arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_PARTICIPANT_V1
        );
        assert_eq!(
            authorized.semantic_refs()[0],
            arkret_sdk::SemanticRef::new(binding.to_string(), "direct_conversation_binding")
        );
        let mut message = serde_json::to_value(&intent).unwrap();
        message["kind"] = json!("ak.message.create");
        message["payload"] = json!(arkret_sdk::MessageCreatePayload::with_content(
            strand,
            "discussion",
            arkret_sdk::ContentBlock::text("message"),
        ));
        let message: crate::operation::EventIntent = serde_json::from_value(message).unwrap();
        for (source, reference, role) in [
            (
                arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
                binding.clone(),
                "direct_conversation_binding",
            ),
            (
                arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1,
                create.event_id.clone(),
                "direct_conversation_founding_unit",
            ),
        ] {
            let prepared = participant_authoring_intent(&message, source, &reference).unwrap();
            let frozen = prepared.pre_encryption_outer_event().unwrap();
            let revalidated = participant_authoring_intent(&prepared, source, &reference).unwrap();
            assert_eq!(revalidated, prepared);
            assert_eq!(revalidated.pre_encryption_outer_event().unwrap(), frozen);
            let stale = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [79; 32]);
            assert!(participant_authoring_intent(&prepared, source, &stale).is_err());
            let other_source =
                if source == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1 {
                    arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1
                } else {
                    arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
                };
            assert!(participant_authoring_intent(&prepared, other_source, &reference).is_err());
            assert!(
                participant_authoring_intent(
                    &prepared.clone().with_optional_authorization_ref(None),
                    source,
                    &reference,
                )
                .is_err()
            );
            assert!(
                participant_authoring_intent(
                    &prepared
                        .clone()
                        .with_semantic_ref(arkret_sdk::SemanticRef::new(
                            reference.to_string(),
                            role
                        )),
                    source,
                    &reference,
                )
                .is_err()
            );
            let signed_content = revalidated
                .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
                .unwrap();
            assert_eq!(
                arkret_models_crypto::EventContentMaterial::outer_event_for(signed_content.event())
                    .unwrap(),
                frozen
            );
            assert_eq!(
                signed_content.authorization_ref.as_ref().unwrap().as_str(),
                source.as_str()
            );
            assert_eq!(
                signed_content.semantic_refs,
                vec![arkret_sdk::SemanticRef::new(reference.to_string(), role)]
            );
            assert!(
                participant_authoring_intent(
                    &message.clone().with_executed_by(create.actor_id.clone()),
                    source,
                    &reference
                )
                .is_err()
            );
        }
        assert!(
            participant_authoring_intent(
                &message,
                arkret_wire::AuthoritySourceId::DirectConversationRepairV1,
                &binding
            )
            .is_err()
        );
        let unavailable = arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::TemporarilyUnavailable { retry_after_ms:None };
        assert!(mls_authoring_intent(&intent, &create, &unavailable).is_err());
        let mut wrong = found;
        if let arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Found {
            coordinates,
            ..
        } = &mut wrong
        {
            coordinates.realm_id =
                arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                    .unwrap();
        }
        assert!(mls_authoring_intent(&intent, &create, &wrong).is_err());
    }

    #[test]
    fn direct_binding_never_invents_a_missing_founding_prefix() {
        let (bundle, keys, freshness, _) = founding_fixture();
        let empty = crate::models::BackfillView(arkret_wire::StreamScanResponseBody {
            endpoint_auth_bundles: vec![],
            committed_events: Vec::new(),
            readable_floor: None,
            truncated: false,
        });
        assert!(
            super::founding_genesis_prefix(
                &empty,
                "ak:realm:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3",
                &bundle,
                &freshness,
                &keys,
            )
            .is_err()
        );
    }
}
