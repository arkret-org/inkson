//! Apply the verified Direct Conversation resolution to local send authority.

/// Test-feature diagnostics contain fixed stage/outcome values only.
pub(crate) fn diagnostic_stage(stage: &'static str, outcome: &'static str) {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(stage, outcome, "Direct binding stage diagnostic");
    #[cfg(not(feature = "wasm-localstorage-secrets-test"))]
    let _ = (stage, outcome);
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
            anyhow::ensure!(
                intent.kind() == &arkret_sdk::EventKind::MlsCommit,
                "bootstrap is limited to MLS"
            );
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
            // Found pins the first accepted exact-pair MLS Commit.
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

#[cfg(test)]
mod tests;
