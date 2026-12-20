use super::*;

/// Resolve the pair's stable Direct Conversation coordinates.
///
/// Both Contact participants may submit the atomic unit when given creation
/// authority. The root Contact round fixes the only governance Station.
pub async fn direct_conversation_resolve(
    api: &crate::transport::TransportClient,
    state_store: &crate::runtime::input::StateStoreHandle,
    peer: &str,
    peer_controller: Option<&str>,
    enable_owned_agent_reply: bool,
) -> anyhow::Result<arkret_sdk::direct_conversation::DirectConversationResolveResponseBody> {
    let authority = state_store
        .read(|store| store.active_authority())
        .ok_or_else(|| anyhow::anyhow!("Direct Conversation requires active account"))?;
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let http = api.http();
    let peer_descriptor = direct_conversation_peer_descriptor(peer, peer_controller)?;
    let peer_actor = peer_descriptor.contact_actor_id();
    let body = arkret_sdk::direct_conversation::DirectConversationResolveRequestBody {
        peer: peer_descriptor,
    };
    let _query_guard = crate::mls::direct_binding::coordinate_query(&authority, &body.peer).await?;
    anyhow::ensure!(
        epoch == crate::identity::device_directory::session_cache_epoch(),
        "Direct Conversation session changed while waiting for query"
    );
    let query_sequence = crate::mls::direct_binding::begin_query(&authority, &body.peer)?;
    let outcome = http
        .direct_conversation_resolve(&body)
        .await
        .map_err(anyhow::Error::from)?;
    if enable_owned_agent_reply && direct_conversation_coordinates(&outcome).is_some() {
        preserve_resolved_direct_conversation(
            peer,
            &outcome,
            ensure_owned_agent_direct_reply(
                api,
                &authority,
                epoch,
                peer_actor.require_signing_principal_id()?.as_str(),
                &outcome,
            )
            .await,
        );
    }
    if let Err(error) = crate::mls::direct_binding::install_resolved_message_context(
        http,
        state_store,
        &authority,
        epoch,
        query_sequence,
        body.peer.clone(),
        &outcome,
    )
    .await
    {
        tracing::debug!(%error,"Direct Conversation authoring remains pending");
    }
    Ok(outcome)
}

/// Submit the caller-authored founding Events for a pair the resolver granted
/// creation authority over.
///
/// Persist the four signed Events with one idempotency key before sending.
/// Retries reuse this journal and must return the same chain of four commits.
pub async fn direct_conversation_found(
    submitter: &crate::event_submit::EventSubmitter,
    resolve: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
    authored: Vec<arkret_sdk::AuthoredEvent>,
) -> anyhow::Result<Vec<crate::models::EventSubmissionProgress>> {
    if !matches!(
        garth::direct_conversation_action(resolve),
        garth::DirectConversationAction::SubmitCreation { .. }
    ) {
        anyhow::bail!("Direct Conversation resolve state does not permit founding submission");
    }
    submitter
        .submit_direct_conversation_founding_durable(authored)
        .await
}

/// Author, sign and submit the resolver-authorized founding Events.
///
/// The resolver's `CreationRequired.next_founding_input` carries the exact
/// founding evidence for this authority-evaluated pair. Coordinates are read
/// back by re-resolving after acceptance. The accepted authored unit already
/// provides the exact Realm/main coordinates for navigation; it grants no MLS readiness.
pub(super) fn founding_evidence_for_resolve(
    resolve: &arkret_sdk::DirectConversationResolveResponseBody,
) -> anyhow::Result<&arkret_sdk::DirectConversationFoundingAuthorityEvidence> {
    let arkret_sdk::DirectConversationResolveResponseBody::CreationRequired {
        next_founding_input,
    } = resolve
    else {
        anyhow::bail!("Direct Conversation resolver did not grant founding authority");
    };
    Ok(&next_founding_input.founding_authority_evidence)
}

pub async fn create_direct_conversation_from_resolve(
    submitter: &crate::event_submit::EventSubmitter,
    resolve: &arkret_sdk::DirectConversationResolveResponseBody,
    founder_account: &arkret_sdk::AccountId,
    peer_account: &arkret_sdk::AccountId,
) -> anyhow::Result<arkret_sdk::direct_conversation::DirectConversationFoundingPlan> {
    let founding_authority = founding_evidence_for_resolve(resolve)?;
    anyhow::ensure!(
        submitter.authority()? == founder_account,
        "Direct Conversation founder differs from the authenticated AccountId"
    );
    let trust_domain = submitter.service_describe().await?.trust_domain;
    let steps = crate::event_builders::build_direct_conversation_founding_steps(
        founder_account,
        peer_account,
        trust_domain,
        founding_authority,
    )?;
    let signed = submitter.author_event_unit(steps).await?;
    anyhow::ensure!(
        signed.len() == 4,
        "Direct Conversation founding requires four Events"
    );
    let plan = arkret_sdk::direct_conversation::DirectConversationFoundingPlan::from_events([
        signed[0].event(),
        signed[1].event(),
        signed[2].event(),
        signed[3].event(),
    ])?;
    let ids = signed
        .iter()
        .map(|event| event.event_id().to_string())
        .collect::<Vec<_>>();
    let results = direct_conversation_found(submitter, resolve, signed).await?;
    anyhow::ensure!(
        results.len() == 4
            && results
                .iter()
                .zip(&ids)
                .all(|(result, id)| &result.event_id == id),
        "accepted founding results differ from the exact authored unit"
    );
    Ok(plan)
}

pub(super) fn direct_conversation_peer_descriptor(
    peer: &str,
    peer_controller_account_id: Option<&str>,
) -> anyhow::Result<arkret_sdk::contact_operations::ContactPeer> {
    let actor_id: arkret_sdk::ActorId = serde_json::from_str(peer)?;
    Ok(match peer_controller_account_id {
        Some(controller_account_id) => arkret_sdk::contact_operations::ContactPeer::Agent {
            actor_id,
            controller_account_id: serde_json::from_str(controller_account_id)?,
        },
        None => arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: actor_id.as_account_id().cloned().ok_or_else(|| {
                anyhow::anyhow!("human Contact peer requires a complete AccountId actor")
            })?,
        },
    })
}

pub(crate) fn direct_conversation_coordinates(
    outcome: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
) -> Option<&arkret_sdk::direct_conversation::DirectConversationCoordinates> {
    outcome.coordinates()
}

pub(crate) fn direct_conversation_entry(
    outcome: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
) -> DirectConversationEntry {
    use arkret_sdk::direct_conversation::DirectConversationResolveResponseBody as Outcome;
    match outcome {
        Outcome::CreationRequired { .. } => DirectConversationEntry::ReadyToCreate,
        Outcome::AwaitingFounder { .. } => DirectConversationEntry::AwaitingFounder,
        Outcome::Provisional { .. } | Outcome::Found { .. } => DirectConversationEntry::Openable,
        Outcome::Suspended { .. } => DirectConversationEntry::Suspended,
        Outcome::CreationBlocked { .. } | Outcome::TemporarilyUnavailable { .. } => {
            DirectConversationEntry::Unavailable
        }
    }
}

/// Holder-device-only blockers are merged after the wire outcome is decoded;
/// they are deliberately never inserted into the serializable resolver DTO.
pub(crate) fn direct_conversation_client_local_blockers(
    state_store: &crate::state::LocalStateStore,
    peer: &str,
) -> std::collections::BTreeSet<arkret_sdk::direct_conversation::DirectConversationClientLocalBlocker>
{
    use arkret_sdk::direct_conversation::DirectConversationClientLocalBlocker as Local;

    let mut blockers = std::collections::BTreeSet::new();
    if crate::account_data::is_blocked(&state_store.client_blocklist_for_actor(peer), peer) {
        blockers.insert(Local::PersonalBlocked);
    }
    blockers
}

pub(crate) fn direct_conversation_entry_with_local_blockers(
    outcome: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
    local_blockers: &std::collections::BTreeSet<
        arkret_sdk::direct_conversation::DirectConversationClientLocalBlocker,
    >,
) -> DirectConversationEntry {
    let entry = direct_conversation_entry(outcome);
    // Current MLS checkpoint, epoch and send-secret readiness are checked at
    // the encrypted-write boundary. They do not become resolver blockers.
    if local_blockers.contains(
        &arkret_sdk::direct_conversation::DirectConversationClientLocalBlocker::PersonalBlocked,
    ) && matches!(entry, DirectConversationEntry::Openable)
    {
        DirectConversationEntry::Suspended
    } else {
        entry
    }
}

pub(crate) fn cached_direct_conversation_peer(
    state_store: &crate::state::LocalStateStore,
    realm_id: &str,
    _strand_id: &str,
) -> Option<String> {
    state_store
        .direct_conversation_peer(realm_id)
        .map(|peer| peer.contact_actor_id().to_string())
}

/// Opening a canonical Direct Conversation and changing an Agent's participation
/// policy are separate protocol operations.  The latter is best-effort here: a
/// stale selection state or restrictive current target policy may stop
/// the Agent from replying, but MUST NOT turn an already resolved conversation
/// into an unavailable navigation target.
pub(super) fn preserve_resolved_direct_conversation(
    agent_id: &str,
    outcome: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
    reply_enablement: anyhow::Result<()>,
) {
    if let Err(error) = reply_enablement {
        tracing::warn!(
            error = %error,
            agent_id,
            realm_id = direct_conversation_coordinates(outcome).map(|value| value.realm_id.to_string()),
            strand_id = direct_conversation_coordinates(outcome).map(|value| value.main_strand_id.to_string()),
            "owned Agent Direct Conversation resolved, but reply participation could not be enabled"
        );
    }
}

pub(super) async fn ensure_owned_agent_direct_reply(
    api: &crate::transport::TransportClient,
    controller: &arkret_sdk::AccountId,
    epoch: u64,
    agent_id: &str,
    outcome: &arkret_sdk::direct_conversation::DirectConversationResolveResponseBody,
) -> anyhow::Result<()> {
    let coordinates = direct_conversation_coordinates(outcome)
        .ok_or_else(|| anyhow::anyhow!("owned-Agent Direct Conversation omitted realm_id"))?;
    let realm_id = coordinates.realm_id.clone();
    let strand_id = coordinates.main_strand_id.clone();
    let scope = arkret_sdk::ParticipationScope::Strand {
        realm_id,
        strand_id,
    };
    let submitter = api.event_submitter()?;
    set_agent_participation(
        &submitter,
        agent_id,
        scope,
        garth::agent_participation::Change::EnableReplies,
        || {
            anyhow::ensure!(
                submitter.authority()? == controller
                    && epoch == crate::identity::device_directory::session_cache_epoch(),
                "Direct Conversation session changed before authoring participation"
            );
            Ok(())
        },
    )
    .await?;
    Ok(())
}

/// Bind Garth's controller intent to this device's active signer and UI session.
pub(crate) async fn set_agent_participation(
    submitter: &EventSubmitter,
    agent_id: &str,
    scope: arkret_sdk::ParticipationScope,
    change: garth::agent_participation::Change,
    check: impl Fn() -> anyhow::Result<()>,
) -> anyhow::Result<garth::agent_participation::Outcome> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let http = submitter.http();
    let controller = submitter.authority()?;
    garth::agent_participation::apply(
        http,
        garth::agent_participation::Target {
            controller,
            agent: agent_id,
            scope,
        },
        change,
        || {
            fence.check()?;
            check()
        },
        async |intent| {
            let event = submitter
                .author_independent_events(vec![intent])
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("Participation Event was not authored"))?
                .into_event();
            fence.check()?;
            submitter
                .verify_publication(arkret_wire::ActorPrivateEventSubmitRequestBody::new(event))
        },
        || crate::identity::agent_participation::forget(http.base_url().as_str(), agent_id),
    )
    .await
}

/// List the holder-private consent cells visible to the authenticated
/// holder. This is a display summary, never complete authoring input. Spec
/// `identity/consent-model.md` §3 / OpenAPI `ak.self.consent.read.list.v1`.
pub async fn consent_cells(
    http: &arkret_sdk::http_client::Client,
) -> anyhow::Result<Vec<arkret_sdk::ConsentView>> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let mut query = arkret_wire::cursor::PageQuery {
        cursor: None,
        limit: Some(200),
    };
    let mut cursors = std::collections::BTreeSet::new();
    let mut peers = std::collections::BTreeSet::new();
    let mut rows = Vec::new();
    loop {
        let page = http.consent_list(&query).await?;
        page.validate()?;
        fence.check()?;
        for row in page.consents {
            anyhow::ensure!(
                peers.insert(arkret_sdk::canonical::canonical_json_string(&row.peer)?),
                "Consent list repeated a frozen peer"
            );
            rows.push(row);
        }
        let Some(next) = page.next_cursor else {
            return Ok(rows);
        };
        anyhow::ensure!(
            cursors.insert(next.as_str().to_owned()),
            "Consent list repeated a cursor"
        );
        query.cursor = Some(next.as_str().to_owned());
    }
}

pub async fn identity_describe(
    http: &arkret_sdk::http_client::Client,
) -> anyhow::Result<arkret_sdk::ServiceDescribe> {
    http.identity_describe()
        .await
        .map_err(|error| anyhow::Error::new(error).context("identity describe"))
}

pub(crate) fn current_account_from_viewer(
    viewer: arkret_models_kernel::account_operations::AccountView,
) -> CurrentAccount {
    let display_name = viewer.profile.as_ref().and_then(|profile| {
        let value = profile.display_name.trim();
        (!value.is_empty()).then(|| value.to_owned())
    });
    let created_at = viewer
        .profile
        .as_ref()
        .map(|profile| arkret_sdk::canonical::format_timestamp_canonical(profile.created_at))
        .unwrap_or_default();
    CurrentAccount {
        principal_id: viewer.principal_id.clone(),
        handle: primary_handle_from_viewer(&viewer),
        display_name,
        created_at,
    }
}

pub(crate) fn primary_handle_from_viewer(
    viewer: &arkret_models_kernel::account_operations::AccountView,
) -> String {
    viewer
        .primary_handle_claim
        .as_ref()
        .filter(|claim| {
            claim.claim.subject_account_id.principal_id == viewer.principal_id
                && claim.status == arkret_models_identity::HandleClaimStatus::Verified
                && claim.revocation.is_none()
                && claim.cache_expires_at > arkret_canonical::Timestamp::now()
        })
        .map(|claim| &claim.claim.handle)
        .map(|handle| handle.canonical().trim())
        .filter(|handle| !handle.is_empty())
        .unwrap_or_default()
        .to_owned()
}

/// The list identifies the selected peer. The authenticated prestate
/// supplies the single cut used to author the replacement.
pub async fn update_contact_scopes(
    http: &arkret_sdk::http_client::Client,
    peer: &str,
    granted_to_peer_scopes: Vec<arkret_sdk::contact_operations::ContactScope>,
) -> anyhow::Result<()> {
    use super::super::contacts::{ContactCommand, require_contact_success, submit_command};
    let peer_actor: arkret_sdk::ActorId = serde_json::from_str(peer)?;
    let pending =
        crate::transport::contacts::pending::PendingOperation::begin(Some(serde_json::json!([
            "update_contact_scopes",
            peer_actor,
            granted_to_peer_scopes
        ])))
        .await?;
    if let Some(outcome) = pending.resume(http).await? {
        return crate::transport::contacts::require_contact_success(outcome);
    }
    let contacts = http.contacts_list().await?;
    let row = contacts
        .contacts
        .into_iter()
        .find(|row| {
            row.state == arkret_sdk::ContactState::Accepted
                && row.peer.contact_actor_id() == peer_actor
        })
        .ok_or_else(|| {
            anyhow::anyhow!("Contact scope update for `{peer}` requires a fresh accepted list row")
        })?;
    require_contact_success(
        submit_command(
            http,
            &pending,
            row.peer,
            ContactCommand::Update(granted_to_peer_scopes),
        )
        .await?,
    )
}

/// The holder-private blocklist, if requested, is committed separately
/// before this Contact tombstone. No local privacy flag goes on the wire.
pub async fn tombstone_contact(
    http: &arkret_sdk::http_client::Client,
    peer: &str,
    block_peer: bool,
) -> anyhow::Result<()> {
    use super::super::contacts::{ContactCommand, require_contact_success, submit_command};
    let peer_actor: arkret_sdk::ActorId = serde_json::from_str(peer)?;
    let pending =
        crate::transport::contacts::pending::PendingOperation::begin(Some(serde_json::json!([
            "tombstone_contact",
            peer_actor,
            block_peer
        ])))
        .await?;
    if let Some(outcome) = pending.resume(http).await? {
        return crate::transport::contacts::require_contact_success(outcome);
    }
    let contacts = http.contacts_list().await?;
    let row = contacts
        .contacts
        .into_iter()
        .find(|row| {
            row.state == arkret_sdk::ContactState::Accepted
                && row.peer.contact_actor_id() == peer_actor
        })
        .ok_or_else(|| {
            anyhow::anyhow!("Contact tombstone for `{peer}` requires a fresh accepted list row")
        })?;
    require_contact_success(
        submit_command(http, &pending, row.peer, ContactCommand::Tombstone).await?,
    )
}
