//! Inkson host coordination for Realm MLS admission.
//!
//! Session and SyncSignal access remains here, outside the pure MLS builders.
//!
//! Reconciles complete durable membership current with installed MLS groups.
//! Exact accepted join originals select human endpoints only when an Add is
//! needed; a bounded history window never stands in for current membership.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context as _;

pub(crate) use crate::mls::admission::mls_admission_authoring_lock;
use crate::runtime_helpers::boxed_future;
use crate::state::LocalStateStore;
use crate::state::realm_membership::*;
use crate::views::helpers::short_protocol_id;

async fn submit_mls_admission_for_invitee(
    api: &crate::transport::TransportClient,
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: String,
    account: &crate::config::ActiveAccountContext,
    invitee_id: String,
    target_device_id_override: Option<String>,
    membership_source: Option<arkret_wire::CurrentRevision>,
) -> anyhow::Result<Option<u64>> {
    let authoring_lock = mls_admission_authoring_lock(&realm_id);
    let _authoring_guard = authoring_lock.lock().await;
    let invitee_actor: arkret_sdk::ActorId = serde_json::from_str(&invitee_id)?;
    let invitee_principal = invitee_actor.signing_principal_id().as_str();
    let session = crate::transport::auth::AuthoringSessionFence::capture()?;
    anyhow::ensure!(
        session.belongs_to_account(&account.authority)
            && session.signer.device_id() == Some(account.device_id.as_str())
            && state_store
                .read(|store| store.active_authority().as_ref() == Some(&account.authority)),
        "MLS admission identity does not match the active account and device"
    );
    let actor_id = account.principal_id().as_str();
    let device_id = account.device_id.as_str();
    anyhow::ensure!(
        !state_store
            .read(|store| store.realm_projection_has_retired_minimal_metadata_marker(&realm_id)),
        "retired minimal-metadata Realm marker blocks MLS admission"
    );
    let needs_mls_admission = state_store.read(|store| {
        store.mls_checkpoint_for(&realm_id).is_some()
            || store.realm_projection_is_mls_encrypted(&realm_id)
    });
    if !needs_mls_admission {
        return Ok(None);
    }
    let admission_submitter = api
        .event_submitter()?
        .with_authority(account.authority.clone())
        .with_state_store(state_store.clone());
    if admission_submitter
        .has_pending_mls_admission_for_realm(&realm_id)
        .await?
    {
        let advanced = admission_submitter.drain_mls_outbound().await?;
        tracing::warn!(
            target: "mls_admission",
            realm = %short_protocol_id(&realm_id),
            invitee = %short_protocol_id(&invitee_id),
            advanced,
            "admission deferred: drove the exact durable admission unit that already owns this Realm transition"
        );
        anyhow::bail!("an exact durable MLS admission unit is still converging for this Realm");
    }
    // An owned Agent is a runtime endpoint in ordinary Realms as well as
    // Direct Conversations; it has no human invite-accepting device route.
    let target_agent = if target_device_id_override.is_none() {
        let http = api.sdk_http_client()?;
        current_owned_agent_endpoint(&http, &invitee_actor, &account.authority).await?
    } else {
        None
    };
    let device_scope = crate::secure_key_store::ActiveDeviceSeedScope {
        authority: account.authority.clone(),
        device_id: account.device_id.clone(),
    };
    let mut private_claim = None;
    let claim_route = if target_agent.is_some() {
        MemberJoinKeyPackageRoute {
            destination_id: invitee_actor
                .fixed_route_service_id()
                .ok_or_else(|| anyhow::anyhow!("Account invitee lacks its fixed Station"))?
                .to_string(),
            target_device_id: None,
        }
    } else if let Some(target_device_id) = target_device_id_override {
        anyhow::ensure!(
            invitee_actor == arkret_sdk::ActorId::account(account.authority.clone()),
            "device-targeted MLS admission is restricted to the active Account ActorId"
        );
        MemberJoinKeyPackageRoute {
            destination_id: account.authority.station_id.to_string(),
            target_device_id: Some(target_device_id),
        }
    } else if state_store.read(|store| store.realm_collaboration_role(&realm_id))
        == Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
    {
        direct_contact_claim_route(&api.sdk_http_client()?, &invitee_actor).await?
    } else if let Some(source) = membership_source.as_ref() {
        let realm = arkret_sdk::RealmId::new(realm_id.clone())?;
        let page = current_member_original(api, &realm, source).await?;
        let event = exact_member_original(&page, &realm, source)?;
        private_claim = super::private_admission::selected_leaf(
            &device_scope,
            &source.commit_id,
            &invitee_actor,
        )?;
        if private_claim.is_none() {
            private_claim = super::private_admission::load_join(&device_scope, event)?;
        }
        if let Some(claim) = &private_claim {
            let target = claim.target();
            anyhow::ensure!(
                target.actor_id == invitee_actor,
                "receipt names another member"
            );
            let arkret_wire::EndpointId::Device { device_id } = &target.endpoint else {
                anyhow::bail!("receipt has no human device endpoint")
            };
            MemberJoinKeyPackageRoute {
                destination_id: invitee_actor
                    .as_account_id()
                    .context("receipt target has no Station")?
                    .station_id
                    .to_string(),
                target_device_id: Some(device_id.to_string()),
            }
        } else {
            member_join_route_from_current_original(&page, &realm, &invitee_actor, source)?
        }
    } else {
        anyhow::bail!("MLS admission requires the exact current member revision")
    };
    let target_device_id = if target_agent.is_some() {
        None
    } else {
        claim_target_device_id(&claim_route)?
    };
    let group_id = state_store.read(|store| store.mls_checkpoint_for(&realm_id))
            .map(|snapshot| snapshot.group_id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "local MLS state is not ready; create or restore this device's MLS state before inviting into an encrypted Realm"
                )
            })?;
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    if private_claim.is_none()
        && let (Some(source), Some(target_device)) = (&membership_source, target_device_id)
    {
        private_claim = super::private_admission::load_leaf(
            &device_scope,
            &source.commit_id,
            &invitee_actor,
            &arkret_sdk::DeviceId::new(target_device)?,
        )?;
    }
    if target_agent.is_none()
        && membership_source.is_some()
        && state_store.read(|s| s.realm_collaboration_role(&realm_id))
            != Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
    {
        anyhow::ensure!(
            private_claim.is_some(),
            "ordinary Realm member needs its private admission receipt or leaf allocation"
        );
    }
    let claim_request_id = match private_claim.as_ref() {
        Some(claim) => claim.request_id.clone(),
        None => crate::mls_api_helpers::generate_mls_claim_request_id()?,
    };
    let mls_clients = crate::transport::EndpointClients::from_http(api.sdk_http_client()?);
    let claim_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id.clone())?,
    };
    let claim_outcome = mls_clients
        .mls()
        .claim_key_package(
            invitee_principal,
            &claim_scope,
            actor_id,
            device_id,
            Some(&claim_route.destination_id),
            &claim_request_id,
            target_device_id,
            &group_id,
            target_agent.as_ref(),
            membership_source
                .as_ref()
                .map(|revision| &revision.commit_id),
            private_claim.as_ref().map(|claim| &claim.authority),
        )
        .await?;
    claim_outcome
        .validate_shape()
        .map_err(|error| anyhow::anyhow!("KeyPackage claim outcome is invalid: {error}"))?;
    let claim_receipt = claim_outcome.claim_receipt;
    let claim = claim_outcome
        .claims
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("KeyPackage claim succeeded without a claim record"))?;
    anyhow::ensure!(
        crate::mls::governance_proof::claimed_actor_id(&claim, &claim_receipt)
            .map_err(anyhow::Error::msg)?
            == invitee_actor,
        "KeyPackage claim actor does not match the selected complete member ActorId"
    );
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(realm_id.clone())?,
    };
    let state_handle = state_store.clone();
    let current = if let Some(source) = membership_source.as_ref() {
        // Claim and source retrieval may await the network. Pin the member's
        // exact revision and the MLS transition to one newer complete cut;
        // a leave/rejoin cannot silently select its previous accepting device.
        let (_, latest) =
            read_admission_membership(&state_handle, &realm_id, &account.authority).await?;
        anyhow::ensure!(
            latest.joined.get(&invitee_id) == Some(source),
            "MLS admission membership changed while selecting its endpoint"
        );
        latest
            .mls_group
            .context("MLS admission requires verified durable current")?
    } else {
        let current_input = crate::mls::send_gate::MlsSendGateInput::capture(&state_handle, &scope);
        crate::mls::send_gate::read_durable_mls_current(&current_input, &scope)
            .await?
            .context("MLS admission requires verified durable current")?
    };
    // The product projection can lag the committed current index after a
    // membership update. Pin one verified cut for the handshake and Event.
    let binding = crate::mls::governance_proof::binding_for_current_transition(&current)
        .map_err(anyhow::Error::msg)?;
    session.check_session_identity()?;
    let local_state = state_store.read(|store| store.clone());
    let admission = crate::mls::admission::build_admission_events_with_binding(
        &local_state,
        secure_store.as_ref(),
        &scope,
        &account.authority,
        actor_id,
        &account.device_id,
        &claim,
        &claim_request_id,
        &claim_receipt,
        Some(&binding),
    )
    .map_err(|err| anyhow::anyhow!(err))?;
    let next_epoch = admission.staged_checkpoint.epoch;
    let invitee_device_id = claim.device_id.clone();
    let authored_commit = admission_submitter
        .author_for_direct_submission(&admission.commit)
        .await?;
    session.check_session_identity()?;
    let welcomes = (admission.welcomes)(authored_commit.event()).map_err(anyhow::Error::msg)?;
    boxed_future(|| {
        admission_submitter.submit_mls_commit(
            authored_commit,
            welcomes,
            account.device_id.clone(),
            admission.authority_hints,
            state_store,
            admission.public_material,
            admission.staged_checkpoint,
        )
    })
    .await?;
    tracing::debug!(
        realm = %short_protocol_id(&realm_id),
        invitee_device = %invitee_device_id
            .as_ref()
            .map(|device| short_protocol_id(device.as_str()))
            .unwrap_or_else(|| "agent".to_owned()),
        "submitted MLS admission for accepted Commit and Welcome delivery"
    );
    Ok(Some(next_epoch))
}

/// Resolve the current authorized runtime, never a stale local Agent projection.
pub(super) async fn current_owned_agent_endpoint(
    http: &arkret_sdk::http_client::Client,
    invitee_actor: &arkret_sdk::ActorId,
    controller: &arkret_sdk::AccountId,
) -> anyhow::Result<Option<arkret_sdk::MlsEndpointIdentity>> {
    Ok(
        match http
            .agent_get(invitee_actor.signing_principal_id().as_str())
            .await
        {
            Ok(view) => {
                anyhow::ensure!(
                    view.agent.lifecycle == arkret_sdk::AgentLifecycleState::Active,
                    "Agent is not active"
                );
                let keys = view
                    .key_state
                    .context("Agent runtime key state is unavailable")?;
                anyhow::ensure!(
                    keys.controller_account_id == *controller
                        && invitee_actor.fixed_route_service_id() == Some(&controller.station_id),
                    "Agent claim does not belong to the current controller Account"
                );
                let key = keys
                    .active_authorizations
                    .iter()
                    .find(|key| {
                        key.expires_at
                            .is_none_or(|expiry| expiry > crate::clock::now_utc())
                    })
                    .context("Agent has no current authorized runtime key")?;
                Some(arkret_sdk::MlsEndpointIdentity::agent_runtime(
                    keys.agent_id,
                    key.verification_method.clone(),
                    key.authorized_event_ref.clone(),
                )?)
            }
            Err(arkret_sdk::http_client::Error::Api { status: 404, .. }) => None,
            Err(error) => return Err(error.into()),
        },
    )
}

/// The authenticated Contact list supplies the peer endpoint for a founding membership,
/// which has no Realm invite/accept Event. This is only a claim selector: the
/// current signed KeyPackage claim and governance proof still authorize Add.
async fn direct_contact_claim_route(
    http: &arkret_sdk::http_client::Client,
    peer: &arkret_sdk::ActorId,
) -> anyhow::Result<MemberJoinKeyPackageRoute> {
    let account = peer.as_account_id().ok_or_else(|| {
        anyhow::anyhow!("Direct Conversation human admission requires an exact AccountId")
    })?;
    let contacts = http.contacts_list().await?;
    let row = contacts
        .contacts
        .iter()
        .find(|row| row.peer.contact_actor_id() == *peer)
        .ok_or_else(|| anyhow::anyhow!("Direct Conversation peer has no accepted Contact row"))?;
    row.validate_shape()?;
    let endpoint = row.peer_endpoint.as_ref().ok_or_else(|| {
        anyhow::anyhow!("accepted Contact has no verified peer endpoint selector")
    })?;
    let device = &endpoint.device_id;
    Ok(MemberJoinKeyPackageRoute {
        destination_id: account.station_id.to_string(),
        target_device_id: Some(device.to_string()),
    })
}

/// Only the current join's accepted original can select the accepting human
/// endpoint. Its exact one-row stream coordinate avoids replaying the Realm.
async fn current_member_original(
    api: &crate::transport::TransportClient,
    realm: &arkret_sdk::RealmId,
    source: &arkret_wire::CurrentRevision,
) -> anyhow::Result<crate::models::BackfillView> {
    api.event_submitter()?
        .scan_stream(
            &arkret_sdk::StreamRef::Realm {
                realm_id: realm.clone(),
            },
            source.stream_position.checked_sub(1),
            1,
        )
        .await
}

fn exact_member_original<'a>(
    page: &'a crate::models::BackfillView,
    realm: &arkret_sdk::RealmId,
    source: &arkret_wire::CurrentRevision,
) -> anyhow::Result<&'a arkret_wire::Event> {
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    anyhow::ensure!(
        page.0.committed_events.len() == 1,
        "MLS admission current join original is not disclosed"
    );
    let item = &page.0.committed_events[0];
    anyhow::ensure!(
        item.commit().stream_ref == stream
            && item.commit().stream_position == source.stream_position
            && item.commit().commit_id == source.commit_id,
        "MLS admission join original differs from its exact current revision"
    );
    item.reducer_input()
        .context("MLS admission current join original is withheld")
}

fn member_join_route_from_current_original(
    page: &crate::models::BackfillView,
    realm: &arkret_sdk::RealmId,
    invitee: &arkret_sdk::ActorId,
    source: &arkret_wire::CurrentRevision,
) -> anyhow::Result<MemberJoinKeyPackageRoute> {
    let event = exact_member_original(page, realm, source)?;
    anyhow::ensure!(
        event.realm_id().as_ref() == Some(realm)
            && matches!(&event.scope_ref, arkret_sdk::ScopeRef::Realm { realm_id } if realm_id == realm)
            && event.actor_id == *invitee,
        "MLS admission join original belongs to another Realm or Actor"
    );
    let subject = match event.kind {
        arkret_sdk::EventKind::MemberState => {
            use arkret_models_collaboration::governance::membership_invite::{
                MembershipPayload, MembershipPayloadState,
            };
            let payload: MembershipPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            anyhow::ensure!(
                payload.membership == MembershipPayloadState::Join
                    && payload.member_id == *invitee
                    && payload.realm_id.as_ref().is_none_or(|id| id == realm),
                "MLS admission self-join differs from its current Realm member"
            );
            payload
                .member_id
                .as_account_id()
                .cloned()
                .context("MLS admission self-join has no human Account endpoint")?
        }
        arkret_sdk::EventKind::InviteAccept => {
            let payload: arkret_sdk::InviteAcceptPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            payload.validate_actor(&event.actor_id)?;
            event
                .actor_id
                .as_account_id()
                .cloned()
                .context("invite acceptance requires a human Account")?
        }
        arkret_sdk::EventKind::RealmInviteLinkAccept => {
            let _payload: arkret_sdk::RealmInviteLinkAcceptPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            event
                .actor_id
                .as_account_id()
                .cloned()
                .context("MLS admission invite-link accept has no human Account endpoint")?
        }
        _ => anyhow::bail!("MLS admission current join has no accepting human endpoint"),
    };
    anyhow::ensure!(
        arkret_sdk::ActorId::account(subject.clone()) == *invitee,
        "MLS admission join subject differs from its current member"
    );
    let device = crate::sync_parse::accepted_human_event_signing_device(event)
        .context("MLS admission join original has no accepting device proof")?;
    Ok(MemberJoinKeyPackageRoute {
        destination_id: subject.station_id.to_string(),
        target_device_id: Some(device.to_string()),
    })
}

pub(crate) fn realm_mls_roster_matches_complete_membership_hint(
    state_store: &LocalStateStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    realm_id: &str,
    actor_id: &str,
    device_id: &str,
) -> bool {
    let Some(account) = crate::presentation::current_context()
        .and_then(|context| context.active_account.try_get().ok())
        .flatten()
    else {
        return false;
    };
    if account.principal_id().as_str() != actor_id || account.device_id.as_str() != device_id {
        return false;
    }
    crate::mls::runtime::realm_mls_roster_matches_complete_membership_hint(
        state_store,
        secure_store,
        realm_id,
        &account.authority,
        &account.device_id,
    )
    .unwrap_or(false)
}

pub(crate) type CheckpointCoordinates = (String, u64, Option<arkret_sdk::EventId>);

pub(crate) fn mls_admission_candidate_realms_for_actor(
    store: &LocalStateStore,
    actor_id: &str,
) -> BTreeMap<String, CheckpointCoordinates> {
    if principal_core_key(actor_id).is_none() {
        return BTreeMap::new();
    }
    let mut checkpoints = store.realm_mls_checkpoint_coordinates();
    checkpoints.retain(|realm, _| store.realm_projection_is_mls_encrypted(realm));
    checkpoints
}

/// Admin-side admission reconciliation — closes the invite-time race.
///
/// `submit_mls_admission_for_invitee` historically ran the instant an invite
/// was sent, before the invitee had accepted and published an MLS KeyPackage:
/// the claim failed, no `ak.mls.welcome` was produced, and the invitee was
/// stuck "waiting for a Welcome". This pass runs after durable Realm changes
/// and explicit deferred retries — for every Realm member who has actually
/// joined (`membership=join`) but is not yet in this
/// device's MLS group, it (re)attempts admission. Members already in the group
/// are skipped (no commit spam); members who still have not published a
/// KeyPackage are reported as deferred so the caller can apply bounded backoff.
///
/// The outcome separates completed and deferred work. That prevents an opaque
/// account cursor from being abused as a retry clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MlsAdmissionReconcileOutcome {
    pub admitted: usize,
    pub deferred: usize,
}

pub(crate) async fn read_admission_membership(
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    account: &arkret_sdk::AccountId,
) -> anyhow::Result<(
    BTreeSet<String>,
    crate::state::current_index::RealmAdmissionCurrent,
)> {
    let realm = arkret_sdk::RealmId::new(realm_id.to_owned())?;
    let location = state_store.read(|store| store.current_index_location());
    let index = crate::state::CurrentIndex::open_committed(account, location, || {
        state_store.read(|store| {
            anyhow::ensure!(
                store.active_authority().as_ref() == Some(account),
                "MLS admission current read crossed its Account"
            );
            anyhow::ensure!(
                !store.current_reset_required(),
                "MLS admission current awaits a fresh Account baseline"
            );
            Ok(store.current_generation())
        })
    })
    .await?;
    let current = index.read_realm_admission_ready(&realm).await?;
    anyhow::ensure!(
        state_store.read(|store| store.active_authority().as_ref() == Some(account)
            && !store.current_reset_required()
            && store.current_generation() == current.generation),
        "MLS admission Account or current changed while reading current"
    );
    Ok((current.joined.keys().cloned().collect(), current))
}

/// Only suppress repeated idle work after rereading the installed, complete
/// membership current. No authoring operation consumes this value as evidence.
#[derive(Clone, PartialEq)]
struct SettledAdmission {
    governance: u64,
    joined: BTreeMap<String, arkret_wire::CurrentRevision>,
    group: Option<arkret_wire::MlsGroupValue>,
    local: CheckpointCoordinates,
}

#[derive(Default)]
pub(crate) struct AdmissionSchedule {
    // Session generation, device list revision, directory reset and controller updates.
    scope: Option<(u64, u64, u64, u64)>,
    realms: BTreeMap<String, SettledAdmission>,
}

impl AdmissionSchedule {
    pub(crate) fn begin(
        &mut self,
        scope: (u64, u64, u64, u64),
        candidates: &BTreeMap<String, CheckpointCoordinates>,
    ) {
        if self.scope != Some(scope) {
            self.realms.clear();
            self.scope = Some(scope);
        }
        self.realms
            .retain(|realm, _| candidates.contains_key(realm));
    }
}

/// Device rows may be shared only within this reconciliation pass. The host
/// invalidates the pass when its account or device-directory revision changes.
pub(crate) struct AdmissionDevices<'a> {
    account: &'a crate::config::ActiveAccountContext,
    current: &'a dyn Fn() -> bool,
    rows: Option<Vec<arkret_sdk::AccountDeviceSummary>>,
    schedule: &'a mut AdmissionSchedule,
}

impl<'a> AdmissionDevices<'a> {
    pub(crate) fn new(
        account: &'a crate::config::ActiveAccountContext,
        current: &'a dyn Fn() -> bool,
        schedule: &'a mut AdmissionSchedule,
    ) -> Self {
        Self {
            account,
            current,
            rows: None,
            schedule,
        }
    }

    async fn read(
        &mut self,
        http: &arkret_sdk::http_client::Client,
    ) -> anyhow::Result<&[arkret_sdk::AccountDeviceSummary]> {
        anyhow::ensure!((self.current)(), "MLS reconciliation session changed");
        if self.rows.is_none() {
            let viewer = crate::transport::keys::list_devices(http).await?;
            anyhow::ensure!(
                (self.current)() && &viewer.principal_id == self.account.principal_id(),
                "MLS device viewer changed during reconciliation"
            );
            self.rows = Some(viewer.devices);
        }
        Ok(self.rows.as_deref().unwrap_or_default())
    }
}

#[cfg(feature = "spec-conformance")]
pub(crate) async fn reconcile_account_mls_admissions(
    api: &crate::transport::TransportClient,
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: String,
    account: &crate::config::ActiveAccountContext,
) -> anyhow::Result<MlsAdmissionReconcileOutcome> {
    let mut schedule = AdmissionSchedule::default();
    let mut devices = AdmissionDevices::new(account, &|| true, &mut schedule);
    reconcile_mls_admissions_for_realm(api, state_store, realm_id, None, &mut devices).await
}

pub(crate) async fn reconcile_mls_admissions_for_realm(
    api: &crate::transport::TransportClient,
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: String,
    checkpoint: Option<CheckpointCoordinates>,
    devices: &mut AdmissionDevices<'_>,
) -> anyhow::Result<MlsAdmissionReconcileOutcome> {
    anyhow::ensure!((devices.current)(), "MLS reconciliation session changed");
    let account = devices.account;
    let actor_id = account.principal_id().as_str();
    let device_id = account.device_id.as_str();
    // A locally staged Add may already contain the peer while its durable
    // Commit/Welcome delivery is still pending. Resume that exact unit before
    // using the roster to decide there is no admission work left.
    let submitter = api
        .event_submitter()?
        .with_authority(account.authority.clone())
        .with_state_store(state_store.clone());
    if submitter
        .has_pending_mls_admission_for_realm(&realm_id)
        .await?
    {
        submitter.drain_mls_outbound().await?;
        if submitter
            .has_pending_mls_admission_for_realm(&realm_id)
            .await?
        {
            return Ok(MlsAdmissionReconcileOutcome {
                admitted: 0,
                deferred: 1,
            });
        }
    }
    // Account summaries only wake this pass. The complete durable current cut,
    // rather than its bounded display/history window, supplies joined members.
    let (joined_members, membership_current) =
        read_admission_membership(state_store, &realm_id, &account.authority).await?;
    let ordinary = state_store.read(|store| {
        store.realm_collaboration_role(&realm_id).is_none()
            && store.direct_conversation_peer(&realm_id).is_none()
    });
    let basis = checkpoint
        .filter(|_| {
            ordinary
                && membership_current.direct_binding.is_none()
                && membership_current.mls_group.is_some()
        })
        .map(|local| SettledAdmission {
            governance: membership_current.governance_generation,
            joined: membership_current.joined.clone(),
            group: membership_current.mls_group.clone(),
            local,
        });
    if basis.is_some() && devices.schedule.realms.get(&realm_id) == basis.as_ref() {
        anyhow::ensure!((devices.current)(), "MLS reconciliation session changed");
        return Ok(MlsAdmissionReconcileOutcome::default());
    }
    devices.schedule.realms.remove(&realm_id);
    let self_actor = arkret_sdk::ActorId::account(account.authority.clone()).to_string();
    if !joined_members.contains(&self_actor) {
        return Ok(MlsAdmissionReconcileOutcome::default());
    }
    // Only Realms this device can admit into: holding MLS state ⇒ able to build
    // the commit + Welcome. Without a snapshot we are not an admit-capable
    // member and have nothing to reconcile.
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let roster: Option<(
        BTreeSet<String>,
        BTreeSet<String>,
        Vec<arkret_sdk::MlsEndpointIdentity>,
    )> = state_store.read(|store| {
        let Some(member_ids) = crate::mls::runtime::mls_group_member_actor_ids_for_effective_scope(
            store,
            secure_store.as_ref(),
            &realm_id,

            &account.authority,
            &account.device_id,
        ) else {
            // No local group roster: either no snapshot, the device
            // snapshot secret could not be loaded, or the envelope failed
            // to decrypt. Any of these silently aborts admission — surface
            // it at WARN (wasm tracing is capped at WARN). (mls-admission-debug)
            tracing::warn!(
                target: "mls_admission",
                realm = %short_protocol_id(&realm_id),
                actor = %short_protocol_id(actor_id),
                device = %short_protocol_id(device_id),
                has_snapshot = store.mls_checkpoint_for(&realm_id).is_some(),
                "admission aborted: cannot read local MLS group roster (snapshot/secret/decrypt) — no member can be admitted"
            );
            return None;
        };
        let Some(endpoints) = crate::mls::runtime::mls_group_member_endpoints_for_effective_scope(
            store,
            secure_store.as_ref(),
            &realm_id,

            &account.authority,
            &account.device_id,
        ) else {
            tracing::warn!(
                target: "mls_admission",
                realm = %short_protocol_id(&realm_id),
                "admission aborted: cannot read local MLS endpoint roster"
            );
            return None;
        };
        Some((
            member_ids
                .into_iter()
                .map(|actor| actor.to_string())
                .collect(),
            endpoints
                .iter()
                .filter_map(|endpoint| match endpoint {
                    arkret_sdk::MlsEndpointIdentity::HumanDevice { device_id, .. } => {
                        Some(device_id.to_string())
                    }
                    _ => None,
                })
                .collect(),
            endpoints,
        ))
    });
    let Some((group_member_ids, group_device_ids, group_endpoints)) = roster else {
        return Ok(MlsAdmissionReconcileOutcome::default());
    };
    resolve_current_member_add_bindings(
        state_store,
        &realm_id,
        &account.authority,
        &membership_current,
        &group_member_ids,
    );
    // Joined Realm members not yet represented in the MLS group, plus current
    // same-account devices that need their own endpoint leaf. Actor membership
    // and endpoint admission are intentionally separate: deduplicating by
    // ActorId would strand every fresh device without a Welcome.
    let mut pending: Vec<(String, Option<String>)> = joined_members
        .into_iter()
        .filter(|id| {
            let id = id.trim();
            !id.is_empty() && id != self_actor && !group_member_ids.contains(id)
        })
        .map(|actor_id| (actor_id, None))
        .collect();
    let http = api.sdk_http_client()?;
    // Founding recovery follows the authenticated resolver. A bound owned
    // Agent also needs a fresh Welcome after its accepted runtime authorization
    // changes; ActorId membership alone cannot attest the current endpoint.
    let direct_peer = state_store.read(|store| store.direct_conversation_peer(&realm_id));
    let mut direct_admission_pending = false;
    if let Some(peer) = direct_peer {
        let resolved = http
            .direct_conversation_resolve(
                &arkret_sdk::direct_conversation::DirectConversationResolveRequestBody {
                    peer: peer.clone(),
                },
            )
            .await?;
        resolved.validate_shape()?;
        if let arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Provisional {
            coordinates,
            peer_mls_admission,
            ..
        } = resolved
        {
            anyhow::ensure!(
                coordinates.realm_id.as_str() == realm_id,
                "Direct admission resolver changed the existing Realm"
            );
            let peer_actor = peer.contact_actor_id().to_string();
            direct_admission_pending = peer_mls_admission
                != arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Durable;
            if matches!(peer_mls_admission,
                arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Missing
                | arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::RepairRequired)
            {
                if !pending.iter().any(|(actor, _)| actor == &peer_actor) {
                    pending.push((peer_actor, None));
                }
            } else {
                pending.retain(|(actor, _)| actor != &peer_actor);
            }
        }
        if let arkret_sdk::contact_operations::ContactPeer::Agent {
            actor_id: peer_actor,
            controller_account_id,
        } = &peer
            && *controller_account_id == account.authority
        {
            let current = current_owned_agent_endpoint(&http, peer_actor, &account.authority)
                .await?
                .context("owned Agent has no current runtime endpoint")?;
            if !group_endpoints.contains(&current) {
                let peer_actor = peer_actor.to_string();
                if !pending.iter().any(|(actor, _)| actor == &peer_actor) {
                    pending.push((peer_actor, None));
                }
            }
        }
    }
    let active_devices = devices.read(&http).await?;
    pending.extend(
        active_devices
            .iter()
            .filter(|device| {
                device.status == arkret_sdk::DeviceSummaryStatus::Active
                    && device.device_id != account.device_id
                    && !group_device_ids.contains(device.device_id.as_str())
            })
            .map(|device| (self_actor.clone(), Some(device.device_id.to_string()))),
    );
    if pending.is_empty() {
        if let Some(basis) = basis {
            anyhow::ensure!((devices.current)(), "MLS reconciliation session changed");
            devices.schedule.realms.insert(realm_id, basis);
            return Ok(MlsAdmissionReconcileOutcome::default());
        }
        if state_store.read(|store| store.realm_collaboration_role(&realm_id))
            != Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
        {
            return Ok(MlsAdmissionReconcileOutcome::default());
        }
        if membership_current.direct_binding.is_some() {
            return Ok(MlsAdmissionReconcileOutcome {
                admitted: 0,
                deferred: usize::from(direct_admission_pending),
            });
        }
        // Only unfinished Direct founding needs its immutable original unit.
        // Ordinary or already-bound idle Realms never scan history here.
        let backfill = api.event_submitter()?.backfill(&realm_id).await?;
        let accepted_events = backfill.events();
        crate::mls::direct_binding::diagnostic_stage("admission_binding", "entered");
        let local_state = state_store.read(|store| store.clone());
        let result = crate::mls::direct_binding::ensure_binding(
            api,
            &local_state,
            &state_store.clone(),
            &realm_id,
            &backfill,
        )
        .await;
        crate::mls::direct_binding::diagnostic_stage(
            "admission_binding",
            if result.is_ok() {
                "completed"
            } else {
                "failed"
            },
        );
        result?;
        return Ok(MlsAdmissionReconcileOutcome {
            admitted: 0,
            deferred: usize::from(
                local_state.realm_collaboration_role(&realm_id)
                    == Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
                    && !accepted_events
                        .iter()
                        .any(|event| event.kind == arkret_sdk::EventKind::DirectConversationBound),
            ),
        });
    }
    tracing::warn!(
        target: "mls_admission",
        realm = %short_protocol_id(&realm_id),
        pending = %pending
            .iter()
            .map(|(actor, device)| device.as_deref().map_or_else(
                || short_protocol_id(actor),
                |device| format!("{}@{}", short_protocol_id(actor), short_protocol_id(device)),
            ))
            .collect::<Vec<_>>()
            .join(","),
        group_members = group_member_ids.len(),
        "admission reconcile: attempting to admit joined members not yet in MLS group"
    );
    let mut outcome = MlsAdmissionReconcileOutcome::default();
    for (invitee_id, target_device_id) in pending {
        anyhow::ensure!((devices.current)(), "MLS reconciliation session changed");
        match boxed_future(|| {
            submit_mls_admission_for_invitee(
                api,
                state_store,
                realm_id.clone(),
                account,
                invitee_id.clone(),
                target_device_id.clone(),
                membership_current.joined.get(&invitee_id).cloned(),
            )
        })
        .await
        {
            Ok(Some(epoch)) => {
                outcome.admitted += 1;
                tracing::warn!(
                    target: "mls_admission",
                    realm = %short_protocol_id(&realm_id),
                    invitee = %short_protocol_id(&invitee_id),
                    target_device = ?target_device_id,
                    epoch,
                    "admission succeeded: Welcome produced for invitee"
                );
            }
            Ok(None) => {
                tracing::warn!(
                    target: "mls_admission",
                    realm = %short_protocol_id(&realm_id),
                    invitee = %short_protocol_id(&invitee_id),
                    target_device = ?target_device_id,
                    "admission no-op: realm not MLS-admittable from this device"
                );
            }
            // A non-fatal failure (most commonly: invitee has not published a
            // KeyPackage yet) is reported to the explicit retry scheduler.
            // Previously logged at DEBUG, which wasm tracing silences — the
            // invisible swallow is why a permanently-stuck invitee produced no
            // observable signal. Surface the actual error at WARN.
            // (mls-admission-debug)
            Err(error) => {
                outcome.deferred += 1;
                tracing::warn!(
                    target: "mls_admission",
                    realm = %short_protocol_id(&realm_id),
                    invitee = %short_protocol_id(&invitee_id),
                    target_device = ?target_device_id,
                    %error,
                    "admission deferred: claim/commit/welcome step failed (bounded retry scheduled)"
                );
            }
        }
    }
    if outcome.admitted > 0 {
        // Add acceptance does not finish Direct founding. Keep the bounded
        // resolver retry alive until durable consume permits the binding;
        // a pending claim may also become repair_required without a new Event.
        if direct_admission_pending {
            outcome.deferred += 1;
        }
        let (_, current) =
            read_admission_membership(state_store, &realm_id, &account.authority).await?;
        let members = state_store.read(|store| {
            crate::mls::runtime::mls_group_member_actor_ids_for_effective_scope(
                store,
                secure_store.as_ref(),
                &realm_id,
                &account.authority,
                &account.device_id,
            )
            .map(|members| {
                members
                    .into_iter()
                    .map(|member| member.to_string())
                    .collect::<BTreeSet<_>>()
            })
        });
        if let Some(members) = members {
            resolve_current_member_add_bindings(
                state_store,
                &realm_id,
                &account.authority,
                &current,
                &members,
            );
        }
    }
    Ok(outcome)
}

/// A locally installed Add and a complete current cut must describe the same
/// accepted epoch before tracked joins can release their send gate. This also
/// runs on idle reconciliation, when a previously accepted epoch catches up.
fn resolve_current_member_add_bindings(
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    account: &arkret_sdk::AccountId,
    current: &crate::state::current_index::RealmAdmissionCurrent,
    members: &BTreeSet<String>,
) {
    let Some(group) = &current.mls_group else {
        return;
    };
    if group.covered_key_access_revision != group.current_key_access_revision
        || *members != current.joined.keys().cloned().collect::<BTreeSet<_>>()
    {
        return;
    }
    let ready = |store: &LocalStateStore| {
        store.active_authority().as_ref() == Some(account)
            && !store.current_reset_required()
            && store.current_generation() == current.generation
            && store
                .mls_checkpoint_for_scope(&group.effective_scope)
                .is_some_and(|checkpoint| {
                    checkpoint.epoch == group.epoch
                        && store
                            .mls_group_state_ref_for_scope(
                                &group.effective_scope,
                                &checkpoint.group_id,
                                checkpoint.epoch,
                            )
                            .ok()
                            .as_ref()
                            == Some(&group.current_mls_commit_event_ref)
                })
            && store
                .move_submissions_for_realm(realm_id)
                .iter()
                .any(|record| {
                    record.kind == "mls_member_add"
                        && record.state == crate::state::MoveSubmissionState::PendingMlsBinding
                })
    };
    if state_store.read(ready) {
        state_store.write(|store| {
            if ready(store) {
                store.resolve_member_add_mls_bindings(realm_id);
            }
        });
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
