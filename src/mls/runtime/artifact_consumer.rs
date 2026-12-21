//! Install accepted MLS transitions into this device's provider state.
//!
//! An MLS transition is installable exactly when the governance Station has
//! committed its Event into the scope's own independent commit stream, so every
//! entry point here takes the accepted full committed-event view (or, for a Welcome, the
//! producer-signed delivery plus the accepted Commit it names). Nothing asks a
//! separate endpoint whether a transition was accepted, and nothing installs
//! provider state that is not bound to an exact commit coordinate.
//!
//! The install order per group is genesis, then each commit in epoch order. A
//! commit whose base epoch this device does not hold is left for a later pass
//! rather than applied out of order.

use arkret_wire::{CommittedEventFullView, CommittedEventView};
pub(crate) use garth::mls::MlsInstallOutcome;
use garth::mls::accepted_artifact::{AcceptedMlsTransition, accepted_mls_transition};

use crate::mls::governance_proof::MlsLeafAuthorityHint;
use crate::runtime::input::StateStoreHandle;

fn describe(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// The claim a Welcome names, as read from and verified against this
/// endpoint's own Station.
pub(crate) struct VerifiedWelcomeClaim {
    pub(crate) record: arkret_sdk::KeyPackageClaimRecord,
    pub(crate) outcome: arkret_sdk::KeyPackagesClaimResponseBody,
    pub(crate) station: arkret_sdk::DidCoreId,
}

// Preserve the existing 200-row network page size and finite captured head.
// Only relevant original artifact carriers consume this additional memory cap.
const MAX_RECOVERY_MATERIAL_BYTES: usize = 8 * 1024 * 1024;

type RecoverySnapshot = arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
    arkret_sdk::StreamRef,
    arkret_wire::RealmStateSnapshot,
>;
type RecoveryAnchor = arkret_sdk::http_client::own_station_results::BoundOwnStationResponse<
    arkret_wire::StreamScanRequestBody,
    arkret_wire::StreamScanResponseBody,
>;

/// Original private HTTP carriers remain live until the last durable install.
/// The local base is a candidate identity, never an authorization predecessor.
struct OwnRecoveryTail {
    client: arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    snapshot: RecoverySnapshot,
    anchor: RecoveryAnchor,
    pages: Vec<garth::own_station_results::OwnStationScanPage>,
    current: arkret_wire::MlsGroupValue,
    replica: garth::own_station_results::OwnStationReplica,
    expected_head: arkret_wire::CommitStreamHead,
}

impl OwnRecoveryTail {
    fn check_session(&self) -> Result<(), String> {
        self.snapshot.value().map_err(describe)?;
        if self.replica.head(&self.expected_head.stream_ref) != Some(&self.expected_head) {
            return Err("MLS recovery prefix has not reached its exact current head".into());
        }
        self.anchor.value().map_err(describe)?;
        for page in &self.pages {
            page.rows().map_err(describe)?;
        }
        self.client.check_session().map_err(describe)
    }

    fn full_rows(&self) -> Result<Vec<CommittedEventFullView>, String> {
        self.check_session()?;
        let mut rows = self
            .anchor
            .value()
            .map_err(describe)?
            .committed_events
            .clone();
        for page in &self.pages {
            rows.extend_from_slice(page.rows().map_err(describe)?);
        }
        let target = rows
            .iter()
            .position(|row| row.commit().event_ref == self.current.current_mls_commit_event_ref)
            .ok_or("authorized MLS tail does not reach its exact current Event")?;
        rows.truncate(target + 1);
        rows.into_iter()
            .map(|row| match row {
                CommittedEventView::Full(full) => Ok(full),
                CommittedEventView::Withheld(_) => {
                    Err("MLS recovery lineage contains a withheld original".to_owned())
                }
            })
            .collect()
    }

    fn check_install(
        &self,
        store: &crate::state::LocalStateStore,
        authority: &arkret_sdk::AccountId,
        scope: &arkret_sdk::ScopeRef,
        expected_base: &arkret_sdk::EventId,
        expected_epoch: u64,
        expected_checkpoint: &garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    ) -> Result<(), String> {
        self.check_session()?;
        if self.client.session().map_err(describe)?.account_id() != authority
            || store.active_authority().as_ref() != Some(authority)
            || store.current_reset_required()
            || store.current_mls_group_for_scope(scope).as_ref() != Some(&self.current)
        {
            return Err("MLS recovery account or exact current changed before installation".into());
        }
        let base = store
            .mls_checkpoint_for_scope_and_group(
                scope,
                scope.canonical_mls_group_id().map_err(describe)?.as_str(),
            )
            .ok_or("MLS recovery local base disappeared")?;
        require_unchanged_recovery_base(&base, expected_checkpoint, expected_base, expected_epoch)
    }
}

// Network proof acquisition pins the accepted lineage coordinate, not a private
// receive ratchet. Freeze the latest executable state only after that proof is
// available; every subsequent installation still uses the full checkpoint CAS.

/// Resolve the exact accepted Commit a Welcome names on the scope's own stream.
///
/// The delivery carries only an `EventId`, and there is no Realm-global order
/// to look it up in, so the scan walks the one independent stream the Welcome's
/// `effective_scope` belongs to.
pub(crate) struct AcceptedWelcomeCommit {
    client: arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    response: RecoveryAnchor,
}

impl AcceptedWelcomeCommit {
    fn full(&self) -> Result<&CommittedEventFullView, String> {
        self.client.check_session().map_err(describe)?;
        let [CommittedEventView::Full(full)] = self
            .response
            .value()
            .map_err(describe)?
            .committed_events
            .as_slice()
        else {
            return Err("Welcome accepted original is withheld or ambiguous".into());
        };
        Ok(full)
    }

    fn check_install(
        &self,
        store: &crate::state::LocalStateStore,
        authority: &arkret_sdk::AccountId,
    ) -> Result<(), String> {
        self.full()?;
        if self.client.session().map_err(describe)?.account_id() != authority
            || store.active_authority().as_ref() != Some(authority)
            || store.current_reset_required()
        {
            return Err("Welcome account/session changed before installation".into());
        }
        Ok(())
    }
}

async fn accepted_welcome_original(
    client: arkret_sdk::http_client::own_station_results::OwnStationStateClient,
    delivery: &arkret_wire::MlsWelcomeDelivery,
) -> Result<Option<AcceptedWelcomeCommit>, String> {
    let stream_ref =
        arkret_wire::StreamRef::from_scope(&delivery.effective_scope, None).map_err(describe)?;
    let mut after_position = None;
    loop {
        let response = client
            .scan_commit_stream(&arkret_wire::StreamScanRequestBody {
                stream_ref: stream_ref.clone(),
                direction: arkret_wire::StreamScanDirection::After(after_position),
                limit: WELCOME_COMMIT_SCAN_PAGE,
            })
            .await
            .map_err(describe)?;
        let page = response.value().map_err(describe)?;
        if let Some(item) = page.committed_events.iter().find_map(|item| match item {
            CommittedEventView::Full(full) if full.event.event_id == delivery.commit_event_ref => {
                Some(full)
            }
            _ => None,
        }) {
            if item.event.kind != arkret_sdk::EventKind::MlsCommit
                || item.event.scope_ref != delivery.effective_scope
            {
                return Err("Welcome accepted Commit has another kind/scope".into());
            }
            let reference = arkret_wire::CommittedEventRef {
                event_id: item.event.event_id.clone(),
                commit_id: item.commit.commit_id.clone(),
                stream_ref: item.commit.stream_ref.clone(),
                stream_position: item.commit.stream_position,
            };
            let exact = client
                .scan_commit_stream(&arkret_wire::StreamScanRequestBody {
                    stream_ref: stream_ref.clone(),
                    direction: arkret_wire::StreamScanDirection::Before(Some(
                        reference
                            .stream_position
                            .checked_add(1)
                            .ok_or("Welcome Commit position overflow")?,
                    )),
                    limit: 1,
                })
                .await
                .map_err(describe)?;
            let exact =
                garth::own_station_results::consume_bound_scan_row(&client, &reference, exact)
                    .await
                    .map_err(describe)?;
            if exact.value().map_err(describe)?.committed_events.as_slice()
                != [CommittedEventView::Full(item.clone())]
            {
                return Err("Welcome Commit exact read changed its original".into());
            }
            response.value().map_err(describe)?;
            client.check_session().map_err(describe)?;
            return Ok(Some(AcceptedWelcomeCommit {
                client,
                response: exact,
            }));
        }
        match page.committed_events.last() {
            Some(row) if page.truncated => after_position = Some(row.commit().stream_position),
            _ => return Ok(None),
        }
    }
}

const WELCOME_COMMIT_SCAN_PAGE: u16 = 200;

/// The MLS endpoint identity a Welcome addressed to this device stands for.
fn welcome_endpoint_identity(
    delivery: &arkret_wire::MlsWelcomeDelivery,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> Result<arkret_sdk::MlsEndpointIdentity, String> {
    match &delivery.recipient_endpoint {
        arkret_wire::EndpointId::Device {
            device_id: recipient,
        } => {
            if recipient != device_id
                || delivery.recipient_actor_id != arkret_sdk::ActorId::account(authority.clone())
            {
                return Err("MLS Welcome delivery is addressed to another device".to_owned());
            }
            Ok(arkret_sdk::MlsEndpointIdentity::human_device(
                authority.principal_id.clone(),
                device_id.clone(),
            ))
        }
        // An Agent runtime Welcome is installed by that Agent's own runtime,
        // never by a human device acting on its behalf.
        arkret_wire::EndpointId::AgentRuntime { .. } => {
            Err("an Agent runtime Welcome is not installable by a human device endpoint".to_owned())
        }
    }
}

/// Encrypt the post-transition provider state and publish it together with the
/// accepted Event that materialized it.
async fn persist_installed_group(
    state: &StateStoreHandle,
    transition: &AcceptedMlsTransition,
    group: &arkret_sdk::ArkretMlsGroup,
    snapshot_secret: &str,
    accepted_event_id: arkret_sdk::EventId,
) -> Result<MlsInstallOutcome, String> {
    let envelope = sealed_checkpoint(transition, group, snapshot_secret)?;
    garth::mls::checkpoint_port::install_checkpoint(
        crate::mls::checkpoint_port::CheckpointPort {
            single_use_welcome: false,
            roster_history: None,
            state,
            guard: |_: &crate::state::LocalStateStore| Ok(()),
        },
        garth::mls::checkpoint_port::MlsCheckpointInstall {
            scope: transition.effective_scope.clone(),
            checkpoint: envelope,
            accepted_event_id,
            consume: None,
        },
    )
    .await
    .map_err(describe)?;
    Ok(MlsInstallOutcome::Applied)
}

/// Persist the group a Welcome joined together with the consume command it
/// owes, in one durable flush. Delivery reads only durable commands; an
/// interrupted flush retains the exact tuple for retry.
async fn persist_joined_welcome(
    state: &StateStoreHandle,
    transition: &AcceptedMlsTransition,
    group: &arkret_sdk::ArkretMlsGroup,
    snapshot_secret: &str,
    accepted_event_id: arkret_sdk::EventId,
    consume: &arkret_sdk::RecipientMlsDurableReceipt,
    single_use: bool,
    accepted_source: &AcceptedWelcomeCommit,
    authority: &arkret_sdk::AccountId,
    roster_history: Option<crate::mls::roster_history::RosterHistoryTask>,
) -> Result<MlsInstallOutcome, String> {
    let envelope = sealed_checkpoint(transition, group, snapshot_secret)?;
    record_joined_welcome_guarded(
        state,
        &transition.effective_scope,
        envelope,
        &accepted_event_id,
        consume,
        single_use,
        roster_history,
        |store| accepted_source.check_install(store, authority),
    )
    .await?;
    accepted_source.full()?;
    Ok(MlsInstallOutcome::Applied)
}

/// Install a joined Welcome's checkpoint and its owed consume in one flush;
/// a pending tuple is never sent until a durable read confirms it, even if
/// the installing future is cancelled and another pass resumes the work.
#[cfg(test)]
async fn record_joined_welcome(
    state: &StateStoreHandle,
    scope: &arkret_sdk::ScopeRef,
    envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    accepted_event_id: &arkret_sdk::EventId,
    consume: &arkret_sdk::RecipientMlsDurableReceipt,
) -> Result<(), String> {
    record_joined_welcome_guarded(
        state,
        scope,
        envelope,
        accepted_event_id,
        consume,
        false,
        None,
        |_| Ok(()),
    )
    .await
}

async fn record_joined_welcome_guarded(
    state: &StateStoreHandle,
    scope: &arkret_sdk::ScopeRef,
    envelope: garth::mls::checkpoint::MlsLocalCheckpointEnvelope,
    accepted_event_id: &arkret_sdk::EventId,
    consume: &arkret_sdk::RecipientMlsDurableReceipt,
    single_use_welcome: bool,
    roster_history: Option<crate::mls::roster_history::RosterHistoryTask>,
    guard: impl FnOnce(&crate::state::LocalStateStore) -> Result<(), String> + garth::MaybeSend,
) -> Result<(), String> {
    garth::mls::checkpoint_port::install_checkpoint(
        crate::mls::checkpoint_port::CheckpointPort {
            state,
            guard,
            single_use_welcome,
            roster_history,
        },
        garth::mls::checkpoint_port::MlsCheckpointInstall {
            scope: scope.clone(),
            checkpoint: envelope,
            accepted_event_id: accepted_event_id.clone(),
            consume: Some(consume.clone()),
        },
    )
    .await
    .map_err(describe)
}

/// The device-secret-encrypted checkpoint of `group` at the accepted
/// transition's exact coordinate.
fn sealed_checkpoint(
    transition: &AcceptedMlsTransition,
    group: &arkret_sdk::ArkretMlsGroup,
    snapshot_secret: &str,
) -> Result<garth::mls::checkpoint::MlsLocalCheckpointEnvelope, String> {
    let scope_key = transition
        .effective_scope
        .effective_scope_key()
        .map_err(describe)?;
    let post_state = group.export_state_record().map_err(describe)?;
    validate_installed_coordinate(
        &post_state.group_id,
        post_state.epoch,
        &transition.mls_group_id,
        transition.next_epoch,
    )?;
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt).map_err(describe)?;
    let encoded = serde_json::to_vec(&post_state).map_err(describe)?;
    Ok(garth::mls::checkpoint::encrypt_state(
        scope_key,
        post_state.group_id.as_str(),
        post_state.epoch,
        &encoded,
        snapshot_secret,
        &salt,
    ))
}

fn validate_installed_coordinate(
    installed_group_id: &arkret_wire::MlsGroupId,
    installed_epoch: u64,
    accepted_group_id: &arkret_wire::MlsGroupId,
    accepted_epoch: u64,
) -> Result<(), String> {
    if installed_group_id != accepted_group_id || installed_epoch != accepted_epoch {
        return Err(
            "installed MLS state differs from the accepted transition group or epoch".to_owned(),
        );
    }
    Ok(())
}

fn install_staged_outbound_commit(
    group: &mut arkret_sdk::ArkretMlsGroup,
    item: &CommittedEventFullView,
    base_event_id: &arkret_sdk::EventId,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    authority_hints: &[MlsLeafAuthorityHint],
) -> Result<(), String> {
    let actor = arkret_sdk::ActorId::account(authority.clone());
    if group.identity().actor_id != actor
        || item.event.actor_id != actor
        || group.identity().endpoint
            != arkret_sdk::MlsEndpointIdentity::human_device(
                authority.principal_id.clone(),
                device_id.clone(),
            )
    {
        return Err("staged outbound MLS Commit belongs to another endpoint".to_owned());
    }
    let previous = group.verified_leaf_bindings().map_err(describe)?;
    group
        .install_recovered_own_commit(item, base_event_id)
        .map_err(describe)?;
    crate::mls::governance_proof::install_post_transition_leaf_bindings(
        group,
        &previous,
        authority_hints,
    )
}

#[cfg(any(
    all(test, not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "web", feature = "spec-conformance")
))]
mod rotation_fixture {
    use arkret_sdk::http_client::own_station_results::{
        OwnStationSessionSnapshot, OwnStationStateClient,
    };

    use super::recovery::own_recovery_tail;
    use super::*;

    pub(super) fn authority() -> arkret_sdk::AccountId {
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )
    }

    pub(super) struct RecoverySource(pub(super) std::sync::Mutex<OwnStationSessionSnapshot>);
    impl arkret_sdk::http_client::own_station_results::OwnStationSessionSource for RecoverySource {
        fn snapshot(&self) -> arkret_sdk::http_client::Result<OwnStationSessionSnapshot> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    pub(super) fn connect(
        base: &str,
    ) -> Result<(OwnStationStateClient, std::sync::Arc<RecoverySource>), String> {
        let url = url::Url::parse(base).map_err(describe)?;
        if url.scheme() != "http"
            || url.host_str() != Some("127.0.0.1")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("Call rotation fixture requires a loopback origin".into());
        }
        let binding = arkret_sdk::StationConnectionBinding {
            service_id: authority().station_id.clone(),
            base_url: url.to_string(),
            trust_domain: arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example")
                .unwrap(),
            authentication_metadata: arkret_sdk::AuthenticationMetadata::minimal(),
        };
        let session = OwnStationSessionSnapshot::new(
            binding.clone(),
            authority(),
            authority().station_id,
            arkret_wire::SessionGrantRef::new(
                (authority().station_id).clone(),
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:01904100-0000-7000-8000-000000000003",
                )
                .unwrap(),
            ),
            0,
            "fixture-grant".into(),
        )
        .map_err(describe)?
        .with_provider_identity(Default::default());
        let source = std::sync::Arc::new(RecoverySource(std::sync::Mutex::new(session)));
        let raw = arkret_sdk::http_client::ClientBuilder::new(url)
            .allow_insecure_localhost()
            .auth(arkret_sdk::http_client::Auth::Bearer(
                "fixture-grant".into(),
            ))
            .build()
            .map_err(describe)?;

        let client = OwnStationStateClient::new(raw, binding, source.clone()).map_err(describe)?;
        Ok((client, source))
    }

    // Both native and browser probes consume the production authenticated tail.
    // Pin its exact original and the single successor expected by this fixture.
    pub(super) async fn sync(
        client: OwnStationStateClient,
        first: &CommittedEventFullView,
        basis: &arkret_wire::MlsGroupValue,
    ) -> Result<(CommittedEventFullView, arkret_wire::MlsGroupValue), String> {
        let tail = own_recovery_tail(
            client,
            &basis.effective_scope,
            &basis.current_mls_commit_event_ref,
        )
        .await?;
        let rows = tail.full_rows()?;
        let [original, next] = rows.as_slice() else {
            return Err("Call rotation requires exactly one successor".into());
        };
        let payload = |row: &CommittedEventFullView| {
            serde_json::to_value(&row.event.payload)
                .and_then(serde_json::from_value::<arkret_sdk::MlsCommitPayload>)
                .map_err(describe)
        };
        let before = payload(original)?;
        let after = payload(next)?;
        if original != first
            || accepted_mls_transition(original)?.next_epoch != basis.epoch
            || before.ratchet_tree_ref() != &basis.public_tree_ref
            || before.covered_key_access_revision() != basis.covered_key_access_revision
            || accepted_mls_transition(next)?.previous_epoch != basis.epoch
            || after.base_group_state_ref() != &first.event.event_id
            || after.covered_key_access_revision() != basis.current_key_access_revision
        {
            return Err("Call rotation differs from the installed base or revision".into());
        }
        let mut expected = basis.clone();
        expected.current_mls_commit_event_ref = next.event.event_id.clone();
        expected.epoch = after.next_epoch();
        expected.public_tree_ref = after.ratchet_tree_ref().clone();
        expected.covered_key_access_revision = after.covered_key_access_revision();
        if tail.current != expected {
            return Err("Call rotation current differs from the accepted Commit".into());
        }
        Ok((next.clone(), tail.current))
    }
}

#[cfg(all(target_arch = "wasm32", feature = "web", feature = "spec-conformance"))]
pub(crate) async fn browser_call_rotation_sync(
    base: &str,
    first: &CommittedEventFullView,
    basis: &arkret_wire::MlsGroupValue,
) -> Result<(CommittedEventFullView, arkret_wire::MlsGroupValue), String> {
    let (client, _source) = rotation_fixture::connect(base)?;
    rotation_fixture::sync(client, first, basis).await
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use tests::{call_rotation_base, call_rotation_sync, recovery_realm_id};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

mod recovery;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) use recovery::refreeze_recovery_base;
pub(super) use recovery::require_unchanged_recovery_base;
pub(crate) use recovery::{converge_accepted_mls_artifacts, recover_remote_tail};

mod installation;
use installation::welcome_install_lock;
pub(crate) use installation::{
    deliver_owed_keypackage_consumes, has_pending_mls_welcome_for_endpoint,
    install_accepted_transition, install_accepted_welcome, install_recovered_outbound_commit,
};
