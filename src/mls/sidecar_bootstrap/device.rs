//! One explicit owner-device Add. Neither opening history nor repairing an
//! Agent roster can construct a confirmation for an additional reader.
use anyhow::{Context as _, Result, ensure};
use arkret_models_collaboration::sidecar::{
    Sidecar, SidecarCurrentPermission, SidecarEffectiveEndpoint,
};
use arkret_sdk::{
    AccountId, ActorId, DeviceId, EventId, MlsEndpointIdentity, MlsVerifiedLeafBinding, ScopeRef,
    SidecarDeviceAllocation, SidecarView,
};
use arkret_wire::EndpointId;

use super::StateStoreHandle;
use crate::identity::device_directory as directory;
use crate::transport::auth::AuthoringSessionFence;
use crate::transport::{TransportClient, keys};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Device {
    pub id: DeviceId,
    pub authorization: EventId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Review {
    sidecar: Sidecar,
    requester: Device,
    pub owners: Vec<Device>,
    pub selected: Vec<SidecarCurrentPermission>,
    pub effective: Vec<SidecarEffectiveEndpoint>,
    pub target: Device,
    pub allocation: SidecarDeviceAllocation,
    revision: u64,
}

pub(super) fn audience(
    owner: &AccountId,
    requester: &DeviceId,
    inventory: &[Device],
    leaves: &[MlsVerifiedLeafBinding],
    agents: &[SidecarEffectiveEndpoint],
) -> Result<(Vec<Device>, Vec<Device>)> {
    let mut readers = Vec::new();
    let mut remaining = inventory.to_vec();
    let mut effective = agents.to_vec();
    for leaf in leaves {
        match &leaf.endpoint {
            MlsEndpointIdentity::HumanDevice {
                principal_id,
                device_id,
            } if principal_id == &owner.principal_id
                && leaf.actor_id.as_account_id() == Some(owner) =>
            {
                let i = remaining
                    .iter()
                    .position(|d| {
                        d.id == *device_id
                            && Some(&d.authorization) == leaf.device_authorize_event_id.as_ref()
                    })
                    .context("Unverified or duplicate Sidecar owner leaf")?;
                readers.push(remaining.remove(i));
            }
            MlsEndpointIdentity::AgentRuntime {
                agent_id,
                verification_method,
                agent_key_authorize_event_id,
            } => {
                let i = effective
                    .iter()
                    .position(|agent| {
                        agent.agent_account_id.station_id == owner.station_id
                            && agent.agent_account_id.principal_id == *agent_id
                            && leaf.actor_id.as_account_id() == Some(&agent.agent_account_id)
                            && agent.authorization_event_ref == *agent_key_authorize_event_id
                            && agent.endpoint
                                == (EndpointId::AgentRuntime {
                                    verification_method: verification_method.clone(),
                                })
                    })
                    .context("Sidecar Agent leaf is not effective")?;
                effective.remove(i);
            }
            _ => anyhow::bail!("Unexpected Sidecar reader"),
        }
    }
    ensure!(
        effective.is_empty() && readers.iter().any(|d| &d.id == requester),
        "Incomplete Sidecar audience"
    );
    Ok((readers, remaining))
}

async fn generation(
    http: &arkret_sdk::http_client::Client,
    owner: &AccountId,
    device: &Device,
    signer: Option<&crate::event_signer::InksonEventSigner>,
) -> Result<u64> {
    let outcome = keys::query_keys(http, owner, device.id.as_str()).await?;
    let row = outcome
        .devices_for(owner)
        .and_then(|entries| entries.get(&device.id))
        .context("Owner device is unavailable")?;
    let projection = directory::validate_self_device_row(row)?;
    let now = arkret_canonical::Timestamp::now();
    ensure!(
        row.is_usable_in_generation(outcome.generation_for(owner))
            && directory::projection_observation_is_fresh(projection, now)
            && directory::projection_authorization_window_contains(projection, now)
            && projection.device_authorize_event_id == device.authorization
            && signer.is_none_or(|s| directory::local_signer_matches_device_projection(
                s, owner, &device.id, projection
            )),
        "Owner device authorization has changed"
    );
    Ok(projection.authorized_device_generation)
}

pub(crate) struct Session<'a> {
    pub api: &'a TransportClient,
    pub state: &'a StateStoreHandle,
    pub owner: &'a AccountId,
    pub requester: &'a DeviceId,
    pub sidecar: &'a arkret_sdk::RealmId,
    pub source: &'a str,
    pub active: &'a dyn Fn() -> bool,
    pub live: &'a dyn Fn() -> bool,
    pub fence: &'a AuthoringSessionFence,
}

impl Session<'_> {
    fn check(&self) -> Result<()> {
        self.fence.check()?;
        ensure!(
            (self.active)()
                && self.fence.belongs_to_account(self.owner)
                && self.fence.signer.device_id() == Some(self.requester.as_str()),
            "Sidecar session changed"
        );
        Ok(())
    }
    fn check_live(&self, review: &Review) -> Result<()> {
        self.check()?;
        ensure!(
            (self.live)()
                && self.state.read(|store| {
                    !store.current_reset_required()
                        && store.persist_error().is_none()
                        && store.active_authority().as_ref() == Some(self.owner)
                        && store.live_sidecar_position(self.sidecar.as_str()).is_some()
                        && store
                            .mls_checkpoint_for_scope(&self.scope())
                            .is_some_and(|c| {
                                c.epoch == review.allocation.epoch
                                    && c.group_state_event_id.as_ref()
                                        == Some(&review.allocation.base_group_state_event_id)
                            })
                        && store
                            .verified_sidecar_inputs(self.sidecar.as_str())
                            .ok()
                            .and_then(|(snapshot, _)| {
                                crate::current_projection::current_mls_group(
                                    &snapshot.current_state_entries,
                                    &self.scope(),
                                )
                            })
                            .is_some_and(|group| {
                                group.epoch == review.allocation.epoch
                                    && group.current_mls_commit_event_ref
                                        == review.allocation.base_group_state_event_id
                                    && group.current_key_access_revision == review.revision
                                    && group.covered_key_access_revision == review.revision
                            })
                }),
            "Private account window changed before submission"
        );
        Ok(())
    }
    fn scope(&self) -> ScopeRef {
        ScopeRef::Realm {
            realm_id: self.sidecar.clone(),
        }
    }
    async fn current(&self) -> Result<SidecarView> {
        self.check()?;
        let http = self.api.sdk_http_client()?;
        crate::realm_events_engine::refresh_sidecar_history(
            &http,
            self.owner,
            directory::session_cache_epoch(),
            self.sidecar,
            self.state.clone(),
            || self.check().is_ok(),
        )
        .await?;
        self.check()?;
        let view =
            garth::sidecar_query::get(&http, self.owner, self.sidecar, Some(self.source)).await?;
        self.check()?;
        super::genesis_binding(&view, self.owner)?;
        ensure!(
            view.sidecar.id == *self.sidecar
                && view.sidecar.source_realm_id.as_str() == self.source
                && view.mls_context.mls_group_id == self.scope().canonical_mls_group_id()?
                && view.access_readiness == arkret_sdk::SidecarAccessReadiness::Ready
                && view.sidecar.state == arkret_sdk::SidecarState::Active
                && view.mls_context.current_controller_device_ready,
            "Sidecar device review requires current owner authority"
        );
        self.await_audience(&view).await?;
        Ok(view)
    }

    // The account window can rotate while the directory or original history
    // is read. Wait only for the same authorized MLS cut, never a new audience.
    async fn await_audience(&self, view: &SidecarView) -> Result<()> {
        for _ in 0..60 {
            self.check()?;
            let ready = self.state.read(|s| -> Result<bool> {
                ensure!(
                    s.active_authority().as_ref() == Some(self.owner)
                        && !s.current_reset_required()
                        && s.persist_error().is_none()
                        && crate::sidecar::native_mls_ready_for_view(s, view),
                    "Owner device no longer holds the reviewed private epoch"
                );
                Ok(crate::sidecar::host_ready(s, view))
            })?;
            if ready && (self.live)() {
                return Ok(());
            }
            crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
        }
        anyhow::bail!("Private account window has not caught up to the reviewed group")
    }

    async fn readers(&self, view: &SidecarView) -> Result<(Vec<Device>, Vec<Device>)> {
        let inventory = keys::list_devices(&self.api.sdk_http_client()?).await?;
        self.check()?;
        ensure!(
            inventory.principal_id == self.owner.principal_id,
            "Device inventory belongs to another owner"
        );
        let mut devices = Vec::<Device>::new();
        for d in inventory.devices {
            if d.status == arkret_sdk::DeviceSummaryStatus::Active
                && d.verification_state == arkret_sdk::DeviceSummaryVerificationState::Verified
            {
                d.validate()?;
                ensure!(
                    !devices.iter().any(|other| other.id == d.device_id),
                    "Duplicate owner device"
                );
                if let Some(authorization) = d.authorized_event_ref {
                    devices.push(Device {
                        id: d.device_id,
                        authorization,
                    });
                }
            }
        }
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        let secret = crate::mls::runtime::load_device_checkpoint_secret(
            secure.as_ref(),
            self.owner,
            self.requester,
        )?;
        let checkpoint = self
            .state
            .read(|s| s.mls_checkpoint_for_scope(&self.scope()))
            .context("Sidecar group is unavailable")?;
        let group =
            crate::mls::persistence::restore_envelope(&checkpoint, &secret, view.mls_context.epoch)
                .map_err(|err| anyhow::anyhow!(err.to_string()))?;
        audience(
            self.owner,
            self.requester,
            &devices,
            &group.verified_leaf_bindings()?,
            &view.effective_endpoints,
        )
    }

    pub(crate) async fn choices(&self) -> Result<Vec<Device>> {
        let view = self.current().await?;
        Ok(self.readers(&view).await?.1)
    }

    pub(crate) async fn review(&self, target: &Device) -> Result<Review> {
        let view = self.current().await?;
        let (owners, candidates) = self.readers(&view).await?;
        ensure!(
            candidates.contains(target),
            "Target device is no longer available"
        );
        let requester = owners
            .iter()
            .find(|d| d.id == *self.requester)
            .context("Missing requester")?
            .clone();
        let http = self.api.sdk_http_client()?;
        let device_generation =
            generation(&http, self.owner, &requester, Some(&self.fence.signer)).await?;
        self.check()?;
        ensure!(
            generation(&http, self.owner, target, None).await? == device_generation,
            "Owner devices are in different generations"
        );
        self.check()?;
        self.await_audience(&view).await?;
        let (current, permission_commit_id) = self.state.read(|s| -> Result<_> {
            ensure!(crate::sidecar::host_ready(s, &view), "Sidecar base changed");
            let (snapshot, histories) = s.verified_sidecar_inputs(self.sidecar.as_str())?;
            let current = crate::current_projection::current_mls_group(
                &snapshot.current_state_entries,
                &self.scope(),
            )
            .context("Missing signed Sidecar group")?;
            ensure!(
                current.genesis_event_ref == view.mls_context.genesis_event_ref
                    && current.covered_key_access_revision == current.current_key_access_revision,
                "Sidecar requires roster repair"
            );
            // The latest change in the whole stream can belong to a former Agent.
            let permission = histories
                .get(self.sidecar.as_str())
                .context("Missing verified Sidecar history")?
                .iter()
                .rev()
                .find(|row| row.event.kind == arkret_sdk::EventKind::SidecarPermissionSet)
                .map(|row| row.commit.commit_id.clone());
            Ok((current, permission))
        })?;
        let allocation = SidecarDeviceAllocation {
            device_generation,
            device_authorize_event_id: target.authorization.clone(),
            genesis_event_id: current.genesis_event_ref,
            base_group_state_event_id: current.current_mls_commit_event_ref,
            epoch: current.epoch,
            permission_commit_id,
        };
        Ok(Review {
            sidecar: view.sidecar,
            requester,
            owners,
            selected: view
                .current_permissions
                .into_iter()
                .flatten()
                .filter(|p| p.permission_commit_id.is_some())
                .collect(),
            effective: view.effective_endpoints,
            target: target.clone(),
            allocation,
            revision: current.current_key_access_revision,
        })
    }

    async fn recheck(&self, review: &Review) -> Result<()> {
        ensure!(
            self.review(&review.target).await? == *review,
            "Sidecar readers or device authorization changed. Review again."
        );
        Ok(())
    }

    pub(crate) async fn confirm(&self, review: &Review) -> Result<SidecarView> {
        self.check()?;
        let scope = self.scope();
        let group = scope.canonical_mls_group_id()?;
        let lock = crate::mls::admission::mls_admission_authoring_lock(&format!(
            "{}|{}|{group}",
            self.owner, self.requester
        ));
        let _guard = lock.lock().await;
        self.check()?;
        let submitter = self
            .api
            .event_submitter()?
            .with_authority(self.owner.clone())
            .with_state_store(self.state.clone());
        submitter.drain_mls_outbound().await?;
        self.check()?;
        ensure!(
            !submitter
                .has_pending_mls_admission_for_realm(self.sidecar.as_str())
                .await?,
            "Previous Sidecar Add is pending"
        );
        self.recheck(review).await?;
        self.check_live(review)?;
        let a = &review.allocation;
        let next = a.epoch.checked_add(1).context("Sidecar epoch overflow")?;
        let binding = arkret_sdk::MlsGovernanceBindingPayload::realm(
            self.sidecar.clone(),
            Some(a.base_group_state_event_id.clone()),
            a.epoch,
            next,
            review.revision,
        )?;
        let body = crate::mls_api_helpers::build_sidecar_device_claim(
            self.owner,
            self.requester,
            &review.requester.authorization,
            &review.target.id,
            &scope,
            a,
        )?;
        let body = crate::mls::private_admission::freeze_sidecar_device_claim(body).await?;
        self.check_live(review)?;
        let http = self.api.sdk_http_client()?;
        super::trace_preparation_stage("owner_device_claim_started");
        let raw = http.keypackages_claim(&body).await?;
        super::trace_preparation_stage("owner_device_claim_received");
        self.check()?;
        let clients = crate::transport::EndpointClients::from_http(http);
        let result = clients.mls().verify_claim(body, raw).await?;
        super::trace_preparation_stage("owner_device_claim_verified");
        self.check()?;
        let [claim] = result.claims.as_slice() else {
            anyhow::bail!("Expected one owner device package")
        };
        ensure!(
            claim.actor_id == ActorId::account(self.owner.clone())
                && claim.endpoint
                    == (EndpointId::Device {
                        device_id: review.target.id.clone()
                    })
                && claim.authorization_event_id == review.target.authorization
                && !claim.last_resort.unwrap_or(false),
            "Claim changed the confirmed device"
        );
        self.recheck(review).await?;
        super::trace_preparation_stage("owner_device_audience_rechecked");
        let commit = super::submit_single_add(
            &submitter,
            self.state,
            self.owner,
            self.requester,
            &scope,
            &binding,
            result.claim_receipt.claim_request_token.as_str(),
            &result,
            &|| self.check_live(review),
        )
        .await?;
        let installed = self.current().await?;
        ensure!(
            installed.sidecar == review.sidecar
                && installed.mls_context.genesis_event_ref == a.genesis_event_id
                && installed.mls_context.epoch == next
                && self.state.read(
                    |s| s.mls_checkpoint_for_scope(&scope).is_some_and(
                        |c| c.epoch == next && c.group_state_event_id.as_ref() == Some(&commit)
                    )
                ),
            "Sidecar Add is not installed locally"
        );
        Ok(installed)
    }
}
