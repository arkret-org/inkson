//! A surviving participant can repair an active conference independently
//! of the caller. Only an accepted Call leaf can win the authoring turn.
use std::collections::BTreeSet;
use std::time::Duration;

use arkret_models_collaboration::events_payloads::call::{
    CallModerationCurrentValue, CallModerationDelta, CallParticipantRemovalAction,
};
use arkret_wire::{CurrentSelector, CurrentState, MlsGroupValue};
use web_time::Instant;

use super::*;

#[derive(PartialEq)]
struct Cut {
    group: MlsGroupValue,
    roster: StreamCommitId,
    legs: Vec<Leg>,
}

impl Cut {
    fn read(store: &crate::state::LocalStateStore, join: &MediaJoinRequest) -> Option<Self> {
        if store.active_authority().as_ref() != Some(&join.account_id) {
            return None;
        }
        let view = store.call_product_view(&join.realm_id)?;
        let call = CallId::new(join.call_id.clone()).ok()?;
        let scope = arkret_sdk::ScopeRef::call(view.scope.clone(), call.clone()).ok()?;
        let group = crate::current_projection::current_mls_group(&view.entries, &scope)?;
        let roster = view.call_roster_current(&call).ok()??;
        let members = view
            .complete_joined_members_for_call(&view.scope, &call)
            .ok()??;
        let mut active = false;
        let mut removals = Vec::new();
        for CurrentState::Value {
            selector,
            revision,
            source_stream_ref,
            value,
            ..
        } in &view.entries
        {
            match selector {
                CurrentSelector::CallState { call_id } if call_id == &call => {
                    let life: arkret_sdk::CallStateCurrentValue =
                        serde_json::from_value(value.clone()).ok()?;
                    active = matches!(
                        life.to,
                        arkret_sdk::CallLifecycleState::Connecting
                            | arkret_sdk::CallLifecycleState::Active
                    );
                }
                CurrentSelector::CallModeration { call_id } if call_id == &call => {
                    if source_stream_ref.scope_ref() != view.scope {
                        return None;
                    }
                    let axis: CallModerationCurrentValue =
                        serde_json::from_value(value.clone()).ok()?;
                    axis.validate_sources(source_stream_ref, revision).ok()?;
                    for item in axis.entries {
                        if let CallModerationDelta::RemoveParticipant { removal } = item.value {
                            removals.push((removal, item.source_commit.stream_position));
                        }
                    }
                }
                _ => {}
            }
        }
        if !active {
            return None;
        }
        let mut entries = Vec::new();
        for entry in roster.entries {
            let CallRosterDelta::Join { participant: p } = entry.value else {
                continue;
            };
            if !members.contains(&p.actor_id)
                || removals.iter().any(|(r, position)| {
                    r.actor_id == p.actor_id
                        && r.endpoint
                            .as_ref()
                            .is_none_or(|endpoint| endpoint == &p.endpoint)
                        && (r.action == CallParticipantRemovalAction::Ban
                            || *position > entry.source_commit.stream_position)
                })
            {
                continue;
            }
            let order = (
                p.joined_at.unwrap_or(entry.source_commit.committed_at),
                arkret_sdk::canonical::canonical_json_bytes(&p.actor_id).ok()?,
                arkret_sdk::canonical::canonical_json_bytes(&p.endpoint).ok()?,
            );
            entries.push((
                order,
                Leg {
                    actor: p.actor_id,
                    endpoint: p.endpoint,
                    commit: entry.source_commit.commit_id,
                },
            ));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Some(Self {
            group,
            roster: roster.last_source.source_commit.commit_id,
            legs: entries.into_iter().map(|(_, leg)| leg).collect(),
        })
    }
}

struct Plan {
    rank: usize,
    local_join: StreamCommitId,
    removed: Vec<u32>,
    waiting: BTreeSet<AccountId>,
}

fn plan(
    legs: &[Leg],
    leaves: &[arkret_sdk::MlsVerifiedLeafBinding],
    account: &AccountId,
    device: &DeviceId,
) -> Result<Plan> {
    let matches = |leg: &Leg, leaf: &arkret_sdk::MlsVerifiedLeafBinding| {
        leg.actor == leaf.actor_id && leg.has_identity(&leaf.endpoint)
    };
    let removed = leaves
        .iter()
        .filter_map(|leaf| (!legs.iter().any(|leg| matches(leg, leaf))).then_some(leaf.leaf_index))
        .collect();
    let mut local = None;
    let mut rank = 0;
    let mut waiting = BTreeSet::new();
    for leg in legs {
        if leaves.iter().any(|leaf| matches(leg, leaf)) {
            if leg.actor.as_account_id() == Some(account)
                && matches!(&leg.endpoint,EndpointId::Device{device_id} if device_id==device)
            {
                local = Some((rank, leg.commit.clone()));
            }
            rank += 1;
        } else if let Some(peer) = leg.actor.as_account_id() {
            waiting.insert(peer.clone());
        }
    }
    let (rank, local_join) =
        local.context("The local endpoint is no longer a retained Call leaf")?;
    Ok(Plan {
        rank,
        local_join,
        removed,
        waiting,
    })
}

/// Backoff is local scheduling only. Authority always serializes the
/// exact base, revision and roster again, including after a takeover.
#[derive(Default)]
pub(crate) struct CallRotation {
    basis: Option<(StreamCommitId, arkret_sdk::EventId, u64)>,
    since: Option<Instant>,
    next: Option<Instant>,
}

impl CallRotation {
    pub(crate) async fn drive(
        &mut self,
        base: &str,
        token: &str,
        state: &StateStoreHandle,
        join: &MediaJoinRequest,
        roster: &StreamCommitId,
        group: &MlsGroupValue,
    ) -> Result<()> {
        let key = (
            roster.clone(),
            group.current_mls_commit_event_ref.clone(),
            group.current_key_access_revision,
        );
        let now = Instant::now();
        if self.basis.as_ref() != Some(&key) {
            self.basis = Some(key);
            self.since = Some(now);
            self.next = Some(now);
        }
        if self.next.is_none_or(|next| now < next) {
            return Ok(());
        }
        self.next = Some(now + Duration::from_secs(2));
        let scope = crate::media::rtc::call_scope(&join.realm_id, &join.call_id)
            .context("Invalid Call scope")?;
        let device = DeviceId::new(join.device_id.clone())?;
        let account = &join.account_id;
        let (cut, checkpoint) = state
            .read(|s| Some((Cut::read(s, join)?, s.mls_checkpoint_for_scope(&scope)?)))
            .context("Call current or local state is unavailable")?;
        ensure!(
            &cut.group == group && &cut.roster == roster,
            "Call changed before repair"
        );
        if checkpoint.epoch < group.epoch {
            let api = crate::transport::auth::authed_api_ready(base, token.to_owned()).await?;
            super::super::runtime::recover_remote_tail(&api, state, account, &device, &scope)
                .await
                .map_err(anyhow::Error::msg)?;
            return Ok(());
        }
        ensure!(
            checkpoint.epoch == group.epoch
                && checkpoint.group_state_event_id.as_ref()
                    == Some(&group.current_mls_commit_event_ref),
            "Call private base is not current"
        );
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        let secret = super::super::runtime::load_device_checkpoint_secret(
            secure.as_ref(),
            account,
            &device,
        )?;
        let local = super::super::persistence::restore_envelope(&checkpoint, &secret, group.epoch)?;
        ensure!(local.scope() == &scope, "Unexpected Call group");
        let plan = plan(
            &cut.legs,
            &local.verified_leaf_bindings()?,
            account,
            &device,
        )?;
        let blocked = group.current_key_access_revision != group.covered_key_access_revision;
        if plan.removed.is_empty() && plan.waiting.is_empty() && !blocked {
            self.next = None;
            return Ok(());
        }
        let turn = self.since.unwrap_or(now) + Duration::from_secs(2 * plan.rank as u64);
        if now < turn {
            self.next = Some(turn);
            return Ok(());
        }
        let check = || state.read(|s| Cut::read(s, join).as_ref() == Some(&cut));
        ensure!(check(), "Call changed before the local authoring turn");
        if plan.removed.is_empty() {
            // A revision alone cannot identify a leaf. Never guess the victim
            // or let an Add or an update clear a pending withdrawal.
            if !blocked && !plan.waiting.is_empty() {
                admit_next(base, token, state, join, &plan.local_join, &plan.waiting).await?;
            }
            return Ok(());
        }
        let lock =
            super::super::admission::mls_admission_authoring_lock(scope.effective_scope_key()?);
        let _guard = lock.lock().await;
        let api = crate::transport::auth::authed_api_ready(base, token.to_owned()).await?;
        let submitter = api
            .event_submitter()?
            .with_authority(account.clone())
            .with_state_store(state.clone());
        submitter.drain_outbound().await?;
        ensure!(check(), "Call repair lost its accepted base");
        let binding = arkret_sdk::MlsGovernanceBindingPayload::new(
            scope.clone(),
            Some(group.current_mls_commit_event_ref.clone()),
            group.epoch,
            group.epoch.checked_add(1).context("Call epoch overflow")?,
            group.current_key_access_revision,
        )?;
        let staged = state
            .read(|s| {
                super::super::runtime::build_endpoint_reconciliation_commit_with_binding(
                    s,
                    secure.as_ref(),
                    &scope,
                    account,
                    &device,
                    &plan.removed,
                    &binding,
                )
            })
            .map_err(|err| anyhow::anyhow!(err.user_message()))?;
        let operation = state
            .read(|s| {
                super::super::group_events::mls_commit_event_with_binding(
                    s, account, &staged, &binding,
                )
            })
            .map_err(anyhow::Error::msg)?;
        let authored = submitter.author_for_direct_submission(&operation).await?;
        ensure!(check(), "Call changed while signing its withdrawal");
        submitter
            .submit_mls_commit(
                authored,
                Vec::new(),
                device,
                Vec::new(),
                state,
                staged.public_material,
                staged.staged_checkpoint,
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surviving_legs_take_over_and_rotate_only_departed_leaves() -> Result<()> {
        let station = crate::mls_api_helpers::principal_core_id("did:web:home.example")?;
        let device = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1")?;
        let mut legs = Vec::new();
        let mut leaves = Vec::new();
        for (i, name) in ["departed", "oldest", "backup", "joining"]
            .into_iter()
            .enumerate()
        {
            let id = crate::mls_api_helpers::principal_core_id(&format!("did:web:{name}.example"))?;
            let actor = ActorId::account(AccountId::new(id.clone(), station.clone()));
            legs.push(Leg {
                actor: actor.clone(),
                endpoint: EndpointId::Device {
                    device_id: device.clone(),
                },
                commit: StreamCommitId::from_digest([i as u8; 32]),
            });
            leaves.push(arkret_sdk::MlsVerifiedLeafBinding {
                leaf_index: i as u32,
                actor_id: actor,
                endpoint: MlsEndpointIdentity::human_device(id, device.clone()),
                device_authorize_event_id: Some(arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [i as u8; 32],
                )),
                signature_key: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
                    [i as u8; 32],
                ))
                .map_err(anyhow::Error::msg)?,
            });
        }
        for n in 1..=2 {
            let p = plan(
                &legs[1..],
                &leaves[..3],
                legs[n].actor.as_account_id().unwrap(),
                &device,
            )?;
            assert_eq!(p.rank, n - 1);
            assert_eq!(p.local_join, legs[n].commit);
            assert_eq!(p.removed, [0]);
            assert_eq!(
                p.waiting,
                BTreeSet::from([legs[3].actor.as_account_id().unwrap().clone()])
            );
        }
        Ok(())
    }
}
