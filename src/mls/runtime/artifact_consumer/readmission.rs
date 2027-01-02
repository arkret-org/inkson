//! A final Join row loses the intermediate exclusion. Observe each verified
//! recovery step, never infer an Add from membership or a newer epoch alone.
use std::collections::{BTreeMap, BTreeSet};

use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;
use arkret_sdk::{ActorId, EndpointId, MlsEndpointIdentity, MlsVerifiedLeafBinding};
use arkret_wire::StreamCommitId;

use super::*;
use crate::state::{LocalStateStore, RemovalHistory};

pub(super) enum Evidence<'a> {
    Submitted(&'a [MlsLeafAuthorityHint]),
    Remote(&'a OwnRecoveryTail),
    Restarted(&'a crate::transport::TransportClient),
}

pub(super) struct Step {
    base: arkret_sdk::EventId,
    before: BTreeSet<ActorId>,
    after: BTreeSet<ActorId>,
    admissions: BTreeMap<ActorId, StreamCommitId>,
}

impl Step {
    pub(super) fn capture(
        state: &StateStoreHandle,
        group: &arkret_sdk::ArkretMlsGroup,
        base: &arkret_sdk::EventId,
    ) -> Option<(arkret_sdk::EventId, BTreeSet<ActorId>)> {
        let arkret_sdk::ScopeRef::Realm { realm_id } = group.scope() else {
            return None;
        };
        if !state.read(|store| {
            store
                .pending_removal_receipts(realm_id.as_str())
                .next()
                .is_some()
                || !store.observed_removals(realm_id.as_str()).is_empty()
        }) {
            return None;
        }
        Some((
            base.clone(),
            group.member_actor_ids().ok()?.into_iter().collect(),
        ))
    }

    /// The ordinary installer already verified the RFC tree and historical
    /// leaf bindings. Only an actual absent-to-present transition following
    /// exclusion needs the original signed claim, not retained by OpenMLS.
    pub(super) async fn verified(
        evidence: Evidence<'_>,
        state: &StateStoreHandle,
        transition: &AcceptedMlsTransition,
        captured: Option<(arkret_sdk::EventId, BTreeSet<ActorId>)>,
        group: &arkret_sdk::ArkretMlsGroup,
    ) -> Result<Option<Self>, String> {
        let Some((base, before)) = captured.filter(|_| group.is_active()) else {
            return Ok(None);
        };
        let leaves = group.verified_leaf_bindings().map_err(describe)?;
        let mut step = Self {
            base,
            before,
            after: leaves.iter().map(|leaf| leaf.actor_id.clone()).collect(),
            admissions: BTreeMap::new(),
        };
        let realm = transition
            .effective_scope
            .require_realm_id()
            .map_err(describe)?;
        let targets = state.read(|store| {
            store
                .pending_removal_receipts(realm.as_str())
                .filter(|r| {
                    r.history.is_some()
                        && !step.before.contains(&r.target)
                        && step.after.contains(&r.target)
                })
                .map(|r| r.target.clone())
                .chain(
                    store
                        .observed_removals(realm.as_str())
                        .into_iter()
                        .filter_map(|watch| {
                            (!step.before.contains(&watch.target)
                                && step.after.contains(&watch.target)
                                && watch.history.lock().ok()?.is_some())
                            .then(|| watch.target.clone())
                        }),
                )
                .collect::<BTreeSet<_>>()
        });
        if targets.is_empty() {
            return Ok(Some(step));
        }
        let recovered;
        let (source, genesis) = match evidence {
            Evidence::Submitted(hints) => {
                for actor in targets {
                    if let Some(join) = submitted_add(&actor, &leaves, hints) {
                        step.admissions.insert(actor, join);
                    }
                }
                return Ok(Some(step));
            }
            Evidence::Remote(tail) => (&tail.client, tail.current.genesis_event_ref.clone()),
            Evidence::Restarted(api) => {
                recovered = crate::transport::own_station_results::client_for_http(
                    &api.sdk_http_client().map_err(describe)?,
                )
                .await
                .map_err(describe)?;
                let genesis = state
                    .read(|store| store.current_mls_group_for_scope(&transition.effective_scope))
                    .ok_or("MLS readmission lacks current Genesis")?
                    .genesis_event_ref;
                (&recovered, genesis)
            }
        };
        if source.session().map_err(describe)?.account_id()
            != group
                .identity()
                .actor_id
                .as_account_id()
                .ok_or("readmission requires the owning Account")?
        {
            return Err("MLS readmission Account changed".into());
        }
        let request = arkret_sdk::MlsMemberRosterAuthorityReadRequestBody {
            effective_scope: transition.effective_scope.clone(),
            target_commit_event_ref: transition.event().event_id.clone(),
            target_epoch: transition.next_epoch,
            caller_actor_id: ActorId::account(
                source.session().map_err(describe)?.account_id().clone(),
            ),
            cursor: None,
        };
        let pages = garth::roster_history::read_roster_pages(source, &request)
            .await
            .map_err(describe)?;
        garth::roster_history::verify_roster_pins(source, &pages)?;
        let verified =
            arkret_sdk::VerifiedMlsMemberRoster::verify(&pages, &request).map_err(describe)?;
        if verified.peer_request().genesis_event_ref != genesis {
            return Err("MLS readmission history changed Genesis".into());
        }
        source.check_session().map_err(describe)?;
        for actor in targets {
            let records = pages.iter().flat_map(|page| &page.roster.records);
            if let Some(join) = matching_add(transition, &actor, &leaves, records) {
                step.admissions.insert(actor, join);
            }
        }
        Ok(Some(step))
    }

    pub(super) fn record(&self, store: &mut LocalStateStore, transition: &AcceptedMlsTransition) {
        let arkret_sdk::ScopeRef::Realm { realm_id } = &transition.effective_scope else {
            return;
        };
        store.update_pending_removal_receipts(realm_id.as_str(), |receipt| {
            if transition.item.commit.stream_position > receipt.revision.stream_position {
                self.advance(
                    &receipt.target,
                    &mut receipt.history,
                    transition,
                    &self.base,
                )
            }
        });
        for watch in store.observed_removals(realm_id.as_str()) {
            if let Ok(mut history) = watch.history.lock() {
                self.advance(&watch.target, &mut history, transition, &self.base)
            }
        }
    }

    fn advance(
        &self,
        actor: &ActorId,
        observed: &mut Option<RemovalHistory>,
        transition: &AcceptedMlsTransition,
        base: &arkret_sdk::EventId,
    ) {
        let position = transition.item.commit.stream_position;
        let before = self.before.contains(actor);
        let after = self.after.contains(actor);
        let (excluded_at, admission) = if before && !after {
            (position, None)
        } else {
            let Some(history) = observed.take().filter(|h| {
                h.event == *base
                    && h.epoch == transition.previous_epoch
                    && h.position < position
                    && before == h.admission.is_some()
            }) else {
                return;
            };
            let admission = if !before && after {
                let Some(join) = self.admissions.get(actor) else {
                    return;
                };
                Some((join.clone(), position))
            } else {
                history.admission
            };
            (history.excluded_at, admission)
        };
        *observed = Some(RemovalHistory {
            excluded_at,
            admission,
            epoch: transition.next_epoch,
            event: transition.event().event_id.clone(),
            position,
        });
    }
}

// The local writer already authenticated each claim before submission.
// Reuse the exact hints consumed by install_post_transition_leaf_bindings.
fn submitted_add(
    actor: &ActorId,
    leaves: &[MlsVerifiedLeafBinding],
    hints: &[MlsLeafAuthorityHint],
) -> Option<StreamCommitId> {
    let mut join = None;
    for leaf in leaves.iter().filter(|leaf| &leaf.actor_id == actor) {
        let mut matching = hints.iter().filter(|hint| {
            &hint.actor_id == actor
                && hint.endpoint == leaf.endpoint
                && hint.signature_key == leaf.signature_key
                && hint.device_authorize_event_id == leaf.device_authorize_event_id
        });
        let id = matching.next()?.target_membership_commit_id.as_ref()?;
        if matching.next().is_some() || join.as_ref().is_some_and(|old| old != id) {
            return None;
        }
        join = Some(id.clone());
    }
    join
}

fn matching_add<'a>(
    transition: &AcceptedMlsTransition,
    actor: &ActorId,
    leaves: &[MlsVerifiedLeafBinding],
    records: impl Iterator<Item = &'a MlsRosterRecord> + Clone,
) -> Option<StreamCommitId> {
    let mut join = None;
    for leaf in leaves.iter().filter(|leaf| &leaf.actor_id == actor) {
        let endpoint = match &leaf.endpoint {
            MlsEndpointIdentity::HumanDevice { device_id, .. }
            | MlsEndpointIdentity::RealmDevice { device_id, .. } => EndpointId::Device {
                device_id: device_id.clone(),
            },
            MlsEndpointIdentity::AgentRuntime {
                verification_method,
                ..
            } => EndpointId::AgentRuntime {
                verification_method: verification_method.clone(),
            },
        };
        let mut matches = records.clone().filter_map(|record| {
            let MlsRosterRecord::Add {
                commit_event_ref,
                commit_stream_position,
                epoch,
                claim_attestation: claim,
                ..
            } = record
            else {
                return None;
            };
            (commit_event_ref == &transition.event().event_id
                && *commit_stream_position == transition.item.commit.stream_position
                && *epoch == transition.next_epoch
                && claim.intended_scope == transition.effective_scope
                && claim.mls_group_id == transition.mls_group_id
                && &claim.actor_id == actor
                && claim.endpoint == endpoint
                && claim.leaf_signature_key_base64url == leaf.signature_key)
                .then_some(claim.target_membership_commit_id.as_ref())
        });
        let id = matches.next()??;
        if matches.next().is_some() || join.as_ref().is_some_and(|old| old != id) {
            return None;
        }
        join = Some(id.clone());
    }
    join
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
