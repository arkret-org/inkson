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
    local_leaf_index: u32,
    local_authorization_event_ref: Option<arkret_sdk::EventId>,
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
        if let Some(leaf) = leaves.iter().find(|leaf| matches(leg, leaf)) {
            if leg.actor.as_account_id() == Some(account)
                && matches!(&leg.endpoint,EndpointId::Device{device_id} if device_id==device)
            {
                local = Some((
                    rank,
                    leg.commit.clone(),
                    leaf.leaf_index,
                    leaf.device_authorize_event_id.clone(),
                ));
            }
            rank += 1;
        } else if let Some(peer) = leg.actor.as_account_id() {
            waiting.insert(peer.clone());
        }
    }
    let (rank, local_join, local_leaf_index, local_authorization_event_ref) =
        local.context("The local endpoint is no longer a retained Call leaf")?;
    Ok(Plan {
        rank,
        local_join,
        local_leaf_index,
        local_authorization_event_ref,
        removed,
        waiting,
    })
}

/// Verify an authoritative 0332 removal-targets projection against the winning
/// local tree and merge exact leaf indices without touching retained devices.
pub(crate) fn merge_verified_removal_targets(
    plan_removed: &[u32],
    response: &arkret_sdk::MlsRemovalTargetsReadResponseBody,
    request: &arkret_sdk::MlsRemovalTargetsReadRequestBody,
    expected: &arkret_sdk::MlsRemovalTargetsContext<'_>,
    resolution: &arkret_sdk::AuthenticatedServiceResolution,
    leaves: &[arkret_sdk::MlsVerifiedLeafBinding],
    local_leaf_index: u32,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u32>> {
    arkret_sdk::verify_mls_removal_targets(response, request, expected, resolution, now)
        .map_err(anyhow::Error::from)?;
    let occupied: BTreeSet<u32> = leaves.iter().map(|leaf| leaf.leaf_index).collect();
    ensure!(
        plan_removed
            .iter()
            .all(|idx| response.removal_leaf_indices.binary_search(idx).is_ok()),
        "Call roster exclusions differ from the signed removal targets"
    );
    for &idx in &response.removal_leaf_indices {
        ensure!(
            occupied.contains(&idx),
            "0332 removal target leaf {idx} is not occupied in the local winning tree"
        );
        ensure!(
            idx != local_leaf_index,
            "local Call endpoint is marked for removal and cannot author the repair Commit"
        );
    }
    Ok(response.removal_leaf_indices.clone())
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
        let leaves = local.verified_leaf_bindings()?;
        let plan = plan(&cut.legs, &leaves, account, &device)?;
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
        let mut removed_leaves = plan.removed.clone();
        let mut projection_expiry = None;
        if blocked || !removed_leaves.is_empty() {
            let tree = arkret_sdk::base64url_decode(&local.ratchet_tree()?)?;
            ensure!(
                arkret_sdk::BlobRef::from_bytes(&tree) == group.public_tree_ref,
                "Call checkpoint differs from the winning public tree"
            );
            let auth_ref = plan
                .local_authorization_event_ref
                .as_ref()
                .context("Missing local Call leaf authorization")?;
            let api = crate::transport::auth::authed_api_ready(base, token.to_owned()).await?;
            let request = arkret_sdk::MlsRemovalTargetsReadRequestBody {
                effective_scope: scope.clone(),
                genesis_event_ref: group.genesis_event_ref.clone(),
                current_mls_commit_event_ref: group.current_mls_commit_event_ref.clone(),
                caller_actor_id: arkret_sdk::ActorId::account(account.clone()),
                endpoint: EndpointId::Device {
                    device_id: device.clone(),
                },
                authorization_event_ref: auth_ref.clone(),
                recovery_authorization_event_ref: None,
            };
            let response = crate::transport::EndpointClients::new(api.clone())
                .mls()
                .unverified_removal_targets(&request)
                .await?;
            let (station_id, generation, resolution) = resolve_call_governance_station(
                &api,
                &scope,
                account,
                response.signature.kid.as_str(),
            )
            .await?;
            projection_expiry = Some(response.expires_at);
            let ctx = arkret_sdk::MlsRemovalTargetsContext {
                station_id: &station_id,
                governance_generation: generation,
                public_tree_ref: &group.public_tree_ref,
                epoch: group.epoch,
                current_key_access_revision: group.current_key_access_revision,
                covered_key_access_revision: group.covered_key_access_revision,
            };
            removed_leaves = merge_verified_removal_targets(
                &removed_leaves,
                &response,
                &request,
                &ctx,
                &resolution,
                &leaves,
                plan.local_leaf_index,
                crate::clock::now_utc(),
            )?;
        }
        if removed_leaves.is_empty() {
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
        ensure!(
            projection_expiry.is_some_and(|expiry| crate::clock::now_utc() < expiry),
            "Call removal targets expired before authoring"
        );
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
                    &removed_leaves,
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

async fn resolve_call_governance_station(
    api: &crate::transport::TransportClient,
    scope: &arkret_sdk::ScopeRef,
    account: &AccountId,
    signing_method: &str,
) -> Result<(
    arkret_sdk::DidCoreId,
    u64,
    arkret_sdk::AuthenticatedServiceResolution,
)> {
    let http = api.http();
    match scope.authority_scope() {
        arkret_sdk::ScopeRef::Realm { realm_id } => {
            let own = crate::transport::own_station_results::client_for_http(http).await?;
            let genesis = own.committed_event_get(&realm_id.event_id()).await?;
            if genesis.session() != own.session()? || genesis.request() != &realm_id.event_id() {
                anyhow::bail!("Call genesis belongs to another request or session");
            }
            let is_sidecar = genesis.value().is_ok_and(|row| {
                row.reducer_input()
                    .is_some_and(arkret_sdk::Event::is_sidecar_genesis)
            });
            if is_sidecar {
                let did = arkret_identity::verification_method_did(signing_method)?;
                ensure!(
                    arkret_sdk::project_did_to_core_id(&did)? == account.station_id,
                    "Sidecar removal targets require the home Station"
                );
                let route = http
                    .resolve_service_from_did(&did, arkret_sdk::ServiceKind::Station)
                    .await?;
                route.validate_shape(&account.station_id, crate::clock::now_utc())?;
                return Ok((account.station_id.clone(), 0, route));
            }
            let request = arkret_sdk::RealmAuthorityBundleRequestBody {
                realm_id: realm_id.clone(),
                nonce: arkret_sdk::Base64UrlString::new(crate::random::base64url_token(
                    32,
                    "Call governance nonce unavailable",
                )?)
                .map_err(anyhow::Error::msg)?,
            };
            let bundle = garth::AuthorityClient::new(http.clone())
                .resolve_authority(&request)
                .await?;
            ensure!(
                bundle.realm_id == *realm_id,
                "Call authority belongs to another Realm"
            );
            let keys =
                garth::fetch_historical_station_key_directory(http, &bundle, None, None).await?;
            let freshness = arkret_identity::RealmAuthorityFreshness::new(
                crate::clock::now_utc(),
                request.nonce,
            );
            let verified =
                arkret_identity::verify_realm_authority_bundle(&bundle, &freshness, &keys)?;
            let route: arkret_sdk::AuthenticatedServiceResolution =
                serde_json::from_value(bundle.current_route_record)?;
            Ok((
                verified.current_service_id().clone(),
                verified.current_generation(),
                route,
            ))
        }
        _ => anyhow::bail!("Unsupported Call authority scope"),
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

    #[test]
    fn precise_0332_removal_targets_evicts_single_device_without_touching_sibling_device()
    -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};

        let now = chrono::Utc::now();
        let key = SigningKey::from_bytes(&[77u8; 32]);
        let multibase =
            arkret_sdk::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
        let did =
            arkret_wire::Did::new(format!("did:key:{multibase}")).map_err(anyhow::Error::msg)?;
        let station = arkret_wire::project_did_to_core_id(&did).map_err(anyhow::Error::msg)?;
        let method_str = format!("{did}#{multibase}");
        let resolution = arkret_identity::build_authenticated_did_key_service_resolution(
            station.clone(),
            "station".to_owned(),
            did,
            now,
        )?;
        let alice_core = crate::mls_api_helpers::principal_core_id("did:web:alice.example")?;
        let bob_core = crate::mls_api_helpers::principal_core_id("did:web:bob.example")?;
        let alice = ActorId::account(AccountId::new(alice_core.clone(), station.clone()));
        let bob = ActorId::account(AccountId::new(bob_core.clone(), station.clone()));
        let dev_a1 = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1")?;
        let dev_b1 = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000b1")?;
        let dev_b2 = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000b2")?;

        // Bob has two devices (leaf 1 and leaf 2) in the same call; only leaf 2 is revoked.
        let leaves = vec![
            arkret_sdk::MlsVerifiedLeafBinding {
                leaf_index: 0,
                actor_id: alice.clone(),
                endpoint: MlsEndpointIdentity::human_device(alice_core, dev_a1.clone()),
                device_authorize_event_id: Some(arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [1u8; 32],
                )),
                signature_key: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
                    [1u8; 32],
                ))
                .map_err(anyhow::Error::msg)?,
            },
            arkret_sdk::MlsVerifiedLeafBinding {
                leaf_index: 1,
                actor_id: bob.clone(),
                endpoint: MlsEndpointIdentity::human_device(bob_core.clone(), dev_b1),
                device_authorize_event_id: Some(arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [2u8; 32],
                )),
                signature_key: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
                    [2u8; 32],
                ))
                .map_err(anyhow::Error::msg)?,
            },
            arkret_sdk::MlsVerifiedLeafBinding {
                leaf_index: 2,
                actor_id: bob,
                endpoint: MlsEndpointIdentity::human_device(bob_core, dev_b2),
                device_authorize_event_id: Some(arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [3u8; 32],
                )),
                signature_key: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
                    [3u8; 32],
                ))
                .map_err(anyhow::Error::msg)?,
            },
        ];

        let realm_id =
            arkret_sdk::RealmId::new("ak:realm:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap0")?;
        let call_id = CallId::new("ak:call:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1")?;
        let scope = arkret_sdk::ScopeRef::call(arkret_sdk::ScopeRef::Realm { realm_id }, call_id)?;
        let genesis = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [10u8; 32]);
        let commit_ref =
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [11u8; 32]);
        let tree_ref = arkret_sdk::BlobRef::from_bytes(b"call-tree");
        let request = arkret_sdk::MlsRemovalTargetsReadRequestBody {
            effective_scope: scope.clone(),
            genesis_event_ref: genesis.clone(),
            current_mls_commit_event_ref: commit_ref.clone(),
            caller_actor_id: alice.clone(),
            endpoint: EndpointId::Device { device_id: dev_a1 },
            authorization_event_ref: leaves[0].device_authorize_event_id.clone().unwrap(),
            recovery_authorization_event_ref: None,
        };
        let mut response = arkret_sdk::MlsRemovalTargetsReadResponseBody {
            effective_scope: scope,
            genesis_event_ref: genesis,
            current_mls_commit_event_ref: commit_ref,
            caller_actor_id: alice,
            endpoint: request.endpoint.clone(),
            authorization_event_ref: request.authorization_event_ref.clone(),
            recovery_authorization_event_ref: None,
            public_tree_ref: tree_ref.clone(),
            epoch: 2,
            current_key_access_revision: 3,
            covered_key_access_revision: 2,
            removal_leaf_indices: vec![2],
            governance_station_id: station.clone(),
            governance_generation: 0,
            issued_at: now - chrono::Duration::seconds(2),
            expires_at: now + chrono::Duration::seconds(50),
            signature: arkret_signatures::keypackages::keypackage_signature_from_bytes(
                &method_str,
                &[0u8; 64],
            )?,
        };
        let sig = key.sign(&response.signing_bytes()?).to_bytes();
        response.signature =
            arkret_signatures::keypackages::keypackage_signature_from_bytes(&method_str, &sig)?;
        let ctx = arkret_sdk::MlsRemovalTargetsContext {
            station_id: &station,
            governance_generation: 0,
            public_tree_ref: &tree_ref,
            epoch: 2,
            current_key_access_revision: 3,
            covered_key_access_revision: 2,
        };
        let merged = merge_verified_removal_targets(
            &[],
            &response,
            &request,
            &ctx,
            &resolution,
            &leaves,
            0,
            now,
        )?;
        for (local, planned) in [(2, &[][..]), (0, &[1][..])] {
            assert!(
                merge_verified_removal_targets(
                    planned,
                    &response,
                    &request,
                    &ctx,
                    &resolution,
                    &leaves,
                    local,
                    now
                )
                .is_err()
            );
        }
        assert_eq!(merged, vec![2]);
        assert!(!merged.contains(&1));
        assert!(!merged.contains(&0));
        Ok(())
    }
}
