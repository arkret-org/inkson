//! Owner-visible observations for the access editor. The host still decides
//! all admissions. Never infer the cause of a missing reader from membership.
use arkret_models_kernel::governance::operation_wire::{
    AgentPolicyOperation, Policy, PolicyResourceKind, PolicyResourceSelector, PolicySetValue,
};
use arkret_sdk::{
    AccountId, ActorId, AgentLifecycleState, AgentReadinessBlocker, AgentReadinessState,
    SidecarView,
};

use crate::sidecar::PrivateRestriction as Reason;

fn status(
    lifecycle: AgentLifecycleState,
    readiness: &arkret_sdk::AgentReadiness,
) -> Option<Reason> {
    match lifecycle {
        AgentLifecycleState::Paused => Some(Reason::Paused),
        AgentLifecycleState::Deactivated => Some(Reason::Deactivated),
        AgentLifecycleState::Active
            if readiness.state == AgentReadinessState::NotReady
                && readiness
                    .blockers
                    .contains(&AgentReadinessBlocker::RuntimeKeyMissing) =>
        {
            Some(Reason::RuntimeKeyMissing)
        }
        _ => None,
    }
}

fn policies(snapshot: &arkret_sdk::RealmStateSnapshot) -> anyhow::Result<Vec<Policy>> {
    let mut current = Vec::new();
    for arkret_sdk::CurrentState::Value {
        selector, value, ..
    } in &snapshot.current_state_entries
    {
        if let arkret_sdk::CurrentSelector::Policy { policy_id } = selector {
            let parsed: PolicySetValue = serde_json::from_value(value.clone())?;
            anyhow::ensure!(
                parsed.policy_id() == policy_id,
                "Policy current differs from its selector"
            );
            if let PolicySetValue::Governance(policy) = parsed
                && policy.policy_kind == arkret_sdk::PolicyKind::Agent
            {
                current.push(*policy);
            }
        }
    }
    Ok(current)
}

fn restriction(
    policies: &[Policy],
    realm: &arkret_sdk::RealmId,
    owner: &AccountId,
    agent: &AccountId,
) -> Option<Reason> {
    let resources = [PolicyResourceSelector {
        kind: PolicyResourceKind::Realm,
        realm_id: Some(realm.clone()),
        resource_ref: Some(realm.to_string()),
    }];
    let at = crate::clock::now_utc();
    for (operation, reason) in [
        (AgentPolicyOperation::Read, Reason::ReadRestricted),
        (AgentPolicyOperation::Deliver, Reason::DeliveryRestricted),
    ] {
        let result = arkret_policy::agent_management::evaluate_agent_management(
            Some(policies),
            &arkret_policy::agent_management::AgentManagementContext {
                realm_id: realm,
                ownership: Some((owner, agent)),
                operation,
                content_action: Some(arkret_wire::CapabilityActionId::EventRead),
                resources: Some(&resources),
                at,
            },
        );
        if result.is_ok_and(|effect| effect != arkret_wire::PolicyEffect::Allow) {
            return Some(reason);
        }
    }
    None
}

/// Bind the controller's list to the project's actual, accepted join generation.
/// A withheld join or a conflicting H/G cut supplies no attribution.
pub(in crate::views::chat::composer) async fn observations(
    http: &arkret_sdk::http_client::Client,
    view: &SidecarView,
) -> anyhow::Result<Vec<(AccountId, Reason)>> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let authority = &view.sidecar;
    let owner = &authority.controller_account_id;
    let realm = &authority.source_realm_id;
    let stream = arkret_sdk::StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let own = crate::transport::own_station_results::client_for_http(http).await?;
    anyhow::ensure!(
        own.session()?.account_id() == owner,
        "Access review account changed"
    );
    let response = own.snapshot_head(&stream).await?;
    garth::own_station_results::consume_bound_snapshot(&response, &stream)?;
    let snapshot = response.value()?;
    let submitter =
        crate::event_submit::EventSubmitter::new(http.clone()).with_authority(owner.clone());
    let controller = ActorId::account(owner.clone());
    let join = crate::event_submit::join_original(&submitter, realm, &controller, snapshot).await?;
    anyhow::ensure!(
        view.current_permissions
            .iter()
            .flatten()
            .all(|p| join.event_id == p.controller_join_event_id),
        "Project membership changed"
    );
    let current = policies(snapshot).ok();
    let mut result = Vec::new();
    let agents = garth::agent_runtime::owned_agents(http).await?;
    for agent in agents {
        fence.check()?;
        let id = AccountId::new(agent.agent_id, owner.station_id.clone());
        if view
            .current_permissions
            .iter()
            .flatten()
            .any(|entry| entry.agent_account_id == id)
        {
            continue;
        }
        let actor = ActorId::account(id.clone());
        if snapshot.active_realm_member_revision(&actor).is_none() {
            continue;
        }
        let Ok(original) =
            crate::event_submit::join_original(&submitter, realm, &actor, snapshot).await
        else {
            continue;
        };
        if original.kind != arkret_sdk::EventKind::MemberState || original.actor_id != controller {
            continue;
        }
        let member: arkret_sdk::MembershipPayload =
            serde_json::from_value(serde_json::to_value(&original.payload)?)?;
        if member.member_id != actor
            || member.strand_id.is_some()
            || member.membership != arkret_sdk::MembershipPayloadState::Join
            || !member.agent_controller_binding.is_some_and(|binding| {
                binding.controller_account_id == *owner
                    && binding.controller_membership_generation_ref == join.event_id
                    && binding.controller_terminal_event_ref.is_none()
            })
        {
            continue;
        }
        let reason = status(agent.lifecycle, &agent.readiness)
            .or_else(|| {
                current
                    .as_ref()
                    .and_then(|set| restriction(set, realm, owner, &id))
            })
            .unwrap_or(Reason::Unverified);
        result.push((id, reason));
    }
    fence.check()?;
    Ok(result)
}

#[test]
fn current_account_signals_explain_a_paused_or_unkeyed_project_agent() {
    let mut ready = arkret_sdk::AgentReadiness {
        state: AgentReadinessState::Ready,
        blockers: vec![],
    };
    assert_eq!(
        status(AgentLifecycleState::Paused, &ready),
        Some(Reason::Paused)
    );
    assert_eq!(
        status(AgentLifecycleState::Deactivated, &ready),
        Some(Reason::Deactivated)
    );
    ready.state = AgentReadinessState::NotReady;
    ready
        .blockers
        .push(AgentReadinessBlocker::RuntimeKeyMissing);
    assert_eq!(
        status(AgentLifecycleState::Active, &ready),
        Some(Reason::RuntimeKeyMissing)
    );
}

#[test]
fn current_project_policy_identifies_restricted_read_and_delivery_separately() {
    let realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [7; 32],
    ));
    let owner = crate::test_support::authority("did:web:alice.example");
    let agent = crate::test_support::authority("did:web:assistant.example");
    for (operation, expected) in [
        ("read", Reason::ReadRestricted),
        ("deliver", Reason::DeliveryRestricted),
    ] {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "id":"ak:policy:0198ff00-0000-7000-8000-000000000001","schema":"ak.schema.policy.v1",
            "realm_id":realm,"policy_kind":"agent","default_effect":"allow",
            "rules":[{"rule_key":"project_access","kind":"agent","effect":"deny","priority":1,
                "agent_target":{"kind":"all"},"agent_operations":[operation]}],
            "created_by":ActorId::account(owner.clone()),
            "created_at":arkret_sdk::canonical::format_timestamp_canonical(crate::clock::now_utc())
        }))
        .unwrap();
        assert_eq!(
            restriction(&[policy], &realm, &owner, &agent),
            Some(expected)
        );
    }
}
