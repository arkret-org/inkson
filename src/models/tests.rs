use arkret_sdk::contact_operations::ContactScope;
use arkret_wire::SchemaId;
use garth::projection::{
    MEMBER_ROSTER_CURRENT_CHANGES, merge_member_roster_current_changes,
    project_member_roster_from_sdk_entry,
};

use super::{
    AccountSyncStep, RealmSyncEntry, projection_realm_id_for_known_node, service_supports_operation,
};

#[test]
fn since_join_member_roster_uses_authoritative_typed_projection_without_state_event() {
    let realm_id =
        arkret_sdk::RealmId::new("ak:realm:AYlS_mnxn8_f65A0YrWEeLzd0F1vnM347xZzMSQEcrlz").unwrap();
    let alice = "ak:did_core:webvh:QmTwPiXhFdKLBT4AvS2cg4hjiCEdwbmgSTRfhGaEKUVR7P";
    let bob = "ak:did_core:webvh:QmQa9ZRrF8geZSqUMGGzE9M7uLRvuQyJ7wWRSXN9qsEiLU";
    let entry = serde_json::from_value::<arkret_sdk::sync::RealmSyncEntry>(serde_json::json!({
        // A since-join reader may not receive the invite.accept Event that
        // established its own membership. The current typed roster is the
        // authoritative projection input in that case.
        "member_roster": {
            "members": [
                {"actor_id": {"kind": "account", "account_id": {
                    "principal_id": alice,
                    "station_id": "ak:did_core:web:station.example"
                }}, "membership": "join"},
                {"actor_id": {"kind": "account", "account_id": {
                    "principal_id": bob,
                    "station_id": "ak:did_core:web:station.example"
                }}, "membership": "join"}
            ],
            "has_more": true,
            "next_cursor": "ak:cursor:cm9zdGVyLW5leHQ"
        }
    }))
    .unwrap();
    let frame = arkret_sdk::sync::AccountSubscribeFrame {
        sidecar_windows: None,
        kind: arkret_sdk::sync::AccountSubscribeFrameKind::Delta,
        cursor: Some("ak:cursor:YWNjb3VudA".to_owned()),
        realms_page: Some(arkret_sdk::sync::AccountSubscribeRealms {
            entries: std::collections::BTreeMap::from([(realm_id.as_str().to_owned(), entry)]),
        }),
        to_device: None,
        device_lists: None,
        account_data: None,

        notifications: None,
        priority: None,
        reconnect_after_ms: None,
        realm_list: None,
        realm_list_changes: None,
        baseline: None,
        realm_invalidations: None,
    };
    let step = AccountSyncStep::from_frame("ak:cursor:YWNjb3VudA".to_owned(), &frame).unwrap();

    let projection = &step.realm_projections[realm_id.as_str()];
    assert!(
        projection.get("member_roster").is_none(),
        "durable local projection must not retain a competing wire roster shape"
    );
    assert_eq!(projection["member_roster_entries_limited"], true);
    assert_eq!(
        projection["member_roster_entries_next_cursor"],
        "ak:cursor:cm9zdGVyLW5leHQ"
    );
    let rows = crate::views::member_display::realm_member_roster(Some(projection));
    assert_eq!(
        rows.into_iter().map(|row| row.actor_id).collect::<Vec<_>>(),
        vec![bob, alice]
            .into_iter()
            .map(
                |principal| arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                    arkret_sdk::DidCoreId::new(principal).unwrap(),
                    arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                ))
            )
            .collect::<Vec<_>>()
    );
}

#[test]
fn missing_wire_roster_merges_current_member_changes() {
    let actor = |principal: &str| {
        serde_json::json!({"kind":"account","account_id":{
            "principal_id":principal,
            "station_id":"ak:did_core:web:station.example"
        }})
    };
    let bob = actor("ak:did_core:web:bob.example");
    let carol = actor("ak:did_core:web:carol.example");
    let current_row = |actor: &serde_json::Value, membership: &str| {
        serde_json::json!({
            "selector":{"kind":"member_state","actor_id":actor},
            "revision":{"commit_id":"ak:stream_commit:AT33EWBTXdTx5CjY-ogbIIF2T4vh-v7jCMCQ80Fss2Rq","stream_position":1},
            "value":{"membership":membership}
        })
    };
    // One staged frame: its current carries only the rows it changed.
    let apply = |stored: Option<&serde_json::Value>, rows: Vec<serde_json::Value>| {
        let entry: RealmSyncEntry = serde_json::from_value(serde_json::json!({
            "current":{
                "realm_id":"ak:realm:AYlS_mnxn8_f65A0YrWEeLzd0F1vnM347xZzMSQEcrlz",
                "governance_generation":"1",
                "stream_heads":[],
                "entries":rows
            }
        }))
        .unwrap();
        let mut body = serde_json::to_value(&entry).unwrap();
        project_member_roster_from_sdk_entry(&mut body, &entry).unwrap();
        assert!(body.get("member_roster_entries").is_none());
        merge_member_roster_current_changes(stored, &mut body).unwrap();
        assert!(body.get(MEMBER_ROSTER_CURRENT_CHANGES).is_none());
        garth::reconcile_realm_projection(stored, garth::RealmProjectionFrame::Incremental(&body))
    };
    let members = |projection: &serde_json::Value| {
        crate::views::member_display::realm_member_roster(Some(projection))
            .into_iter()
            .map(|row| serde_json::to_value(row.actor_id).unwrap())
            .collect::<Vec<_>>()
    };

    let stored = apply(None, vec![current_row(&bob, "join")]);
    assert_eq!(members(&stored), vec![bob.clone()]);
    assert_eq!(stored["member_roster_entries_limited"], false);
    // A later change names only the new member; the stored one stays.
    let stored = apply(Some(&stored), vec![current_row(&carol, "join")]);
    assert_eq!(members(&stored), vec![bob.clone(), carol.clone()]);
    // A frame whose current changed no member row leaves the roster alone.
    let stored = apply(Some(&stored), Vec::new());
    assert_eq!(members(&stored), vec![bob.clone(), carol.clone()]);
    // Only an explicit terminal membership removes a member.
    let stored = apply(Some(&stored), vec![current_row(&bob, "leave")]);
    assert_eq!(members(&stored), vec![carol]);
}

#[test]
fn operation_support_comes_only_from_registered_bundle_membership() {
    let description = arkret_sdk::ServiceDescribe::development(
        arkret_sdk::Did::new("did:webvh:z6mkfixture:service.example").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        arkret_sdk::ServiceKind::Station,
        vec!["ak.operation_bundle.station.core_base.v1".to_owned()],
        vec![arkret_sdk::TransportBinding::HttpJson {
            base_url: "https://service.example/_arkret".to_owned(),
            extension_profile_required: (),
        }],
    );
    assert!(service_supports_operation(
        &description,
        arkret_sdk::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
    ));

    let unrelated = arkret_sdk::ServiceDescribe::development(
        arkret_sdk::Did::new("did:webvh:z6mkfixture:service.example").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        arkret_sdk::ServiceKind::Station,
        vec!["ak.operation_bundle.station.push.v1".to_owned()],
        vec![arkret_sdk::TransportBinding::HttpJson {
            base_url: "https://service.example/_arkret".to_owned(),
            extension_profile_required: (),
        }],
    );
    assert!(!service_supports_operation(
        &unrelated,
        arkret_sdk::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
    ));

    assert!(!service_supports_operation(
        &description,
        "ak.self.events.read.not_registered",
    ));
}

#[test]
fn submit_event_result_reports_the_station_rejection_reason_code() {
    let outcome: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
        serde_json::json!({"status": "rejected", "reason_code": "policy_violation"}),
    )
    .unwrap();
    let result = super::EventSubmissionProgress::from(outcome);
    assert_eq!(result.status, garth::SendQueueStatus::Rejected);
    assert_eq!(
        result.rejection_reason_code.as_deref(),
        Some("policy_violation")
    );
    assert!(result.commit.is_none());
    assert!(!result.is_committed());
    assert!(result.stream_position().is_none());
}

#[test]
fn contact_list_sidebar_fixture_decodes_direct_chat_targets() {
    let value = serde_json::json!({
        "contacts": [{
            "peer": {"kind": "human", "account_id": {
                "principal_id": "ak:did_core:web:bob.example",
                "station_id": "ak:did_core:web:station.example"
            }},
            "state": "accepted",
            "next_prepare_input": {
                "contact_round_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "revision": 2,
                "predecessor_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
            },
            "granted_to_peer_scopes": ["direct_message"],
            "granted_by_peer_scopes": ["direct_message"],
            "bidirectional_scopes": ["direct_message"],
            "direct_conversation": {
                "realm_id": "ak:realm:AUEAoXMJeJWBETvkqm7gk4imduk7g-l8bim19OPFQDaO",
                "main_strand_id": "ak:strand:Ae9PN2rTd0Dojs9yS8iLnfheJtjSEZ3mgDDyONpztHUd",
                "binding_event_id": "ak:event:AQmnyvvBmKOWOEOSD2rAYsVBQn6vJ_wdbdUY8CKUGB5c",
                "state": "found"
            },
            "contact_agents": [{
                "actor_id": {
                    "kind": "service",
                    "service_id": "ak:did_core:web:agents.example:bob-helper"
                },
                "controller_account_id": {
                    "principal_id": "ak:did_core:web:bob.example",
                    "station_id": "ak:did_core:web:station.example"
                },
                "display_name": "Bob Helper",
                "agent_slug": "helper",
                "avatar_blob_ref": "ak:blob:AUMc7WkWoqIaFW44cBr-VbvX-Ilp-7_FbX_gmdR_JlRg",
                "direct_conversation": {
                    "realm_id": "ak:realm:Ab8b2glgQEo48OSA-g8P4SfHSFLwgN1jG8Jv-AlcdVnI",
                    "main_strand_id": "ak:strand:AQAG6N7vDa1nxssksTCIdqNm-FTDJoKuBrHIclJ7FBy0",
                    "binding_event_id": "ak:event:ARhOgV4T1qZleEVITbO4iNd_ggoy771-VwFQBRHzRm4x",
                    "state": "found"
                }
            }]
        }],
        "has_more": false
    });
    let decoded: arkret_sdk::ContactPage = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.contacts.len(), 1);
    assert_eq!(decoded.contacts[0].contact_agents.len(), 1);
}

#[test]
fn known_projection_realm_id_waits_for_unknown_routes() {
    assert_eq!(
        projection_realm_id_for_known_node(&[], "ak:space:child"),
        None
    );
}

#[test]
fn invite_receive_policy_round_trips_sdk_wire_with_trust_lists() {
    // The bare SDK wire body (schema + account_id required,
    // typed enums, trust lists) must decode and re-encode without losing
    // the `trusted_*` / `denied_source_ids` lists the U4 form
    // never touches.
    let value = serde_json::json!({
        "schema": SchemaId::INVITE_RECEIVE_POLICY_V1,
        "account_id": {"principal_id": "ak:did_core:web:me.example", "station_id": "ak:did_core:web:ps.example"},
        "holder_allowed_introduction_kinds": ["consent_grant", "locator_ref"],
        "explicit_address_behavior": "drop",
        "unknown_invites": "quarantine",
        "trusted_realm_ids": ["ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"],
        "trusted_source_ids": ["ak:did_core:web:ps.example"],
        "denied_actor_ids": [{"kind":"account","account_id":{"principal_id":"ak:did_core:web:spammer.example","station_id":"ak:did_core:web:remote.example"}}],
        "disclosure": {"high_trust": "opaque", "low_trust": "opaque"},
    });
    let policy: super::InviteReceivePolicy =
        serde_json::from_value(value).expect("decode SDK policy wire");
    assert_eq!(
        policy.explicit_address_behavior,
        super::InviteReceiveAction::Drop
    );
    // The trust lists survive a re-encode (no silent wipe on save).
    let re = serde_json::to_value(&policy).expect("re-encode policy");
    assert_eq!(re["trusted_source_ids"][0], "ak:did_core:web:ps.example");
    assert_eq!(
        re["trusted_realm_ids"][0],
        "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
    );
}

#[test]
fn default_invite_receive_policy_carries_schema_and_account() {
    let subject_id = crate::mls_api_helpers::principal_core_id("did:web:me.example").unwrap();
    let policy = super::InviteReceivePolicy::spec_default(arkret_sdk::AccountId::new(
        subject_id,
        arkret_sdk::DidCoreId::new("ak:did_core:web:ps.example").unwrap(),
    ));
    assert_eq!(policy.schema, SchemaId::INVITE_RECEIVE_POLICY_V1);
    assert_eq!(
        policy.account_id.principal_id.as_str(),
        "ak:did_core:web:me.example"
    );
    assert_eq!(
        policy.explicit_address_behavior,
        super::InviteReceiveAction::Quarantine
    );
    assert_eq!(policy.unknown_invites, super::UnknownInviteAction::Drop);
}

#[test]
fn contact_row_invite_gate_uses_directional_contact_scopes() {
    let row = super::ContactView {
        peer: arkret_sdk::contact_operations::ContactPeer::Human {
            account_id: arkret_sdk::AccountId::new(
                crate::mls_api_helpers::principal_core_id("did:web:bob.example").unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            ),
        },
        state: arkret_sdk::ContactState::Accepted,
        request_event_ref: None,
        request_message: None,
        response_event_ref: Some(
            arkret_sdk::EventId::new(
                "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19".to_owned(),
            )
            .unwrap(),
        ),
        tombstone_event_ref: None,
        next_prepare_input: Some(arkret_sdk::contact_operations::ContactNextPrepareInput {
            contact_round_digest: arkret_sdk::Hash::new(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap(),
            revision: 2,
            predecessor_event_ref: arkret_sdk::EventId::new(
                "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            )
            .unwrap(),
        }),
        granted_to_peer_scopes: Vec::new(),
        granted_by_peer_scopes: vec![ContactScope::Invite],
        bidirectional_scopes: Vec::new(),
        direct_conversation: None,
        contact_agents: Vec::new(),
        peer_endpoint: None,
    };
    assert!(super::contact_grants_me_invite(&row));
}

#[test]
fn current_submit_outcome_binds_a_verified_event_and_commit() {
    let accepted = crate::test_support::committed_event::verified_realm_item(
        arkret_sdk::RealmId::new("ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk").unwrap(),
        arkret_sdk::EventKind::MessageCreate.as_str(),
        serde_json::json!({
            "strand_id": "ak:strand:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg",
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "accepted message"}
        }),
    );
    let request = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(accepted.event.clone()),
    );
    let response =
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
            arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: accepted.commit.clone(),
            },
        );
    response
        .validate_for_request(&request)
        .expect("formal accepted outcome binds submitted Event");
    let decoded: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody =
        serde_json::from_value(serde_json::to_value(response).unwrap()).unwrap();
    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
        arkret_wire::AuthoritySubmitResponseBody::Accepted { status, commit },
    ) = decoded
    else {
        panic!("ordinary Event must have a single accepted commit")
    };
    assert_eq!(status, arkret_wire::AuthorityCommitStatus::Committed);
    assert_eq!(commit.event_ref, accepted.event.event_id);
    assert_eq!(commit.stream_position, 1);
    let submit = super::EventSubmissionProgress::committed(
        accepted.event.event_id.to_string(),
        commit.clone(),
    );
    assert_eq!(submit.status, garth::SendQueueStatus::Committed);
    assert_eq!(submit.event_id, accepted.event.event_id.to_string());
    assert_eq!(submit.commit.as_ref(), Some(&commit));
}
