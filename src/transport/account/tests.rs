use serde_json::json;

use super::*;

#[test]
fn direct_conversation_founding_uses_only_resolver_authorized_evidence() {
    let evidence = arkret_sdk::DirectConversationFoundingAuthorityEvidence::ControllerAgent {
        agent_provision_ref: arkret_sdk::EventId::new(
            "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        )
        .unwrap(),
        controller_binding_digest: arkret_sdk::Hash::new(format!("sha256:{}", "a".repeat(64)))
            .unwrap(),
    };
    let authorized = arkret_sdk::DirectConversationResolveResponseBody::CreationRequired {
        next_founding_input: arkret_sdk::DirectConversationFoundingInput {
            founding_authority_evidence: evidence.clone(),
        },
    };
    assert_eq!(
        founding_evidence_for_resolve(&authorized).unwrap(),
        &evidence
    );
    let blocked = arkret_sdk::DirectConversationResolveResponseBody::CreationBlocked {
        blockers: Vec::new(),
    };
    assert!(founding_evidence_for_resolve(&blocked).is_err());
}

#[test]
fn account_data_cas_conflict_uses_authoritative_current_entry() {
    let current_entry = json!({
        "account_data_key": "ak.client.ui_state",
        "revision": "8",
        "content": {"ciphertext": "current"},
        "updated_at": "2026-07-30T00:00:00.000Z"
    });
    let error = arkret_sdk::http_client::Error::Api {
        status: 409,
        error: Box::new(
            arkret_wire::Problem::from_code("cas_conflict", "expected_revision does not match")
                .with_extension("account_data_key", json!("ak.client.ui_state"))
                .with_extension("current_revision", json!("8"))
                .with_extension("current_entry", current_entry),
        ),
        retry_after: None,
    };

    let snapshot = account_data_conflict_snapshot("ak.client.ui_state", &error)
        .unwrap()
        .expect("CAS conflict snapshot");
    assert_eq!(snapshot.revision, 8);
    assert_eq!(
        snapshot.entry.expect("live entry").content,
        json!({"ciphertext": "current"})
    );
}

#[test]
fn account_data_cas_conflict_rejects_mismatched_entry_revision() {
    let error = arkret_sdk::http_client::Error::Api {
        status: 409,
        error: Box::new(
            arkret_wire::Problem::from_code("cas_conflict", "expected_revision does not match")
                .with_extension("account_data_key", json!("ak.client.ui_state"))
                .with_extension("current_revision", json!("8"))
                .with_extension(
                    "current_entry",
                    json!({
                        "account_data_key": "ak.client.ui_state",
                        "revision": "7",
                        "content": {"ciphertext": "stale"},
                        "updated_at": "2026-07-30T00:00:00.000Z"
                    }),
                ),
        ),
        retry_after: None,
    };

    assert!(account_data_conflict_snapshot("ak.client.ui_state", &error).is_err());
}

#[test]
fn account_viewer_projection_uses_signed_handle_claim() {
    let now = arkret_canonical::Timestamp::now();
    let claim = crate::views::helpers::verified_handle_claim(
        "alice:local.host",
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        ),
        arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
        now,
        now + jiff::SignedDuration::from_hours((1) * 24),
    );
    let viewer: arkret_models_kernel::account_operations::AccountView =
        serde_json::from_value(json!({
            "principal_id": "ak:did_core:web:alice.example",
            "state": "active",
            "devices": [],
            "primary_handle_claim": claim,
            "profile": {
                "id": "ak:actor_profile:ASZ8VNF9qzH4Hcjd-1qOOKONYlZmfQOIRvMYdkQ0XXBH",
                "schema": "ak.schema.actor_profile.v1",
                "realm_id": "ak:realm:ASZ8VNF9qzH4Hcjd-1qOOKONYlZmfQOIRvMYdkQ0XXBH",
                "principal_id": "ak:did_core:web:alice.example",
                "actor_kind": "user",
                "display_name": "Alice",
                "created_at": "2026-06-12T08:00:00.000Z"
            }
        }))
        .expect("account viewer shape");

    let account = current_account_from_viewer(viewer);

    assert_eq!(
        account.principal_id.as_str(),
        "ak:did_core:web:alice.example"
    );
    assert_eq!(account.handle, "alice:local.host");
    assert_eq!(account.display_name.as_deref(), Some("Alice"));
    assert_eq!(account.created_at, "2026-06-12T08:00:00.000Z");
}

#[test]
fn account_viewer_projection_rejects_unverified_or_foreign_handle_claim() {
    for (subject, status) in [
        ("ak:did_core:web:mallory.example", "verified"),
        ("ak:did_core:web:alice.example", "pending"),
    ] {
        let now = arkret_canonical::Timestamp::now();
        let mut claim = crate::views::helpers::verified_handle_claim(
            "alice:auth.local.host",
            arkret_sdk::AccountId::new(
                arkret_sdk::DidCoreId::new(subject).unwrap(),
                arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            ),
            arkret_sdk::DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            now,
            now + jiff::SignedDuration::from_hours((1) * 24),
        );
        if status == "pending" {
            claim.status = arkret_models_identity::HandleClaimStatus::Pending;
            claim.verified_at = None;
        }
        let viewer: arkret_models_kernel::account_operations::AccountView =
            serde_json::from_value(json!({
                "principal_id": "ak:did_core:web:alice.example",
                "state": "active",
                "devices": [],
                "primary_handle_claim": claim
            }))
            .expect("account viewer shape");

        assert_eq!(current_account_from_viewer(viewer).handle, "");
    }
}

#[test]
fn account_viewer_projection_does_not_invent_handle() {
    let viewer: arkret_models_kernel::account_operations::AccountView =
        serde_json::from_value(json!({
            "principal_id": "ak:did_core:web:alice.example",
            "state": "active",
            "devices": []
        }))
        .expect("minimal account viewer shape");

    let account = current_account_from_viewer(viewer);

    assert_eq!(
        account.principal_id.as_str(),
        "ak:did_core:web:alice.example"
    );
    assert_eq!(account.handle, "");
    assert_eq!(account.display_name, None);
    assert_eq!(account.created_at, "");
}

#[test]
fn reply_enablement_failure_does_not_invalidate_resolved_direct_conversation() {
    let outcome: arkret_sdk::direct_conversation::DirectConversationResolveResponseBody =
        serde_json::from_value(json!({
            "state": "found",
            "coordinates": {
                "pair_key": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "realm_id": "ak:realm:ASZ8VNF9qzH4Hcjd-1qOOKONYlZmfQOIRvMYdkQ0XXBH",
                "main_strand_id": "ak:strand:AcsXlJSItqSzy43Swu0nFz2ijj4Yaf0RgjmoTeivRt8M",
                "binding_event_id": "ak:event:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv"
            },
            "group_state_event_id": "ak:event:AfR_M7E56E86OkxTne77vQ9fmdFkzpnxO_TBqB4ymjKV",
            "send_blockers": []
        }))
        .expect("found Direct Conversation outcome");

    use arkret_sdk::direct_conversation::DirectConversationClientLocalBlocker as Local;
    let no_local_blockers = std::collections::BTreeSet::new();
    assert_eq!(
        direct_conversation_entry_with_local_blockers(&outcome, &no_local_blockers),
        DirectConversationEntry::Openable,
        "the peer must be able to enter and receive its Welcome; MLS readiness gates sending"
    );
    let blocked = std::collections::BTreeSet::from([Local::PersonalBlocked]);
    assert_eq!(
        direct_conversation_entry_with_local_blockers(&outcome, &blocked),
        DirectConversationEntry::Suspended
    );

    preserve_resolved_direct_conversation(
        "did:web:agent.example",
        &outcome,
        Err(anyhow::anyhow!("authority_generation_unknown")),
    );

    let coordinates = direct_conversation_coordinates(&outcome).expect("found coordinates");
    assert_eq!(
        coordinates.realm_id.as_str(),
        "ak:realm:ASZ8VNF9qzH4Hcjd-1qOOKONYlZmfQOIRvMYdkQ0XXBH"
    );
    assert_eq!(
        coordinates.main_strand_id.as_str(),
        "ak:strand:AcsXlJSItqSzy43Swu0nFz2ijj4Yaf0RgjmoTeivRt8M"
    );
}

#[test]
fn suspended_direct_conversation_never_offers_recreation() {
    let outcome: arkret_sdk::direct_conversation::DirectConversationResolveResponseBody =
        serde_json::from_value(json!({
            "state": "suspended",
            "coordinates": {
                "pair_key": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "realm_id": "ak:realm:ASZ8VNF9qzH4Hcjd-1qOOKONYlZmfQOIRvMYdkQ0XXBH",
                "main_strand_id": "ak:strand:AcsXlJSItqSzy43Swu0nFz2ijj4Yaf0RgjmoTeivRt8M",
                "binding_event_id": "ak:event:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv"
            },
            "blockers": ["mls_reconcile_required"]
        }))
        .expect("suspended Direct Conversation outcome");

    assert_eq!(
        direct_conversation_entry(&outcome),
        DirectConversationEntry::Suspended
    );
    assert!(direct_conversation_coordinates(&outcome).is_some());
}

#[test]
fn owned_agent_direct_peer_keeps_its_controller_binding() {
    let actor = json!({"kind": "account", "account_id": { "principal_id":"ak:did_core:web:agents.example:assistant", "station_id":"ak:did_core:web:remote-station.example"}});
    let controller = json!({"principal_id":"ak:did_core:web:alice.example", "station_id":"ak:did_core:web:remote-station.example"});
    let peer =
        direct_conversation_peer_descriptor(&actor.to_string(), Some(&controller.to_string()))
            .expect("owned Agent peer");

    assert_eq!(
        serde_json::to_value(peer).expect("serialize peer"),
        json!({
            "kind": "agent",
            "actor_id": actor,
            "controller_account_id": controller
        })
    );
}

#[test]
fn direct_peer_requires_complete_remote_account() {
    assert!(direct_conversation_peer_descriptor("did:web:alice.example", None).is_err());
    let account = arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:remote-station.example").unwrap(),
    );
    let actor = arkret_sdk::ActorId::account(account.clone());
    let peer = direct_conversation_peer_descriptor(&actor.to_string(), None).unwrap();
    assert_eq!(
        serde_json::to_value(peer).unwrap(),
        json!({"kind":"human", "account_id":account})
    );
}

#[test]
fn account_data_conflict_classifier_distinguishes_inline_get_fallback_and_budget_exhaustion() {
    let submitted: arkret_wire::Event = serde_json::from_value(json!({
        "event_id": "ak:event:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv",
        "kind": "ak.account_data.set",
        "scope_ref": {"kind": "realm", "realm_id": "ak:realm:ASZ8VNF9qzH4Hcjd-1qOOKONYlZmfQOIRvMYdkQ0XXBH"},
        "actor_id": {"kind": "account", "account_id": {"principal_id": "ak:did_core:web:alice.example", "station_id": "ak:did_core:web:home.example"}},
        "created_at": "2026-07-30T00:00:00.000Z",
        "payload": {"key": "ak.client.ui_state", "expected_server_revision": "7", "value": {"ciphertext": "next"}}
    }))
    .unwrap();

    // 1. Inline current_entry -> InlineSnapshot on attempt 0, Stop on attempt 1 (budget exhausted).
    let inline_err = arkret_sdk::http_client::Error::Api {
        status: 409,
        error: Box::new(
            arkret_wire::Problem::from_code("cas_conflict", "conflict")
                .with_extension("account_data_key", json!("ak.client.ui_state"))
                .with_extension("current_revision", json!("8"))
                .with_extension(
                    "current_entry",
                    json!({
                        "account_data_key": "ak.client.ui_state",
                        "revision": "8",
                        "content": {"ciphertext": "inline"},
                        "updated_at": "2026-07-30T00:00:01.000Z"
                    }),
                ),
        ),
        retry_after: None,
    };
    assert!(matches!(
        consent::classify_account_data_conflict("ak.client.ui_state", &submitted, &inline_err, 0)
            .unwrap(),
        consent::AccountDataConflictResolution::InlineSnapshot(snap) if snap.revision == 8 && snap.entry.is_some()
    ));
    assert!(matches!(
        consent::classify_account_data_conflict("ak.client.ui_state", &submitted, &inline_err, 1)
            .unwrap(),
        consent::AccountDataConflictResolution::Stop
    ));

    // 2. Absent current_entry -> FetchViaResourceGet (never assumes deletion), Stop on attempt 1.
    let absent_entry_err = arkret_sdk::http_client::Error::Api {
        status: 409,
        error: Box::new(
            arkret_wire::Problem::from_code("cas_conflict", "conflict")
                .with_extension("account_data_key", json!("ak.client.ui_state"))
                .with_extension("current_revision", json!("9")),
        ),
        retry_after: None,
    };
    assert!(matches!(
        consent::classify_account_data_conflict(
            "ak.client.ui_state",
            &submitted,
            &absent_entry_err,
            0
        )
        .unwrap(),
        consent::AccountDataConflictResolution::FetchViaResourceGet { min_revision: 9 }
    ));
    assert!(matches!(
        consent::classify_account_data_conflict(
            "ak.client.ui_state",
            &submitted,
            &absent_entry_err,
            1
        )
        .unwrap(),
        consent::AccountDataConflictResolution::Stop
    ));

    // 3. Mismatched HTTP status vs Problem.status -> Stop immediately.
    let mismatched_status_err = arkret_sdk::http_client::Error::Api {
        status: 500,
        error: Box::new(
            arkret_wire::Problem::from_code("cas_conflict", "conflict")
                .with_extension("account_data_key", json!("ak.client.ui_state"))
                .with_extension("current_revision", json!("9")),
        ),
        retry_after: None,
    };
    assert!(matches!(
        consent::classify_account_data_conflict(
            "ak.client.ui_state",
            &submitted,
            &mismatched_status_err,
            0
        )
        .unwrap(),
        consent::AccountDataConflictResolution::Stop
    ));
}
