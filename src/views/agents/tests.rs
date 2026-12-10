#[cfg(test)]
mod agent_tests {
    use super::super::*;


    #[test]
    fn actor_kind_label_maps_canonical_variants() {
        assert_eq!(actor_kind_label(Some("user")), Some("User"));
        assert_eq!(actor_kind_label(Some("organization")), Some("Organization"));
        assert_eq!(actor_kind_label(Some("team")), Some("Team"));
        assert_eq!(actor_kind_label(Some("bot")), Some("Bot"));
        assert_eq!(actor_kind_label(Some("service")), Some("Service"));
        assert_eq!(actor_kind_label(Some("agent")), Some("Agent"));
        assert_eq!(actor_kind_label(Some("integration")), Some("Integration"));
    }

    #[test]
    fn actor_kind_label_falls_back_for_unknown_or_missing() {
        assert_eq!(actor_kind_label(None), None);
        assert_eq!(actor_kind_label(Some("")), None);
        assert_eq!(actor_kind_label(Some("future_kind")), None);
    }

    #[test]
    fn actor_kind_badge_class_distinguishes_bot_and_user() {
        assert_eq!(actor_kind_badge_class(Some("user")), "badge");
        assert_ne!(
            actor_kind_badge_class(Some("bot")),
            actor_kind_badge_class(Some("user"))
        );
        assert_ne!(
            actor_kind_badge_class(Some("agent")),
            actor_kind_badge_class(Some("service"))
        );
    }

    #[test]
    fn agent_state_badges_cover_management_lifecycle() {
        assert_eq!(agent_state_label("pending_runtime_key"), "Awaiting runtime");
        assert_eq!(
            agent_state_label("replacing"),
            "Awaiting replacement runtime"
        );
        assert_eq!(agent_state_label("active"), "Active");
        assert_eq!(agent_state_label("paused"), "Paused");
        assert_eq!(agent_state_label("deactivated"), "Deactivated");
        assert_eq!(
            agent_state_badge_class("pending_runtime_key"),
            "badge amber"
        );
        assert_eq!(agent_state_badge_class("active"), "badge green");
        assert_eq!(agent_state_badge_class("paused"), "badge amber");
        assert_eq!(agent_state_badge_class("deactivated"), "badge red");
    }

    #[test]
    fn nonce_status_badge_classes_are_distinct() {
        assert_ne!(
            ActionRequestNonceStatus::Fresh.badge_class(),
            ActionRequestNonceStatus::Consumed.badge_class()
        );
    }

    #[test]
    fn agent_grant_preset_names_are_positive_capabilities() {
        assert_eq!(AgentGrantPreset::Read.preset_name(), "read");
        assert_eq!(AgentGrantPreset::Draft.preset_name(), "draft");
        assert_eq!(
            AgentServiceScopePreset::SubscribeEvents.preset_name(),
            "subscribe_events"
        );
    }

    #[test]
    fn encrypted_runtime_candidate_requests_metadata_without_widening_read_preset() {
        assert_eq!(AgentGrantPreset::Read.actions(), &["ak.event.read"]);
        let encrypted = requested_scope_for_presets(
            &[AgentGrantPreset::Read],
            &[AgentServiceScopePreset::SecureMessaging],
        )
        .expect("encrypted runtime has an explicit metadata ceiling");
        assert!(
            encrypted
                .actions
                .iter()
                .any(|action| action == "ak.object.read")
        );
        assert!(encrypted.resources.iter().all(|resource| {
            resource.kind == arkret_sdk::AgentKeyScopeResourceKind::Operation
                && resource.realm_id.is_none()
                && resource.resource_ref.is_none()
                && resource.operation.as_deref().is_some_and(|operation| {
                    arkret_sdk::ServiceOperationId::from_wire(operation).is_some()
                })
        }));
        let stream_only = requested_scope_for_presets(
            &[AgentGrantPreset::Read],
            &[AgentServiceScopePreset::SubscribeEvents],
        )
        .unwrap();
        assert!(
            !stream_only
                .actions
                .iter()
                .any(|action| action == "ak.object.read")
        );
        assert!(encrypted.constraints.is_empty());
        for operation in [
            arkret_sdk::ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
            arkret_sdk::ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
        ] {
            assert!(encrypted.actions.iter().any(|action| action == operation));
            assert!(!stream_only.actions.iter().any(|action| action == operation));
        }
        assert!(
            encrypted.actions.iter().any(|action| action
                == arkret_sdk::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1)
        );
        assert!(
            !stream_only.actions.iter().any(|action| action
                == arkret_sdk::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1)
        );
    }

    #[test]
    fn initial_key_candidate_has_its_runtime_floor_without_realm_grants() {
        assert!(requested_scope_for_presets(&[], &[]).is_none());
        assert!(requested_scope_for_presets(&[AgentGrantPreset::Read], &[]).is_none());

        let scope = requested_scope_for_presets(
            &[AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent],
            &AgentServiceScopePreset::DEFAULTS,
        )
        .expect("selected presets produce an agent key scope");
        assert_eq!(
            scope.actions,
            vec![
                "ak.event.read",
                "ak.message.create",
                "ak.reaction.add",
                "ak.object.read",
                "ak.self.committed_event.read.scan.v1",
                "ak.self.committed_event.stream.subscribe.v1",
                "ak.self.events.command.submit.v1",
                "ak.self.keys.keypackages.upload.create.v1",
                "ak.self.direct_conversation.read.resolve.v1",
                "ak.self.account.stream.subscribe.v1",
                "ak.self.signer_keys.read.resolve.v1",
                "ak.self.committed_event.resource.get.v1",
                "ak.self.keys.keypackages.command.consume.v1",
                "ak.self.keys.keypackages.read.claim.v1",
                "ak.self.keys.backups.read.list.v1",
                "ak.self.keys.backups.resource.replace.v1",
                "ak.self.mls.content_recovery.resource.get.v1",
                "ak.self.blob.resource.get.v1",
                "ak.self.mls.read.group_state_material.v1",
                "ak.self.mls.read.roster_authority.v1",
                "ak.self.realm_state_snapshot.read.manifest_head.v1",
                "ak.self.device_messages.read.list.v1",
                "ak.self.device_messages.command.ack.v1",
                "ak.self.signal.command.send.v1",
            ]
        );
        let wire = serde_json::to_value(&scope).unwrap();
        assert_eq!(
            wire["resources"],
            serde_json::json!([
                {
                    "kind": "operation",
                    "operation": "ak.self.committed_event.read.scan.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.committed_event.stream.subscribe.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.events.command.submit.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.keys.keypackages.upload.create.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.direct_conversation.read.resolve.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.account.stream.subscribe.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.signer_keys.read.resolve.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.committed_event.resource.get.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.keys.keypackages.command.consume.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.keys.keypackages.read.claim.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.keys.backups.read.list.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.keys.backups.resource.replace.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.mls.content_recovery.resource.get.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.blob.resource.get.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.mls.read.group_state_material.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.mls.read.roster_authority.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.realm_state_snapshot.read.manifest_head.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.device_messages.read.list.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.device_messages.command.ack.v1"
                },
                {
                    "kind": "operation",
                    "operation": "ak.self.signal.command.send.v1"
                }
            ])
        );
        assert!(scope.constraints.is_empty());
    }

    #[test]
    fn content_presets_expand_the_provision_scope() {
        let scope = requested_scope_for_presets(
            &[AgentGrantPreset::Read, AgentGrantPreset::Draft],
            &[AgentServiceScopePreset::SubscribeEvents],
        )
        .expect("service scope is required for runtime reachability");

        assert_eq!(
            scope.actions,
            vec![
                "ak.event.read".to_owned(),
                "ak.agent.action_request".to_owned(),
                "ak.self.committed_event.read.scan.v1".to_owned(),
                "ak.self.committed_event.stream.subscribe.v1".to_owned(),
                "ak.self.events.command.submit.v1".to_owned(),
                "ak.self.direct_conversation.read.resolve.v1".to_owned(),
                "ak.self.account.stream.subscribe.v1".to_owned(),
                "ak.self.signer_keys.read.resolve.v1".to_owned(),
            ]
        );
    }

    #[test]
    fn requested_scope_can_include_service_surface_without_content_grant() {
        let scope = requested_scope_for_presets(
            &[],
            &[
                AgentServiceScopePreset::ScanCatchUp,
                AgentServiceScopePreset::ResolveResources,
            ],
        )
        .expect("service-only scope is still a valid agent key ceiling");

        assert_eq!(
            scope.actions,
            vec![
                "ak.self.committed_event.read.scan.v1",
                "ak.self.committed_event.stream.subscribe.v1",
                "ak.self.events.command.submit.v1",
                "ak.self.signer_keys.read.resolve.v1",
                "ak.self.committed_event.resource.get.v1",
            ]
        );
    }

    #[test]
    fn act_on_behalf_scope_requires_controller_review_for_message_create() {
        let scope = requested_scope_for_presets(
            &[AgentGrantPreset::ActOnBehalf],
            &[AgentServiceScopePreset::SubmitEvents],
        )
        .expect("act-on-behalf produces an explicit scope");

        let wire = serde_json::to_value(scope).unwrap();
        let constraint = &wire["constraints"][0];
        assert_eq!(constraint["constraint_kind"], "claim_based");
        assert_eq!(constraint["effect"], "require_review");
        assert_eq!(constraint["constraint_subkind"], "accountability");
        assert_eq!(constraint["applies_to_actions"][0], "ak.message.create");
        assert_eq!(constraint["controller_approval_required"], true);
    }

    #[test]
    fn approval_refuses_payload_digest_or_draft_content_without_a_signed_event() {
        for request in [
            serde_json::json!({"content": {"body": "draft text"}}),
            serde_json::json!({"request_canonical_digest": format!("sha256:{}", "b".repeat(64))}),
        ] {
            let error =
                build_action_approve_payload(&request, "2026-06-26T01:00:00.000Z").unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("complete pre-signed publication Event")
            );
        }
    }

    #[test]
    fn build_action_reject_payload_carries_reason_without_controller_mirror() {
        let request = serde_json::json!({
            "request_id": "ak:agent-action-request:0198",
            "agent_id": "ak:did_core:web:agents.example:summary",
        });
        let payload = serde_json::to_value(
            build_action_reject_payload(&request, "2026-06-26T00:00:00.000Z", Some("needs review"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(payload["request_id"], "ak:agent-action-request:0198");
        assert!(payload.get("controller_id").is_none());
        assert_eq!(payload["rejected_at"], "2026-06-26T00:00:00.000Z");
        assert_eq!(payload["reason"], "needs review");
        assert!(!payload["rejection_id"].as_str().unwrap().is_empty());
    }

    #[test]
    fn build_action_reject_payload_refuses_a_draft_target() {
        let draft = serde_json::json!({
            "draft_id": "draft-001",
            "agent_id": "ak:did_core:web:agents.example:summary",
        });
        assert!(build_action_reject_payload(&draft, "2026-06-26T00:00:00.000Z", None).is_err());
    }

    #[test]
    fn dialog_state_round_trip_data_state_tokens() {
        for s in [
            ActionApproveDialogState::Idle,
            ActionApproveDialogState::Reviewing,
            ActionApproveDialogState::Submitting,
            ActionApproveDialogState::Submitted,
            ActionApproveDialogState::Rejected,
            ActionApproveDialogState::NonceExhausted,
            ActionApproveDialogState::Expired,
        ] {
            // Every variant maps to a non-empty kebab/snake string.
            let token = s.as_data_state();
            assert!(!token.is_empty());
            assert!(!token.contains(' '));
        }
    }
}
