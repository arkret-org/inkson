#[cfg(test)]
mod agent_tests {
    use super::super::*;

    #[test]
    fn secure_messaging_explains_replacement_and_owner_only_retrieval() {
        use super::super::model::PresetLabel;
        use crate::i18n::{UiLocale, with_test_locale};

        let help = || AgentServiceScopePreset::SecureMessaging.help();
        let en = with_test_locale(UiLocale::En, help);
        assert!(en.contains("authorized replacement") && en.contains("Only the owner"));
        assert!(!en.contains("agent's backup series"));
        let zh = with_test_locale(UiLocale::Zh, help);
        assert!(zh.contains("恢复清单") && zh.contains("仅限主人领取"));
    }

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
            "request_id": "ak:request:01964137-0000-7000-8000-000000000001",
            "agent_id": "ak:did_core:web:agents.example:summary",
        });
        let payload = serde_json::to_value(
            build_action_reject_payload(&request, "2026-06-26T00:00:00.000Z", Some("needs review"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            payload["request_id"],
            "ak:request:01964137-0000-7000-8000-000000000001"
        );
        assert!(payload.get("controller_id").is_none());
        assert_eq!(payload["rejected_at"], "2026-06-26T00:00:00.000Z");
        assert_eq!(payload["reason"], "needs review");
        assert!(!payload["rejection_handle"].as_str().unwrap().is_empty());
    }

    #[test]
    fn build_action_reject_payload_refuses_a_draft_target() {
        let draft = serde_json::json!({
            "draft_handle": "draft-001",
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
