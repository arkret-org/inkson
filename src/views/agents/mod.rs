//! Agent administration, approval, and lifecycle surfaces.

mod admin;
mod components;
pub(crate) mod model;

#[cfg(test)]
mod tests;

pub use admin::page;
pub(crate) use admin::page_with_header;
pub use components::{
    ActionApproveDialogProps, action_approve_dialog, actor_kind_badge, draft_approval_panel,
};
pub(crate) use model::mentionable_owned_agent_slugs;
pub use model::{
    ActionApproveDialogState, ActionRequestNonceStatus, AgentGrantPreset, AgentServiceScopePreset,
    actor_kind_badge_class, actor_kind_label, agent_state_badge_class, agent_state_is_terminal,
    agent_state_label, approval_publication, build_action_approve_payload,
    build_action_reject_payload, content_actions_for_presets, requested_scope_for_presets,
    service_actions_for_presets,
};
