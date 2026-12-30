//! Pure derivations behind the Agent settings panel.
//!
//! Directory row merging, the two runtime
//! gates and the list filter. None of it touches the network or a Signal, so
//! every rule below is reachable without mounting [`AgentAdminPanel`].

use arkret_models_collaboration::events_payloads::agent::AgentKeyScope;

use super::*;

/// An interactive key can request private replies. Each session still selects
/// its source project and needs separate approval for the private discussion.
pub(super) fn interactive_runtime_scope(
    controller: &arkret_wire::DidCoreId,
    content: &[AgentGrantPreset],
    services: &[AgentServiceScopePreset],
    private_replies: bool,
) -> Option<AgentKeyScope> {
    let mut scope = requested_scope_for_presets(controller, content, services)?;
    if private_replies {
        if !content.contains(&AgentGrantPreset::ReplyAsAgent)
            || !services.contains(&AgentServiceScopePreset::SecureMessaging)
        {
            return None;
        }
        scope
            .actions
            .push(arkret_wire::CapabilityActionId::SIDECAR_WRITE.to_owned());
    }
    Some(scope)
}

pub(super) fn includes_private_reply_action(scope: &AgentKeyScope) -> bool {
    scope
        .actions
        .iter()
        .any(|action| action == arkret_wire::CapabilityActionId::SIDECAR_WRITE)
}

pub(super) fn normalize_agent_slug(value: &str) -> String {
    let value = value.trim();
    arkret_wire::prepare_agent_slug(value).unwrap_or_else(|_| value.to_owned())
}

pub(super) fn agent_id(agent: &AgentView) -> String {
    agent.agent.agent_id.to_string()
}

pub(super) fn selected_agent_binding_matches(
    selected_agent_id: &str,
    controller_principal_id: &arkret_sdk::DidCoreId,
    key_state: &KeyState,
) -> bool {
    arkret_sdk::DidCoreId::new(selected_agent_id.to_owned())
        .is_ok_and(|agent_id| agent_id == key_state.agent_id)
        && controller_principal_id == &key_state.controller_account_id.principal_id
}

pub(super) fn agent_slug_label(agent: &AgentView) -> String {
    let slug = agent.agent.slug.clone();
    if !slug.is_empty() {
        return slug;
    }
    let id = agent_id(agent);
    if id.is_empty() {
        "(unnamed agent)".to_owned()
    } else {
        short_protocol_id(&id)
    }
}

pub(super) use garth::agent_scope::{
    requested_scope_matches_content_preset, requested_scope_matches_service_preset,
};

pub(super) fn upsert_agent_view(rows: &mut Vec<AgentView>, view: AgentView) {
    let id = agent_id(&view);
    if id.is_empty() {
        return;
    }
    if let Some(existing) = rows.iter_mut().find(|row| agent_id(row) == id) {
        *existing = view;
    } else {
        rows.push(view);
    }
}

/// Install the committed Agent's authoritative details before selecting it.
/// Selecting an id absent from the directory lets the panel's selection effect
/// fall back to the previous Agent while the directory refresh is in flight.
pub(super) fn apply_provisioned_agent_view(
    rows: &mut Vec<AgentView>,
    view: AgentView,
    outcome: &arkret_sdk::AgentProvisionComplete,
    controller_principal_id: &arkret_sdk::DidCoreId,
    controller_station_id: &arkret_sdk::DidCoreId,
) -> Result<String, &'static str> {
    let key_state = view
        .key_state
        .as_ref()
        .ok_or("created Agent details omitted the PCR key state")?;
    if view.agent.agent_id != outcome.agent_id
        || !selected_agent_binding_matches(
            outcome.agent_id.as_str(),
            controller_principal_id,
            key_state,
        )
        || key_state.controller_account_id.station_id != *controller_station_id
        || key_state.principal_control_realm_id != outcome.principal_control_realm_id
    {
        return Err("created Agent details do not match the committed controller and PCR binding");
    }
    // Install the fresh Station view in case authorization changed after provision.
    let selected_id = agent_id(&view);
    upsert_agent_view(rows, view);
    Ok(selected_id)
}

pub(super) use garth::agent_runtime::replace_agent_directory;

pub(super) fn update_agent_status(rows: &mut [AgentView], id: &str, status: AgentLifecycleState) {
    for row in rows.iter_mut() {
        if agent_id(row) == id {
            row.agent.lifecycle = status;
        }
    }
}

pub(super) const AGENT_LIST_FILTERS: [(&str, &str); 3] = [
    ("all", "agents.filter.all"),
    ("active", "realm_admin.roster.agent_active"),
    ("paused", "realm_admin.roster.agent_paused"),
];

pub(super) fn normalize_agent_filter(filter: &str) -> &'static str {
    match filter.trim().to_ascii_lowercase().as_str() {
        "active" => "active",
        "paused" => "paused",
        "deactivated" => "deactivated",
        _ => "all",
    }
}

pub(super) fn agent_matches_filter(status: &str, filter: &str) -> bool {
    match filter {
        "active" => status == "active",
        "paused" => status == "paused",
        "deactivated" => status == "deactivated",
        _ => status != "deactivated",
    }
}

pub(super) fn agent_visible(agent: &AgentView, filter: &str, search: &str) -> bool {
    agent_matches_filter(agent_lifecycle_wire(agent.agent.lifecycle), filter)
        && (search.is_empty()
            || agent_slug_label(agent).to_lowercase().contains(search)
            || agent
                .agent
                .agent_id
                .as_str()
                .to_lowercase()
                .contains(search))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AgentEmptyState {
    Loading,
    Failed,
    SignIn,
    Filtered,
    FirstUse,
}

pub(super) fn agent_empty_state(
    rows: &[AgentView],
    filter: &str,
    search: &str,
    phase: AgentListPhase,
) -> Option<AgentEmptyState> {
    if rows
        .iter()
        .any(|agent| agent_visible(agent, filter, search))
    {
        return None;
    }
    Some(match phase {
        AgentListPhase::Loading => AgentEmptyState::Loading,
        AgentListPhase::Failed => AgentEmptyState::Failed,
        AgentListPhase::SignInRequired => AgentEmptyState::SignIn,
        AgentListPhase::Ready if filter != "all" || !search.is_empty() => AgentEmptyState::Filtered,
        AgentListPhase::Ready => AgentEmptyState::FirstUse,
    })
}

/// Everything the panel reads off the Agent directory and the selected row.
#[derive(Clone)]
pub(super) struct AgentAdminView {
    pub(super) selected_grants: Vec<arkret_sdk::AgentGrantView>,
    pub(super) selected_title: String,
    /// The controller lifecycle intent (key-management.md §3.6.1). Pause,
    /// resume and the list filter key off this axis.
    pub(super) selected_status: String,
    /// The derived runtime readiness — the other axis.
    pub(super) selected_runtime_state: String,
    pub(super) selected_key_state_owned: Option<KeyState>,
    pub(super) deactivate_status: AgentLifecycleState,
    pub(super) selected_has_pcr_binding: bool,
    pub(super) selected_created_at: String,
    pub(super) selected_updated_at: String,
    pub(super) selected_content_capabilities: Vec<(AgentGrantPreset, bool)>,
    pub(super) selected_service_capabilities: Vec<(AgentServiceScopePreset, bool)>,
}

impl AgentAdminView {
    /// Compare the rendered detail, including the time-dependent permission
    /// ceiling. Directory presence timestamps do not belong to this form.
    pub(super) fn same_detail(&self, other: &Self) -> bool {
        // The SDK wire records lack PartialEq. Compare the complete evidence
        // rather than relying on a key id or a summary of the current grants.
        let evidence = |view: &Self| {
            serde_json::to_value((&view.selected_key_state_owned, &view.selected_grants))
        };
        self.selected_title == other.selected_title
            && self.selected_status == other.selected_status
            && self.selected_runtime_state == other.selected_runtime_state
            && self.deactivate_status == other.deactivate_status
            && self.selected_has_pcr_binding == other.selected_has_pcr_binding
            && self.selected_created_at == other.selected_created_at
            && self.selected_updated_at == other.selected_updated_at
            && self.selected_content_capabilities == other.selected_content_capabilities
            && self.selected_service_capabilities == other.selected_service_capabilities
            && matches!((evidence(self), evidence(other)), (Ok(left), Ok(right)) if left == right)
    }
}

pub(super) fn build_agent_admin_view(
    rows: &[AgentView],
    selected_id: &str,
    filter: &str,
    now_rfc3339: &str,
) -> AgentAdminView {
    let selected_agent = rows
        .iter()
        .find(|agent| {
            agent_id(agent) == selected_id
                && agent_matches_filter(agent_lifecycle_wire(agent.agent.lifecycle), filter)
        })
        .cloned();
    let selected_title = selected_agent
        .as_ref()
        .map(agent_slug_label)
        .unwrap_or_else(|| "No agent selected".to_owned());
    let selected_status = selected_agent
        .as_ref()
        .map(|agent| agent_lifecycle_wire(agent.agent.lifecycle).to_owned())
        .unwrap_or_default();
    let selected_key_state = selected_agent
        .as_ref()
        .and_then(|agent| agent.key_state.as_ref());
    // Prefer current active authorizations to the directory summary.
    let selected_runtime_state = selected_agent
        .as_ref()
        .map(|agent| {
            agent_runtime_state_wire(crate::views::agents::model::agent_projection_runtime_state(
                &agent.agent,
            ))
            .to_owned()
        })
        .unwrap_or_default();
    let deactivate_status = selected_agent
        .as_ref()
        .map(|agent| agent.agent.lifecycle)
        .unwrap_or_default();
    let selected_has_pcr_binding = selected_key_state.is_some();
    let selected_created_at = selected_agent
        .as_ref()
        .and_then(|agent| agent.agent.created_at.as_ref())
        .map(|value| value.format_rfc3339(false))
        .unwrap_or_default();
    let selected_updated_at = selected_agent
        .as_ref()
        .and_then(|agent| agent.agent.updated_at.as_ref())
        .map(|value| value.format_rfc3339(false))
        .unwrap_or_default();
    let authorized_scope = selected_key_state.and_then(|state| {
        let now = now_rfc3339.parse().ok()?;
        garth::agent_runtime::runtime_scope(state, now)
            .ok()
            .flatten()
    });
    let selected_scope = authorized_scope.as_ref();
    let selected_content_capabilities = AgentGrantPreset::ALL
        .into_iter()
        .map(|preset| {
            (
                preset,
                requested_scope_matches_content_preset(selected_scope, preset),
            )
        })
        .collect();
    let selected_service_capabilities = AgentServiceScopePreset::ALL
        .into_iter()
        .map(|preset| {
            (
                preset,
                requested_scope_matches_service_preset(selected_scope, preset),
            )
        })
        .collect();

    AgentAdminView {
        selected_grants: selected_agent
            .as_ref()
            .map(|agent| agent.grants.clone().into_value())
            .unwrap_or_default(),
        selected_title,
        selected_status,
        selected_runtime_state,
        selected_key_state_owned: selected_key_state.cloned(),
        deactivate_status,
        selected_has_pcr_binding,
        selected_created_at,
        selected_updated_at,
        selected_content_capabilities,
        selected_service_capabilities,
    }
}

#[cfg(test)]
mod tests;
