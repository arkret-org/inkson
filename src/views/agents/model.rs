//! Agent data types, presets, and lifecycle helpers.
//!
//! These items carry no RSX; they are the unit-testable core behind the
//! Agent administration surfaces.

use arkret_models_collaboration::agent_operations::{
    AgentLifecycleState, AgentProjection, AgentReadinessBlocker, AgentReadinessState,
    AgentRuntimeState, AgentView,
};
use arkret_sdk::KeyState;
pub use garth::agent_scope::{
    AgentGrantPreset, AgentServiceScopePreset, content_actions_for_presets,
    requested_scope_for_presets, service_actions_for_presets,
};
use serde_json::Value;

// ─────────────────────────────────────────────────────────────────────
// Actor Profile `actor_kind` is non-authoritative display metadata.
// Device and Ghost are not actor kinds; Applet automation is Bot.
// ─────────────────────────────────────────────────────────────────────

/// Returns a short, user-facing label for an envelope-level
/// `actor_kind`. Returns `None` when the value is missing or not one
/// of the canonical variants (the reducer is the only writer; an
/// unrecognized value means the envelope is from a future reducer
/// version and the UI should fall back to a neutral "actor" label).
pub fn actor_kind_label(actor_kind: Option<&str>) -> Option<&'static str> {
    match actor_kind? {
        "user" => Some("User"),
        "organization" => Some("Organization"),
        "team" => Some("Team"),
        "bot" => Some("Bot"),
        "service" => Some("Service"),
        "agent" => Some("Agent"),
        "integration" => Some("Integration"),
        _ => None,
    }
}

/// Maps an Actor Profile `actor_kind` to the badge CSS class.
pub fn actor_kind_badge_class(actor_kind: Option<&str>) -> &'static str {
    match actor_kind {
        Some("user") => "badge",
        Some("organization") | Some("team") => "badge blue",
        Some("bot") | Some("integration") => "badge amber",
        Some("service") => "badge blue",
        Some("agent") => "badge green",
        _ => "badge",
    }
}

pub(super) trait PresetLabel {
    fn label(self) -> &'static str;
    fn help(self) -> &'static str;
}

impl PresetLabel for AgentGrantPreset {
    fn label(self) -> &'static str {
        match self {
            Self::Read => "Read",
            Self::Draft => "Draft",
            Self::ReplyAsAgent => "Reply as agent",
            Self::ActOnBehalf => "Act on my behalf",
            Self::Organizer => "Organizer",
        }
    }

    fn help(self) -> &'static str {
        match self {
            Self::Read => "Read payloads allowed by the Realm-scoped content grant.",
            Self::Draft => {
                "Discuss proposals in the private Sidecar and request approval for a pre-signed action."
            }
            Self::ReplyAsAgent => "Post and react as the agent itself, accountable to you.",
            Self::ActOnBehalf => {
                "Post as you (you stay the actor, the agent is recorded as executor). High risk; each action needs your approval."
            }
            Self::Organizer => "Create and update Strands and relations, plus limited posting.",
        }
    }
}

impl PresetLabel for AgentServiceScopePreset {
    fn label(self) -> &'static str {
        match self {
            Self::SubscribeEvents => "Subscribe events",
            Self::ScanCatchUp => "Scan catch-up",
            Self::SubmitEvents => "Submit events",
            Self::SecureMessaging => "Secure messaging",
            Self::ResolveResources => "Resolve resources",
        }
    }

    fn help(self) -> &'static str {
        match self {
            Self::SubscribeEvents => {
                "Discover the Realms this Agent has joined and subscribe to authorized events."
            }
            Self::ScanCatchUp => "Query missed events after the runtime reconnects.",
            Self::SubmitEvents => {
                "Submit approved durable Events for governing Station acceptance."
            }
            Self::SecureMessaging => {
                "Read authorized conversation metadata and original encryption declarations, publish and consume MLS key packages, verify encrypted conversation membership, receive encrypted messages, and send encrypted live presence. Read the agent's backup series and authorized replacement recovery materials, and publish its signed encrypted Sidecar recovery data."
            }
            Self::ResolveResources => "Fetch event resources referenced by allowed payloads.",
        }
    }
}

/// R3 spec sync (b47ff6ec) — UI label for an agent FSM state.
///
/// `ak.agent.{pause,resume,deactivate}` uses sequenced domain transitions (terminal:
/// `deactivated`). The badge text mirrors the wire vocabulary; unknown
/// values fall through so future state additions are still legible.
pub fn agent_state_label(state: &str) -> &str {
    match state {
        "pending" | "pending_runtime_key" => "Awaiting runtime",
        "ready" => "Ready",

        "active" => "Active",

        "paused" => "Paused",
        "deactivated" => "Deactivated",
        other => other,
    }
}

/// R3 — badge CSS class for an agent FSM state. Mirrors the chip
/// palette already used for actor_kind: active = green, paused = amber,
/// deactivated = red.
pub fn agent_state_badge_class(state: &str) -> &'static str {
    match state {
        "pending" | "pending_runtime_key" => "badge amber",
        "ready" => "badge green",

        "active" => "badge green",

        "paused" => "badge amber",
        "deactivated" => "badge red",
        _ => "badge",
    }
}

/// R3 — whether the agent admin list should hide this row by default.
/// `deactivated` is terminal and hidden from ordinary UI filters. A direct
/// `?filter=deactivated` audit deep link can still reveal those records.
pub fn agent_state_is_terminal(state: &str) -> bool {
    state == "deactivated"
}

/// State machine for the action_approve dialog. The dialog gates the
/// controller's review of an incoming `ak.agent.action_request`
/// notification (digest + expiry + single-use nonce status) before a
/// `ak.agent.action_approve` event is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionApproveDialogState {
    /// No request to review.
    Idle,
    /// Dialog open; controller is reviewing payload + nonce + expiry.
    Reviewing,
    /// Controller confirmed; an approve event is being submitted.
    Submitting,
    /// Approve event landed; dialog can close.
    Submitted,
    /// Controller explicitly rejected (or a `ak.agent.action_reject`
    /// is being submitted).
    Rejected,
    /// The single-use nonce was already consumed by another approve.
    NonceExhausted,
    /// The governance Station refused the confirmation because its covering
    /// StreamCommit would commit after `expires_at`. Only a new request with a
    /// new window can be confirmed.
    Expired,
}

impl ActionApproveDialogState {
    pub fn as_data_state(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Reviewing => "reviewing",
            Self::Submitting => "submitting",
            Self::Submitted => "submitted",
            Self::Rejected => "rejected",
            Self::NonceExhausted => "nonce_exhausted",
            Self::Expired => "expired",
        }
    }
}

/// Single-use nonce status. The reducer is the source of truth — the
/// UI displays a hint here so the controller can see whether their
/// approval would race a duplicate submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionRequestNonceStatus {
    /// Unused — safe to approve.
    Fresh,
    /// Already consumed by a previous approve / reject.
    Consumed,
    /// Server has not projected the nonce yet (UI should treat as
    /// `fresh` for display but flag it to the controller).
    Unknown,
}

impl ActionRequestNonceStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Consumed => "consumed",
            Self::Unknown => "unknown",
        }
    }

    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Fresh => "badge green",
            Self::Consumed => "badge red",
            Self::Unknown => "badge",
        }
    }
}

pub(crate) fn agent_view_from_directory_row(row: AgentProjection) -> Option<AgentView> {
    if row.agent_id.as_str().trim().is_empty() {
        return None;
    }
    Some(AgentView {
        agent: row,
        grants: Vec::new().into(),
        key_state: None,
    })
}

pub(crate) fn agent_projection_runtime_state(row: &AgentProjection) -> AgentRuntimeState {
    if row.readiness.state == AgentReadinessState::Ready {
        return AgentRuntimeState::Ready;
    }
    let key_missing = row
        .readiness
        .blockers
        .contains(&AgentReadinessBlocker::RuntimeKeyMissing);
    AgentRuntimeState::derive(!key_missing)
}

pub(crate) fn key_state_runtime_state(key_state: &KeyState) -> AgentRuntimeState {
    let has_active_authorization = !key_state.active_authorizations.is_empty();
    AgentRuntimeState::derive(has_active_authorization)
}

/// Wire string for the lifecycle intent axis (`status`, schema `agent_status`).
pub(crate) fn agent_lifecycle_wire(status: AgentLifecycleState) -> &'static str {
    status.as_wire_str()
}

/// Wire string for the derived runtime readiness axis (`runtime_state`, schema
/// `agent_runtime_state`).
pub(crate) fn agent_runtime_state_wire(runtime_state: AgentRuntimeState) -> &'static str {
    runtime_state.as_wire_str()
}

/// Build the controller-owned agent identity index used by compact member
/// surfaces and mention pickers. Deactivated identities are not
/// candidates; the Realm roster remains responsible for deciding which of
/// these account-global agents is actually a member of the current Realm.
pub(crate) fn mentionable_owned_agent_slugs(
    agents: impl IntoIterator<Item = AgentProjection>,
) -> std::collections::BTreeMap<String, String> {
    agents
        .into_iter()
        .filter(|agent| agent.lifecycle != AgentLifecycleState::Deactivated)
        .filter_map(|agent| {
            let agent_id = agent.agent_id.as_str().trim();
            let slug = agent.slug.trim();
            if agent_id.is_empty()
                || slug.is_empty()
                || arkret_models_identity::validate_agent_slug(slug).is_err()
            {
                return None;
            }
            Some((agent_id.to_owned(), slug.to_owned()))
        })
        .collect()
}

fn non_empty_field(payload: &Value, field: &str) -> Option<String> {
    payload
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

/// Read the exact pre-signed Event supplied for controller approval. Draft
/// content or a payload digest cannot stand in for a signed publication.
pub fn approval_publication(request: &Value) -> anyhow::Result<arkret_sdk::Event> {
    let publication: arkret_sdk::Event =
        serde_json::from_value(request.get("publication_event").cloned().ok_or_else(|| {
            anyhow::anyhow!("approval requires the complete pre-signed publication Event")
        })?)?;
    // An Agent confirmation binds the complete pre-signed Event, but does
    // not grant its authorization. The governing Station still runs that
    // Event's own schema, grant and governance admission after approval.
    arkret_event_draft::validate_event_for_submit(&publication)?;
    let digest_suite = publication.event_id.digest_suite_code().digest_suite();
    publication.verify_event_id_matches_content_with_digest_suite(digest_suite)?;
    publication.validate_proof_bindings_with_digest_suite(digest_suite)?;
    anyhow::ensure!(
        request.get("agent_id").and_then(Value::as_str)
            == publication
                .actor_id
                .signing_principal_id()
                .map(|id| id.as_str()),
        "approval publication does not belong to the requested Agent"
    );
    Ok(publication)
}

/// Build a `ak.agent.action_approve` payload for a controller-owned
/// draft or action request using the current schema fields.
///
/// The payload carries no confirmation time: the envelope `created_at` is the
/// display-only confirmation time, and the governance Station alone judges
/// `expires_at` against the covering StreamCommit `committed_at`.
pub fn build_action_approve_payload(
    request: &Value,
    expires_at: &str,
) -> anyhow::Result<arkret_sdk::AgentActionApprovePayload> {
    let publication = approval_publication(request)?;
    let agent_id = request
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let proposed_action = request
        .get("proposed_action")
        .and_then(Value::as_str)
        .unwrap_or("");
    let target = request
        .get("target")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("agent action approval requires target"))?;
    Ok(arkret_sdk::AgentActionApprovePayload {
        approval_id: format!("ak:agent_approval:{}", crate::operation::uuid_v7()),
        request_id: non_empty_field(request, "request_id"),
        agent_id: arkret_sdk::DidCoreId::new(agent_id.to_owned())?,
        proposed_action: proposed_action.to_owned(),
        target: serde_json::from_value(target)?,
        approved_event_id: publication.event_id,
        approval_nonce: crate::operation::uuid_v7(),
        expires_at: expires_at.parse::<arkret_canonical::Timestamp>()?,
    })
}

/// Build a `ak.agent.action_reject` payload for one action request. A
/// private draft is local correlation only. A human-entered reason is
/// included when present.
pub fn build_action_reject_payload(
    request: &Value,
    rejected_at: &str,
    reason: Option<&str>,
) -> anyhow::Result<arkret_sdk::AgentActionRejectPayload> {
    let request_id = non_empty_field(request, "request_id")
        .ok_or_else(|| anyhow::anyhow!("only an action request can be rejected"))?;
    Ok(arkret_sdk::AgentActionRejectPayload {
        rejection_id: format!("ak:agent_rejection:{}", crate::operation::uuid_v7()),
        request_id,
        agent_id: arkret_sdk::DidCoreId::new(
            request
                .get("agent_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        )?,
        reason: reason
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(arkret_sdk::AuditReasonText::new)
            .transpose()
            .map_err(anyhow::Error::msg)?,
        rejected_at: rejected_at.parse::<arkret_canonical::Timestamp>()?,
    })
}
