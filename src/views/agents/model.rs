//! Agent data types, presets, and lifecycle helpers.
//!
//! These items carry no RSX; they are the unit-testable core behind the
//! Agent administration surfaces.

use arkret_models_collaboration::agent_operations::{
    AgentLifecycleState, AgentProjection, AgentReadinessBlocker, AgentReadinessState,
    AgentRuntimeState, AgentView,
};
use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyScope, AgentKeyScopeResource, AgentKeyScopeResourceKind,
};
use arkret_sdk::{
    CapabilityActionId, GrantConstraint, GrantConstraintEffect, GrantConstraintKind,
    GrantConstraintSubkind, KeyState, ServiceOperationId,
};
use serde_json::{Value, json};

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

// ─────────────────────────────────────────────────────────────────────
// §4.7 — additive content grant presets. The five presets are
// UI/SDK affordances only; the canonical content authorization is the
// expanded `ak.capability.grant` object for each preset (actions +
// resource selector + registered constraints + TTL). Runtime endpoint
// access is selected separately through `AgentServiceScopePreset`; both
// selections enter `requested_scope`, while effective content access still
// requires the materialized grant, Realm membership, and participation.
// ─────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentGrantPreset {
    /// `read` preset — agent subscribes/reads selected objects.
    Read,
    /// `draft` preset — agent proposes controller-private drafts.
    Draft,
    /// `reply_as_agent` — agent posts as itself.
    ReplyAsAgent,
    /// `acting_on_behalf_allowed` — controller is actor_id, agent is executed_by.
    /// High risk: the expanded grant carries a controller-approval
    /// constraint per §4.10.
    ActOnBehalf,
    /// `organizer` — agent creates/updates Strands and relations.
    Organizer,
}

impl AgentGrantPreset {
    pub const ALL: [AgentGrantPreset; 5] = [
        Self::Read,
        Self::Draft,
        Self::ReplyAsAgent,
        Self::ActOnBehalf,
        Self::Organizer,
    ];

    /// The §4.7 preset name. Used only for UI labels and as a
    /// `data-preset` attribute; never written to the canonical wire.
    pub fn preset_name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Draft => "draft",
            Self::ReplyAsAgent => "reply_as_agent",
            Self::ActOnBehalf => "acting_on_behalf_allowed",
            Self::Organizer => "organizer",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "Read",
            Self::Draft => "Draft",
            Self::ReplyAsAgent => "Reply as agent",
            Self::ActOnBehalf => "Act on my behalf",
            Self::Organizer => "Organizer",
        }
    }

    pub fn help(self) -> &'static str {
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

    /// Registered capability actions for this preset (agent spec §4.7 /
    /// §4.9). Only actions present in `capability-action-registry.json`
    /// are emitted so coland never fail-closes on an unknown action.
    pub fn actions(self) -> &'static [&'static str] {
        match self {
            Self::Read => &[CapabilityActionId::EVENT_READ],
            Self::Draft => &[CapabilityActionId::AGENT_ACTION_REQUEST],
            Self::ReplyAsAgent => &[
                CapabilityActionId::MESSAGE_CREATE,
                CapabilityActionId::REACTION_ADD,
            ],
            Self::ActOnBehalf => &[CapabilityActionId::MESSAGE_CREATE],
            Self::Organizer => &[
                CapabilityActionId::STRAND_CREATE,
                CapabilityActionId::STRAND_UPDATE,
                CapabilityActionId::RELATION_CREATE,
                CapabilityActionId::MESSAGE_CREATE,
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentServiceScopePreset {
    SubscribeEvents,
    ScanCatchUp,
    SubmitEvents,
    SecureMessaging,
    ResolveResources,
}

impl AgentServiceScopePreset {
    pub const ALL: [AgentServiceScopePreset; 5] = [
        Self::SubscribeEvents,
        Self::ScanCatchUp,
        Self::SubmitEvents,
        Self::SecureMessaging,
        Self::ResolveResources,
    ];

    pub const DEFAULTS: [AgentServiceScopePreset; 4] = [
        Self::SubscribeEvents,
        Self::ScanCatchUp,
        Self::SubmitEvents,
        Self::SecureMessaging,
    ];

    pub fn preset_name(self) -> &'static str {
        match self {
            Self::SubscribeEvents => "subscribe_events",
            Self::ScanCatchUp => "scan_catch_up",
            Self::SubmitEvents => "submit_events",
            Self::SecureMessaging => "secure_messaging",
            Self::ResolveResources => "resolve_resources",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SubscribeEvents => "Subscribe events",
            Self::ScanCatchUp => "Scan catch-up",
            Self::SubmitEvents => "Submit events",
            Self::SecureMessaging => "Secure messaging",
            Self::ResolveResources => "Resolve resources",
        }
    }

    pub fn help(self) -> &'static str {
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

    pub fn actions(self) -> &'static [&'static str] {
        match self {
            // Each preset declares only the operation it directly authors.
            // The canonical registry selects capabilities from this draft and
            // `service_actions_for_presets` completes the atomic runtime floor.
            Self::SubscribeEvents => &[
                ServiceOperationId::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1,
                ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
                ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
            ],
            Self::ScanCatchUp => &[
                ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
                ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
            ],
            Self::SubmitEvents => &[ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1],
            Self::SecureMessaging => &[
                ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
                ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_READ_CLAIM_V1,
                ServiceOperationId::SELF_KEYS_BACKUPS_READ_LIST_V1,
                ServiceOperationId::SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1,
                ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
                ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
                ServiceOperationId::SELF_MLS_READ_GROUP_STATE_MATERIAL_V1,
                ServiceOperationId::SELF_MLS_READ_ROSTER_AUTHORITY_V1,
                ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_READ_MANIFEST_HEAD_V1,
                ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
                ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
                ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1,
            ],
            Self::ResolveResources => &[ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1],
        }
    }
}

pub fn is_pairing_request_expired(expires_at: &str, now: &str) -> bool {
    let Ok(expires_at) =
        chrono::DateTime::parse_from_rfc3339(expires_at).map(|dt| dt.with_timezone(&chrono::Utc))
    else {
        return false;
    };
    let Ok(now) =
        chrono::DateTime::parse_from_rfc3339(now).map(|dt| dt.with_timezone(&chrono::Utc))
    else {
        return false;
    };
    now > expires_at
}

fn push_unique_action(actions: &mut Vec<String>, action: &str) {
    if !actions.iter().any(|existing| existing == action) {
        actions.push(action.to_owned());
    }
}

pub fn content_actions_for_presets(presets: &[AgentGrantPreset]) -> Vec<String> {
    let mut actions = Vec::new();
    for preset in presets {
        for action in preset.actions() {
            push_unique_action(&mut actions, action);
        }
    }
    actions
}

pub fn service_actions_for_presets(
    presets: &[AgentServiceScopePreset],
) -> Result<Vec<String>, arkret_schema::agent_runtime_scope::AgentRuntimeScopeError> {
    let mut actions = Vec::new();
    for preset in presets {
        for action in preset.actions() {
            push_unique_action(&mut actions, action);
        }
    }
    let mut completed = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(actions)?;
    if completed.iter().any(|operation| {
        operation == arkret_sdk::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1
    }) {
        push_unique_action(
            &mut completed,
            arkret_sdk::ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
        );
    }
    Ok(completed)
}

/// Build the `requested_scope` (`AgentKeyScope`, the spec object
/// `{actions, resources, constraints}`) for the provision call from the
/// selected content presets and runtime service surface. This scope is the
/// Agent's immutable birth commitment. Each later controller-authorized key
/// has its own ceiling; grants and sessions remain bounded by that key.
/// Service actions carry operation selectors; content resources come from grants.
pub fn requested_scope_for_presets(
    content_presets: &[AgentGrantPreset],
    service_presets: &[AgentServiceScopePreset],
) -> Option<AgentKeyScope> {
    let mut content_actions = content_actions_for_presets(content_presets);
    // Snapshot/current bootstrap needs its own content action in the new
    // initial key floor. Service operation selectors never imply this action.
    if service_presets.contains(&AgentServiceScopePreset::SecureMessaging) {
        push_unique_action(&mut content_actions, CapabilityActionId::OBJECT_READ);
    }
    let service_actions = match service_actions_for_presets(service_presets) {
        Ok(actions) => actions,
        Err(error) => {
            tracing::error!(%error, "embedded Agent runtime scope registry is invalid");
            return None;
        }
    };
    if service_actions.is_empty() {
        return None;
    }
    let mut actions: Vec<String> = Vec::new();
    for action in &content_actions {
        push_unique_action(&mut actions, action);
    }
    for action in &service_actions {
        push_unique_action(&mut actions, action);
    }
    if actions.is_empty() {
        return None;
    }

    let resources = service_actions
        .into_iter()
        .map(|action| AgentKeyScopeResource {
            kind: AgentKeyScopeResourceKind::Operation,
            realm_id: None,
            resource_ref: None,
            schema_ref: None,
            operation: Some(action),
            service_id: None,
        })
        .collect();
    let constraints = if content_presets.contains(&AgentGrantPreset::ActOnBehalf) {
        let mut constraint = GrantConstraint::new(
            GrantConstraintKind::ClaimBased,
            GrantConstraintEffect::RequireReview,
        );
        constraint.constraint_subkind = Some(GrantConstraintSubkind::Accountability);
        constraint.applies_to_actions = vec![CapabilityActionId::MESSAGE_CREATE.to_owned()];
        constraint.controller_approval_required = Some(true);
        vec![constraint]
    } else {
        Vec::new()
    };
    Some(AgentKeyScope {
        actions,
        resources,
        constraints,
    })
}

/// Builds a standard HTTPS Universal/App Link whose host is the
/// deployment's `arkret_base_url` (a custom URI scheme is forbidden).
/// The fragment carries only a short handoff token; runtimes resolve it through
/// `POST /_arkret/open/agent-pairing/resolve` to obtain the bootstrap and its
/// Station-supplied runtime identity.
pub fn build_agent_pairing_deep_link(base_url: &str, pairing_token: &str) -> String {
    let base = base_url.trim_end_matches('/');
    format!("{base}/_arkret/open/agent-pairing/resolve#token={pairing_token}")
}

pub fn build_agent_pairing_handoff_token(pairing_request_id: &str, pairing_code: &str) -> String {
    arkret_sdk::base64url_encode(
        serde_json::to_vec(&json!({
            "r": pairing_request_id,
            "c": pairing_code,
        }))
        .unwrap_or_default(),
    )
}

pub fn render_agent_pairing_qr_svg(deep_link: &str) -> String {
    if deep_link.trim().is_empty() {
        return String::new();
    }
    match qrcode::QrCode::with_error_correction_level(deep_link.as_bytes(), qrcode::EcLevel::M) {
        Ok(code) => code
            .render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(192, 192)
            .quiet_zone(true)
            .build(),
        Err(_) => String::new(),
    }
}

/// Expand one preset into a canonical `ak.capability.grant` Event payload.
/// The agent principal id is the
/// grant `subject`; `realm_id` scopes it; `expires_at` (RFC3339 Z)
/// bounds the TTL. This is a separate Realm-scoped grant and is never
/// materialized by provisioning.
///
/// `acting_on_behalf_allowed` additionally attaches a `claim_based` /
/// `accountability` constraint (`controller_approval_required=true`) per
/// §4.10 so the high-risk executor path cannot run without controller
/// approval.
/// R3 spec sync (b47ff6ec) — UI label for an agent FSM state.
///
/// `ak.agent.{pause,resume,deactivate}` uses sequenced domain transitions (terminal:
/// `deactivated`). The badge text mirrors the wire vocabulary; unknown
/// values fall through so future state additions are still legible.
pub fn agent_state_label(state: &str) -> &str {
    match state {
        "pending" | "pending_runtime_key" => "Awaiting runtime",
        "ready" => "Ready",
        "replacing" => "Awaiting replacement runtime",
        "active" => "Active",
        "pairing_expired" => "Pairing expired",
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
        "replacing" => "badge amber",
        "active" => "badge green",
        "pairing_expired" => "badge red",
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
    /// RealmCommit would commit after `expires_at`. Only a new request with a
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
        grants: Vec::new(),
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
    let pairing_open = row
        .readiness
        .blockers
        .contains(&AgentReadinessBlocker::PairingOpen);
    AgentRuntimeState::derive(!key_missing, pairing_open)
}

pub(crate) fn key_state_runtime_state(key_state: &KeyState) -> AgentRuntimeState {
    let has_active_authorization = !key_state.active_authorizations.is_empty();
    AgentRuntimeState::derive(has_active_authorization, false)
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
/// surfaces and mention pickers. Terminal and unusable pairing rows are not
/// candidates; the Realm roster remains responsible for deciding which of
/// these account-global agents is actually a member of the current Realm.
pub(crate) fn mentionable_owned_agent_slugs(
    agents: impl IntoIterator<Item = AgentProjection>,
) -> std::collections::BTreeMap<String, String> {
    agents
        .into_iter()
        .filter(|agent| {
            // Terminal lifecycle intent (deactivated) or a never-keyed agent
            // whose bootstrap window lapsed (runtime_state pairing_expired) is
            // not a mention candidate (key-management.md §3.6.1).
            agent.lifecycle != AgentLifecycleState::Deactivated
                && agent_projection_runtime_state(agent) != AgentRuntimeState::PairingExpired
        })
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
    arkret_schema::validate_event_for_submit(&publication)?;
    let digest_suite = publication.event_id.digest_suite_code().digest_suite();
    publication.verify_event_id_matches_content_with_digest_suite(digest_suite)?;
    publication.validate_proof_bindings_with_digest_suite(digest_suite)?;
    anyhow::ensure!(
        request.get("agent_id").and_then(Value::as_str)
            == Some(publication.actor_id.signing_principal_id().as_str()),
        "approval publication does not belong to the requested Agent"
    );
    Ok(publication)
}

/// Build a `ak.agent.action_approve` payload for a controller-owned
/// draft or action request using the current schema fields.
///
/// The payload carries no confirmation time: the envelope `created_at` is the
/// display-only confirmation time, and the governance Station alone judges
/// `expires_at` against the covering RealmCommit `committed_at`.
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
        expires_at: chrono::DateTime::parse_from_rfc3339(expires_at)?.with_timezone(&chrono::Utc),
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
        rejected_at: chrono::DateTime::parse_from_rfc3339(rejected_at)?.with_timezone(&chrono::Utc),
    })
}
