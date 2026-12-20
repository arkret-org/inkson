use std::collections::BTreeMap;

use arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry;
use arkret_sdk::contact_operations::ContactScope;
pub use arkret_sdk::{
    ContactAgentProjection, ContactPage, ContactState, ContactView, DirectConversationSummary,
    DirectConversationSummaryState, InteropSurfaceEntry, ServiceDescribe, VerifiedProfileEntry,
};
use arkret_wire::ProfileId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// App-local current-account projection derived from the spec
/// `ak.self.account.read.viewer.v1` response. `handle` is populated only from a
/// signed `primary_handle_claim.handle`; an empty string means the server did
/// not include handle evidence in the viewer response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CurrentAccount {
    /// Stable principal core id returned by `ak.self.account.read.viewer.v1`.
    ///
    /// This is deliberately typed as a core id: the account viewer does not
    /// return resolution material and callers must not persist this value as a
    /// DID or bind an Event signer to it.
    pub principal_id: arkret_sdk::DidCoreId,
    #[serde(default)]
    pub handle: String,
    pub display_name: Option<String>,
    #[serde(default)]
    pub created_at: String,
}

/// A6.1 — app-local global search projection. The shape is used by the
/// local decrypted client-index path; the Arkret HTTP catalog intentionally
/// has no spec-defined global plaintext search endpoint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IndexSearchView {
    pub query: String,
    #[serde(default)]
    pub results: Vec<Value>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

pub fn contact_state_wire(state: arkret_sdk::ContactState) -> &'static str {
    match state {
        arkret_sdk::ContactState::PendingOutgoing => "pending_outgoing",
        arkret_sdk::ContactState::PendingIncoming => "pending_incoming",
        arkret_sdk::ContactState::Accepted => "accepted",
        arkret_sdk::ContactState::Rejected => "rejected",
        arkret_sdk::ContactState::Tombstoned => "tombstoned",
        arkret_sdk::ContactState::Expired => "expired",
    }
}

pub fn direct_conversation_binding_state_wire(
    state: arkret_sdk::DirectConversationSummaryState,
) -> &'static str {
    match state {
        arkret_sdk::DirectConversationSummaryState::Found => "found",
        arkret_sdk::DirectConversationSummaryState::Suspended => "suspended",
    }
}

pub fn actor_presentation_id(actor: &arkret_sdk::ActorId) -> String {
    actor
        .signing_principal_id()
        .map(ToString::to_string)
        .unwrap_or_else(|| actor.to_string())
}

pub fn contact_peer_id(contact: &ContactView) -> String {
    actor_presentation_id(&contact.peer.contact_actor_id())
}

/// The peer's exact account, for surfaces that address a Contact as a
/// Directory subject. `None` for a `service` actor, which has no account
/// subject at all. Both components stay together: the same principal at
/// another Station is a different subject.
pub fn contact_peer_account_id(contact: &ContactView) -> Option<arkret_sdk::AccountId> {
    match contact.peer.contact_actor_id() {
        arkret_sdk::ActorId::Account { account_id } => Some(account_id),
        _ => None,
    }
}

pub fn contact_scope_wire(scope: ContactScope) -> &'static str {
    match scope {
        ContactScope::Invite => "invite",
        ContactScope::DirectMessage => "direct_message",
        ContactScope::VoiceCall => "voice_call",
        ContactScope::VideoCall => "video_call",
        ContactScope::Presence => "presence",
    }
}

pub fn contact_grants_me_invite(contact: &ContactView) -> bool {
    contact
        .granted_by_peer_scopes
        .contains(&ContactScope::Invite)
        || contact.bidirectional_scopes.contains(&ContactScope::Invite)
}

/// U4 - actor `invite_receive_policy` ("who can invite me").
///
/// This used to be a bespoke local mirror with all-`String`
/// enum fields and **no** `schema`/`subject_id` — which made the SET body
/// fail closed against the real coland handler (it deserialises
/// `arkret_sdk::InviteReceivePolicy`, `deny_unknown_fields`, with both
/// fields required and account authority equality enforced) and dropped
/// the server-stored `trusted_*` / `denied_source_ids` lists on
/// every round-trip. We now use the SDK authoritative type, which carries
/// the required `schema`/`account_id`, typed enums, and the trust lists, so
/// a GET→edit→SET cycle preserves fields the U4 form does not touch.
pub use arkret_models_kernel::governance::invite_addressing::{
    DisclosureLevel, DisclosurePolicy, InviteReceivePolicy,
};
pub use arkret_wire::{InviteReceiveAction, UnknownInviteAction};

/// R15: result of `ak.realm.create`. Carries a `ak:realm:*` id under the
/// canonical `realm_id` field (was previously squeezed into a shared
/// `space_id` on the old shared lifecycle result). `state` replaces the old
/// `deleted: bool`, matching the spec lifecycle-state enum
/// (`active` / `archived` / `tombstoned`, `common-fields.md §5.1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RealmCreationView {
    pub ok: bool,
    pub realm_id: String,
    /// The governance Station's first commit for this Realm. UI completion is
    /// gated on this proof, never on a queued/forwarding transport state.
    pub first_commit: arkret_wire::StreamCommit,
    pub owner: String,
    #[serde(default)]
    pub members: Vec<String>,
    pub state: String,
}

/// R15: result of `ak.space.create`. A Space (`ak:space:*`) lives inside a
/// Realm and inherits its membership / encryption. `state` mirrors the spec
/// lifecycle enum (see [`RealmCreationView`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SpaceCreationView {
    pub ok: bool,
    pub space_id: String,
    pub owner: String,
    #[serde(default)]
    pub members: Vec<String>,
    pub state: String,
}

// (Move/Seal pipeline DTOs deleted; all writes now go through
// ak.self.events.command.submit.v1 via EventSubmissionProgress.)

/// Return whether the canonical service description advertises a profile.
pub fn service_supports_profile(description: &ServiceDescribe, profile: &str) -> bool {
    description
        .supported_profiles
        .iter()
        .any(|value| value == profile)
}

pub fn service_supports_operation(description: &ServiceDescribe, operation_id: &str) -> bool {
    let Some(operation_id) = arkret_sdk::ServiceOperationId::from_wire(operation_id) else {
        return false;
    };
    description.supports_operation_binding(operation_id, arkret_sdk::BindingKind::HttpJson)
}

pub fn missing_event_envelope_write_requirements(
    description: &ServiceDescribe,
) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if !service_supports_profile(description, ProfileId::CORE_EVENT_STORE_V1)
        && !service_supports_profile(description, ProfileId::STATION_EVENTS_API_V1)
    {
        missing.push(ProfileId::CORE_EVENT_STORE_V1);
    }
    if !service_supports_operation(
        description,
        arkret_sdk::ServiceOperationId::SERVER_READ_DESCRIBE_V1,
    ) {
        missing.push(arkret_sdk::ServiceOperationId::SERVER_READ_DESCRIBE_V1);
    }
    if !service_supports_operation(
        description,
        arkret_sdk::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
    ) {
        missing.push(arkret_sdk::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1);
    }
    missing
}

pub fn service_supports_event_envelope_write_plane(description: &ServiceDescribe) -> bool {
    missing_event_envelope_write_requirements(description).is_empty()
}

pub fn missing_v1_station_requirements(description: &ServiceDescribe) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if description.service_kind != arkret_sdk::ServiceKind::Station {
        missing.push("service_kind=station");
    }
    if description.protocol_version.as_str() != arkret_sdk::PROTOCOL_VERSION {
        missing.push("protocol_version=1.0");
    }
    missing.extend(missing_event_envelope_write_requirements(description));
    missing
}

// `ak.server.read.describe.v1` decodes into the SDK's authoritative
// `arkret_sdk::ServiceDescribe`; the former inkson-local describe mirror was
// removed in favor of the wire type.
/// App runtime state derived from one validated canonical account-subscribe
/// frame.
///
/// Wire ownership stays in `AccountSubscribeFrame`; the JSON map is only the
/// heterogeneous local projection consumed by UI reducers. `cursor` is the
/// account subscription's own opaque resume token — it is never a commit-stream
/// position and never orders Events across Realms.
#[derive(Clone, Debug)]
pub struct AccountSyncStep {
    pub cursor: String,
    /// Canonical SDK Realm entries retained after sync decoding. Product
    /// projections may derive JSON views for heterogeneous reducers, but
    /// security decisions (for example Direct Conversation MLS admission)
    /// must use this typed source.
    pub realm_entries: BTreeMap<arkret_sdk::RealmId, RealmSyncEntry>,
    pub realm_projections: BTreeMap<String, Value>,
}

impl AccountSyncStep {
    pub fn from_frame(
        cursor: String,
        frame: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    ) -> arkret_sdk::Result<Self> {
        let entries = frame
            .realms
            .as_ref()
            .map(|realms| realms.entries.clone())
            .unwrap_or_default();
        let mut realm_entries = BTreeMap::new();
        let mut realm_projections = BTreeMap::new();
        for (realm, entry) in entries {
            let realm_id = arkret_sdk::RealmId::new(realm)?;
            let mut projection = serde_json::to_value(&entry)
                .map_err(|error| arkret_sdk::Error::Protocol(error.to_string()))?;
            project_member_roster_from_sdk_entry(&mut projection, &entry)
                .map_err(|error| arkret_sdk::Error::Protocol(error.to_string()))?;
            realm_projections.insert(realm_id.as_str().to_owned(), projection);
            realm_entries.insert(realm_id, entry);
        }
        Ok(Self {
            cursor,
            realm_entries,
            realm_projections,
        })
    }

    /// Every independent commit stream this step delivered items for, with the
    /// last position it carried.
    ///
    /// The key is the exact [`arkret_wire::StreamRef`]; there is
    /// deliberately no Realm-global position, so a caller advances each stream's
    /// own cursor and nothing else.
    pub fn stream_heads(&self) -> BTreeMap<arkret_wire::StreamRef, u64> {
        let mut heads: BTreeMap<arkret_wire::StreamRef, u64> = BTreeMap::new();
        for entry in self.realm_entries.values() {
            let Some(committed_events) = entry.committed_events.as_ref() else {
                continue;
            };
            for item in committed_events {
                let commit = item.commit();
                heads
                    .entry(commit.stream_ref.clone())
                    .and_modify(|position| {
                        *position = (*position).max(commit.stream_position);
                    })
                    .or_insert(commit.stream_position);
            }
        }
        heads
    }

    pub fn collaboration_role(
        &self,
        realm_id: &str,
    ) -> Option<arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose>
    {
        self.realm_entries
            .iter()
            .find(|(id, _)| id.as_str() == realm_id)
            .and_then(|(_, entry)| entry.state_at_window_start.as_ref())
            .map(|state| state.realm_metadata.purpose)
    }

    pub fn has_window_start_realm_metadata(&self, realm_id: &str) -> bool {
        self.realm_entries
            .iter()
            .find(|(id, _)| id.as_str() == realm_id)
            .is_some_and(|(_, entry)| entry.state_at_window_start.is_some())
    }
}

/// Convert the SDK-owned account-sync roster container into Inkson's single
/// local Realm projection shape. Local projection consumers deliberately read
/// only these root fields; retaining the wire `member_roster` container here
/// would create two competing roster representations in durable client state.
fn project_member_roster_from_sdk_entry(
    projection: &mut Value,
    entry: &RealmSyncEntry,
) -> serde_json::Result<()> {
    let Some(object) = projection.as_object_mut() else {
        return Ok(());
    };
    let Some(roster) = entry.member_roster.as_ref() else {
        // Some Stations omit the optional roster convenience projection. The
        // entry's current then carries only the member rows this frame
        // changed, never a complete roster, so they are merged into the
        // stored roster instead of replacing it.
        if let Some(changes) = member_state_changes_from_current(entry)? {
            object.insert(
                MEMBER_ROSTER_CURRENT_CHANGES.to_owned(),
                Value::Array(changes),
            );
        }
        return Ok(());
    };
    let entries = serde_json::to_value(&roster.entries)?;
    let limited = roster.limited;
    let next_cursor = roster
        .next_cursor
        .as_ref()
        .map(|cursor| cursor.as_str().to_owned());
    object.remove("member_roster");
    object.insert("member_roster_entries".to_owned(), entries);
    object.insert(
        "member_roster_entries_limited".to_owned(),
        Value::Bool(limited),
    );
    match next_cursor {
        Some(next_cursor) => {
            object.insert(
                "member_roster_entries_next_cursor".to_owned(),
                Value::String(next_cursor),
            );
        }
        None => {
            object.remove("member_roster_entries_next_cursor");
        }
    }
    Ok(())
}

/// Local projection key carrying the member rows one frame's current changed.
/// It never persists: [`merge_member_roster_current_changes`] folds it into
/// the stored `member_roster_entries` before the projection is saved.
pub(crate) const MEMBER_ROSTER_CURRENT_CHANGES: &str = "member_roster_current_changes";

/// The authority-committed member rows of an entry's current, never message
/// authors or mention metadata. The durable current index narrows a staged
/// frame's current to the rows it changed, so the result is a set of changes,
/// not a roster: a member absent from it keeps its stored row
/// (`sync/client-sync.md` 8).
fn member_state_changes_from_current(
    entry: &RealmSyncEntry,
) -> serde_json::Result<Option<Vec<Value>>> {
    use arkret_wire::{CurrentSelector, CurrentState, MemberStateValue};

    let Some(current) = entry.current.as_ref() else {
        return Ok(None);
    };
    let mut changes = Vec::new();
    for row in &current.entries {
        let CurrentState::Value {
            selector: CurrentSelector::MemberState { actor_id },
            value,
            ..
        } = row
        else {
            continue;
        };
        let state: MemberStateValue = serde_json::from_value(value.clone())?;
        changes.push(serde_json::json!({
            "actor_id": actor_id,
            "membership": state.membership,
        }));
    }
    Ok((!changes.is_empty()).then_some(changes))
}

/// Fold the member rows a frame's current changed into the stored roster: a
/// `join` or `knock` row inserts or updates its member, a `leave` or `ban`
/// row removes it, and every member the frame did not mention is kept.
pub(crate) fn merge_member_roster_current_changes(
    existing: Option<&Value>,
    body: &mut Value,
) -> serde_json::Result<()> {
    use arkret_wire::MembershipState;

    let Some(object) = body.as_object_mut() else {
        return Ok(());
    };
    let Some(changes) = object.remove(MEMBER_ROSTER_CURRENT_CHANGES) else {
        return Ok(());
    };
    let mut entries = existing
        .and_then(|projection| projection.get("member_roster_entries"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for change in changes.as_array().into_iter().flatten() {
        let actor_id: arkret_sdk::ActorId = serde_json::from_value(change["actor_id"].clone())?;
        let membership: MembershipState = serde_json::from_value(change["membership"].clone())?;
        let position = entries.iter().position(|entry| {
            serde_json::from_value::<arkret_sdk::ActorId>(entry["actor_id"].clone())
                .is_ok_and(|existing| existing == actor_id)
        });
        match (membership, position) {
            (MembershipState::Join | MembershipState::Knock, Some(position)) => {
                entries[position]["membership"] = serde_json::to_value(membership)?;
            }
            (MembershipState::Join | MembershipState::Knock, None) => {
                entries.push(change.clone());
            }
            (MembershipState::Leave | MembershipState::Ban, Some(position)) => {
                entries.remove(position);
            }
            (MembershipState::Leave | MembershipState::Ban, None) => {}
        }
    }
    object.insert("member_roster_entries".to_owned(), Value::Array(entries));
    if existing
        .and_then(|projection| projection.get("member_roster_entries_limited"))
        .is_none()
    {
        object.insert(
            "member_roster_entries_limited".to_owned(),
            Value::Bool(false),
        );
    }
    Ok(())
}

// `resolve-realm` decodes into the canonical SDK wire types so the client stays
// byte-compatible with coland's `PublicRealmDirectoryEntry` response. A
// inkson-local duplicate previously drifted from the wire (a required
// `public`/`title` on the preview node, a non-optional `join_rule`) and broke
// invite-accept with "error decoding response body" whenever the server omitted
// those fields. The SDK type is the single source of truth.
pub use arkret_models_discovery::PublicRealmDirectoryEntry;
pub use arkret_models_identity::IdentityResolveResponseBody;

/// Sidebar tag distinguishing a security-boundary Realm from a product
/// Space. Wire signal is either the `ak.schema.{realm,space}.v1` schema
/// field on a projection body, or a inkson-local `__kind` tag used by
/// optimistic post-create state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmTreeNodeKind {
    /// `ak:realm:*` — security / sync / E2EE boundary.
    #[default]
    Realm,
    /// `ak:space:*` — navigation container inside a Realm.
    Space,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RealmTreeNode {
    /// Navigation node id. Realm nodes hold `ak:realm:*`; Space nodes hold
    /// `ak:space:*`. Do not put Realm ids in a `space_id` field.
    pub id: String,
    /// Canonical display name. Spec `realm.schema.json` / `space.schema.json`
    /// both make `title` the required display field; `name` is reserved for
    /// external protocol / algorithm / service labels.
    pub title: String,
    pub description: Option<String>,
    pub tags: std::collections::BTreeSet<String>,
    pub public: bool,
    pub category: Option<String>,
    pub direct_conversation: bool,
    pub parent_space_id: Option<String>,
    pub child_space_ids: Vec<String>,
    /// Realm vs Space classification used by the sidebar to render
    /// the two as separate tiers. Spec realm-and-space.md §1 / §3.
    pub kind: RealmTreeNodeKind,
    /// Home Realm of this entry. For Realm nodes this equals `id`; for Space
    /// nodes this is the containing Realm id.
    pub realm_id: String,
}

impl Serialize for RealmTreeNode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;

        let mut state = serializer.serialize_struct("RealmTreeNode", 11)?;
        match self.kind {
            RealmTreeNodeKind::Realm => state.serialize_field("realm_id", &self.id)?,
            RealmTreeNodeKind::Space => {
                state.serialize_field("space_id", &self.id)?;
                state.serialize_field("realm_id", &self.realm_id)?;
            }
        }
        state.serialize_field("title", &self.title)?;
        state.serialize_field("description", &self.description)?;
        state.serialize_field("tags", &self.tags)?;
        state.serialize_field("public", &self.public)?;
        state.serialize_field("category", &self.category)?;
        state.serialize_field("direct_conversation", &self.direct_conversation)?;
        state.serialize_field("parent_space_id", &self.parent_space_id)?;
        state.serialize_field("child_space_ids", &self.child_space_ids)?;
        state.serialize_field("kind", &self.kind)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for RealmTreeNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(default)]
            space_id: Option<String>,
            #[serde(default)]
            realm_id: Option<String>,
            title: String,
            description: Option<String>,
            #[serde(default)]
            tags: std::collections::BTreeSet<String>,
            public: bool,
            category: Option<String>,
            #[serde(default)]
            direct_conversation: bool,
            #[serde(default)]
            parent_space_id: Option<String>,
            #[serde(default)]
            child_space_ids: Vec<String>,
            #[serde(default)]
            kind: RealmTreeNodeKind,
        }

        let wire = Wire::deserialize(deserializer)?;
        let id = match wire.kind {
            RealmTreeNodeKind::Realm => wire
                .realm_id
                .clone()
                .ok_or_else(|| serde::de::Error::missing_field("realm_id"))?,
            RealmTreeNodeKind::Space => wire
                .space_id
                .clone()
                .ok_or_else(|| serde::de::Error::missing_field("space_id"))?,
        };
        let realm_id = match wire.kind {
            RealmTreeNodeKind::Realm => id.clone(),
            RealmTreeNodeKind::Space => wire
                .realm_id
                .ok_or_else(|| serde::de::Error::missing_field("realm_id"))?,
        };
        Ok(Self {
            id,
            title: wire.title,
            description: wire.description,
            tags: wire.tags,
            public: wire.public,
            category: wire.category,
            direct_conversation: wire.direct_conversation,
            parent_space_id: wire.parent_space_id,
            child_space_ids: wire.child_space_ids,
            kind: wire.kind,
            realm_id,
        })
    }
}

impl RealmTreeNode {
    pub fn projection_realm_id(&self) -> &str {
        if self.kind == RealmTreeNodeKind::Space && !self.realm_id.trim().is_empty() {
            self.realm_id.trim()
        } else {
            self.id.as_str()
        }
    }
}

pub fn projection_realm_id_for_known_node(
    nodes: &[RealmTreeNode],
    node_id: &str,
) -> Option<String> {
    let requested = node_id.trim();
    if requested.is_empty() {
        return Some(String::new());
    }
    let by_id: std::collections::BTreeMap<&str, &RealmTreeNode> =
        nodes.iter().map(|node| (node.id.as_str(), node)).collect();
    let mut current = requested;
    let mut visited = std::collections::BTreeSet::new();

    while visited.insert(current.to_owned()) {
        let node = by_id.get(current).copied()?;
        let projection_realm_id = node.projection_realm_id();
        if projection_realm_id != node.id || node.kind == RealmTreeNodeKind::Realm {
            return Some(projection_realm_id.to_owned());
        }
        {
            let parent = node
                .parent_space_id
                .as_deref()
                .map(str::trim)
                .filter(|parent| !parent.is_empty())?;
            current = parent;
        }
    }

    None
}

#[cfg(test)]
mod tests;

/// One authorized commit-stream page: the authority-signed `StreamCommit` and
/// the exact Event it covers, in stream order.
///
/// There is deliberately no Realm-global page here. A Realm, each
/// each Sidecar own independent streams, so a caller names the stream it is
/// catching up and this view never mixes two of them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BackfillView(pub arkret_wire::StreamScanResponseBody);

impl BackfillView {
    /// The stream this page belongs to, or `None` for an empty page.
    pub fn stream_ref(&self) -> Option<&arkret_wire::StreamRef> {
        self.0
            .committed_events
            .first()
            .map(|item| &item.commit().stream_ref)
    }

    /// The last position covered by this page, for the caller's per-stream
    /// cursor. `None` means the page was empty and the cursor does not move.
    pub fn last_position(&self) -> Option<u64> {
        self.0
            .committed_events
            .last()
            .map(|item| item.commit().stream_position)
    }

    /// The Station reported more commits after this page.
    pub fn truncated(&self) -> bool {
        self.0.truncated
    }

    /// The accepted Events of this page, in commit order.
    ///
    /// Every item on an authority stream is a complete Event covered by exactly
    /// one commit, so reducers, authorization decisions and cryptographic
    /// operations read this directly.
    pub fn events(&self) -> Vec<arkret_sdk::Event> {
        self.0
            .committed_events
            .iter()
            .filter_map(|item| item.reducer_input().cloned())
            .collect()
    }

    /// Serialize the page's Events for a non-authoritative display projection.
    pub fn display_event_values(&self) -> anyhow::Result<Vec<Value>> {
        self.0
            .committed_events
            .iter()
            .filter_map(arkret_wire::CommittedEventView::reducer_input)
            .map(|event| serde_json::to_value(event).map_err(Into::into))
            .collect()
    }

    /// The exact committed reference of each Event on this page.
    pub fn committed_refs(&self) -> Vec<arkret_wire::CommittedEventRef> {
        self.0
            .committed_events
            .iter()
            .map(|item| arkret_wire::CommittedEventRef {
                event_id: item.commit().event_ref.clone(),
                commit_id: item.commit().commit_id.clone(),
                stream_ref: item.commit().stream_ref.clone(),
                stream_position: item.commit().stream_position,
            })
            .collect()
    }
}

impl From<arkret_wire::StreamScanResponseBody> for BackfillView {
    fn from(outcome: arkret_wire::StreamScanResponseBody) -> Self {
        Self(outcome)
    }
}

// `ak.self.realm_state_snapshot.head.read.resolve.v1` returns the full signed
// `ak.schema.realm_state_snapshot.v1` manifest. See
// `api::TransportClient::realm_state_snapshot_head`.

/// Structured mention node embedded in message body. Spec
/// `models/strand-and-message.md §9.4` + `identity/identity-handles.md §3.8`.
///
/// The former hand-rolled weakly-typed mirror (all-`String`
/// fields) duplicated the SDK's authoritative strongly-typed model
/// (`Did` / `Handle` / `Timestamp`) and had already drifted in field
/// declaration order. Re-export the SDK type; `subject_id` (principal
/// DID) remains the ONLY authoritative field — the `*_at_time` fields
/// are compose-time audit metadata only.
pub use arkret_models_collaboration::events_payloads::mention::Mention;
pub use arkret_models_collaboration::objects::blob::BlobUploadResponseBody;
pub use arkret_models_crypto::KeysQueryResponseBody;
pub use arkret_models_kernel::device_messages::{
    DeviceMessageEnvelope, DeviceMessagesAcknowledgementRequestBody,
    DeviceMessagesAcknowledgementResponseBody, DeviceMessagesGetResponseBody,
    DeviceMessagesSendResponseBody,
};
/// `ak.self.authz.effective_grant.read.resolve.v1` response. Each SDK row atomically
/// binds an effective grant to the exact current-state revision that may be
/// copied into a subject-signed relinquish; the list digest is never a CAS
/// substitute.
pub use arkret_models_kernel::governance::authorization::{
    EffectiveCapabilityGrantView, EffectiveGrantSnapshot,
};
pub use arkret_push::AcknowledgementResponseBody;
pub use arkret_push::models_push::PushRegisterDeviceResponseBody;

// ── Realm / Space Management ────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RealmPolicyView {
    pub ok: bool,
    pub realm_id: String,
    pub join_rule: String,
    pub history_access_tightened: bool,
}

// ── Device & Crypto ─────────────────────────────────────────────

/// `ak.self.events.command.submit.v1` result, as this client holds it.
///
/// The Station answers one submitted Event with either an authority-signed
/// `StreamCommit` or a rejection reason code; the durable outbound queue adds the
/// pre-answer lifecycle (`Queued` / `Forwarding`) and the local terminal states.
/// `status` is therefore garth's queue vocabulary, and `commit` is the only
/// evidence that the Event is final.
///
/// `event_id` stays a plain `String` so synthetic fixture ids do not trip the
/// strict `EventId` validator.
#[derive(Clone, Debug, PartialEq)]
pub struct EventSubmissionProgress {
    pub event_id: String,
    pub status: garth::SendQueueStatus,
    /// The authority-signed commit that covers this Event. Present exactly when
    /// `status` is [`garth::SendQueueStatus::Committed`].
    pub commit: Option<arkret_wire::StreamCommit>,
    /// The Station's reason code. Present exactly when `status` is
    /// [`garth::SendQueueStatus::Rejected`].
    pub rejection_reason_code: Option<String>,
}

impl EventSubmissionProgress {
    pub fn committed(event_id: String, commit: arkret_wire::StreamCommit) -> Self {
        Self {
            event_id,
            status: garth::SendQueueStatus::Committed,
            commit: Some(commit),
            rejection_reason_code: None,
        }
    }

    pub fn rejected(event_id: String, reason_code: String) -> Self {
        Self {
            event_id,
            status: garth::SendQueueStatus::Rejected,
            commit: None,
            rejection_reason_code: Some(reason_code),
        }
    }

    pub fn queued(event_id: String) -> Self {
        Self {
            event_id,
            status: garth::SendQueueStatus::Queued,
            commit: None,
            rejection_reason_code: None,
        }
    }

    pub fn is_committed(&self) -> bool {
        self.status == garth::SendQueueStatus::Committed
    }

    /// The independent stream this Event was committed to.
    pub fn stream_ref(&self) -> Option<&arkret_wire::StreamRef> {
        self.commit.as_ref().map(|commit| &commit.stream_ref)
    }

    /// The position this Event occupies in its own stream. There is no
    /// Realm-global position, so this is only meaningful next to
    /// [`Self::stream_ref`].
    pub fn stream_position(&self) -> Option<u64> {
        self.commit.as_ref().map(|commit| commit.stream_position)
    }
}

impl From<arkret_wire::AuthoritySubmitResponseBody> for EventSubmissionProgress {
    fn from(outcome: arkret_wire::AuthoritySubmitResponseBody) -> Self {
        match outcome {
            arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } => Self {
                event_id: commit.event_ref.as_str().to_owned(),
                status: garth::SendQueueStatus::Committed,
                commit: Some(commit),
                rejection_reason_code: None,
            },
            arkret_wire::AuthoritySubmitResponseBody::Rejected { reason_code, .. } => Self {
                event_id: String::new(),
                status: garth::SendQueueStatus::Rejected,
                commit: None,
                rejection_reason_code: Some(reason_code),
            },
        }
    }
}

impl From<&garth::SendQueueItem> for EventSubmissionProgress {
    fn from(item: &garth::SendQueueItem) -> Self {
        Self {
            event_id: item.event_id().as_str().to_owned(),
            status: item.status,
            commit: item.commit().cloned(),
            rejection_reason_code: item.rejection_reason_code().map(ToOwned::to_owned),
        }
    }
}

// ── Media ────────────────────────────────────────────────────────

// The hand-rolled `IceConfigOutcome` / `IceServer` /
// `IceConfigRequestBody` mirrors drifted from the SDK wire types (missing
// `turn_required`, `ttl_seconds: u64` vs the authoritative `u32`) and bypassed
// the TURN credential privacy guard. Re-export the
// SDK's authoritative types instead. When the WebRTC surface is wired up,
// each `ice_servers` entry MUST be parsed through `arkret_sdk::IceServer`
// and pass `IceServer::validate_credential_privacy()` (rejects TURN
// usernames embedding cross-Realm stable DIDs, B-14).
pub use arkret_models_collaboration::objects::media::{
    MediaIceConfigurationRequestBody, MediaIceConfigurationResponseBody,
};

// WebRTC call signaling/recording no longer round-trips through bespoke
// `/_arkret/self/webrtc/*` outcomes: signaling is a `ak.call.signal`
// ephemeral envelope (EphemeralSubmitResult) and recording is a durable
// `ak.call.recording.start` event (EventSubmissionProgress). See
// `crypto-media/webrtc-signaling.md` §5/§7. The former
// CreateWebrtcSessionOutcome / WebrtcSignalOutcome / CallRecordingStartOutcome
// mirrors were removed.

// ─────────────────────────────────────────────────────────────────────
// Agent HTTP wire types.
//
// the former hand-rolled `Agent*ReqBody` / `Agent*ResBody`
// mirrors drifted from `agent-operations.schema.json` (extra required
// fields, non-spec `todos`, wrong outcome shapes) and were removed. The
// agent surface now uses the SDK's authoritative types
// (`arkret_sdk::AgentProvisionResponseBody` / `AgentPage` / `AgentView` /
// Sidecar SDK DTOs directly in `views::agents`
// (via `with_authed_sdk_client`).
