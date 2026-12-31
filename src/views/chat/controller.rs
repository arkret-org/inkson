use arkret_wire::event_kind_str;

use super::*;

#[derive(Clone)]
pub(super) struct WatchRefreshTarget {
    base_url: String,
    credential: String,
    session: crate::transport::auth::AuthoringSessionFence,
    request: crate::watch_observation::StrandWatchTarget,
}

impl PartialEq for WatchRefreshTarget {
    fn eq(&self, other: &Self) -> bool {
        self.base_url == other.base_url
            && self.credential == other.credential
            && self.request == other.request
            && self.session.same_session_identity(&other.session)
    }
}

impl WatchRefreshTarget {
    fn capture(
        base_url: String,
        credential: String,
        request: crate::watch_observation::StrandWatchTarget,
    ) -> Option<Self> {
        let session = crate::transport::auth::AuthoringSessionFence::capture().ok()?;
        let account = request.watcher_actor_id.as_account_id()?;
        if !session.belongs_to_account(account) || session.check_session_identity().is_err() {
            return None;
        }
        Some(Self {
            base_url,
            credential,
            session,
            request,
        })
    }
}

/// Read coalescing and write ownership are independent. A live notification
/// may supersede a read, but cannot retire a same-session write or release it.
#[derive(Clone, PartialEq)]
pub(super) struct WatchRefreshQueue<T = WatchRefreshTarget> {
    latest: Option<(u64, T)>,
    cell: Option<Option<arkret_wire::CurrentState>>,
    running: bool,
    publication: u64,
    next_write: u64,
    write: Option<(u64, T)>,
}

impl<T> Default for WatchRefreshQueue<T> {
    fn default() -> Self {
        Self {
            latest: None,
            cell: None,
            running: false,
            publication: 0,
            next_write: 0,
            write: None,
        }
    }
}

impl<T: Clone + PartialEq> WatchRefreshQueue<T> {
    fn target_changed(&self, target: Option<&T>) -> bool {
        self.latest.as_ref().map(|(_, target)| target) != target
    }

    fn needs_read(
        &mut self,
        target: Option<&T>,
        cell: Option<Option<arkret_wire::CurrentState>>,
        valid_display: bool,
    ) -> bool {
        if self.target_changed(target) {
            self.cell = cell;
            return true;
        }
        // Publishing another stream position can temporarily hide the cut.
        // Keep the last complete dependency until the next complete view.
        let changed = cell.is_some() && self.cell != cell;
        if changed {
            self.cell = cell;
        }
        target.is_some() && (changed || (!valid_display && !self.running && self.write.is_none()))
    }

    fn enqueue(&mut self, target: Option<(u64, T)>) -> bool {
        if self.target_changed(target.as_ref().map(|(_, target)| target)) {
            self.publication = self.publication.wrapping_add(1);
            self.write = None;
        }
        self.latest = target;
        if self.running || self.latest.is_none() || self.write.is_some() {
            return false;
        }
        self.running = true;
        true
    }

    fn read_owns_target(&self, publication: u64, target: &T) -> bool {
        self.write.is_none()
            && self.publication == publication
            && !self.target_changed(Some(target))
    }

    fn may_publish(&self, sequence: u64, publication: u64, target: &T) -> bool {
        self.read_owns_target(publication, target)
            && self
                .latest
                .as_ref()
                .is_some_and(|(latest, _)| *latest == sequence)
    }

    fn may_retain_presentation(
        &self,
        target: Option<&T>,
        valid_display: bool,
        queued: bool,
    ) -> bool {
        target.is_some() && !self.target_changed(target) && (valid_display || queued)
    }

    fn pending(&self, has_observation: bool, queued: bool) -> bool {
        self.write.is_some() || (self.latest.is_some() && !has_observation && !queued)
    }

    fn finish_read(&mut self) -> bool {
        self.running = false;
        self.write.is_some()
    }

    fn begin_write(&mut self, target: &T) -> Option<u64> {
        if self.write.is_some() || self.target_changed(Some(target)) {
            return None;
        }
        self.next_write = self.next_write.wrapping_add(1);
        self.publication = self.publication.wrapping_add(1);
        self.write = Some((self.next_write, target.clone()));
        Some(self.next_write)
    }

    fn finish_write(&mut self, ticket: u64, target: &T) -> bool {
        if self
            .write
            .as_ref()
            .is_none_or(|(active, value)| *active != ticket || value != target)
        {
            return false;
        }
        self.write = None;
        self.publication = self.publication.wrapping_add(1);
        !self.target_changed(Some(target))
    }
}

fn watch_read_retry_delay(
    error: &anyhow::Error,
    attempts: u32,
    backoff: &mut garth::RetrySchedule,
) -> Option<std::time::Duration> {
    if attempts >= 3 {
        return None;
    }
    let (status, problem) = crate::api_error::api_error_status_and_envelope(error)?;
    if !(status == reqwest::StatusCode::SERVICE_UNAVAILABLE
        && matches!(
            problem.diagnostic_code(),
            "revision_unavailable" | "temporarily_unavailable"
        ))
        && !(status == reqwest::StatusCode::TOO_MANY_REQUESTS && problem.code() == "rate_limited")
    {
        return None;
    }
    Some(
        backoff.next_delay_with_hint(Some(std::time::Duration::from_millis(
            crate::api_error::retry_floor_ms(error)?,
        ))),
    )
}

#[derive(Clone)]
pub(super) struct ChatCommandContext {
    pub base_url: String,
    pub authority: arkret_sdk::AccountId,
    pub principal_id: arkret_sdk::DidCoreId,
    pub device_id: arkret_sdk::DeviceId,
    pub selected_realm_id: String,
    pub selected_channel_id: String,
    pub selected_channel_security_encrypted: bool,
    pub token: Cage<String>,
    pub frontier_state: Cage<String>,
    pub known_agent_accounts: std::collections::BTreeSet<arkret_sdk::AccountId>,
    pub private_agent_scope: bool,
}

pub(super) enum ChatProjectionEvent {
    EnsureChannel(ChannelEntity),
    SharedPins(Vec<SharedMessagePin>),
    PrivateSaved {
        targets: std::collections::BTreeSet<String>,
        entries: std::collections::BTreeMap<String, serde_json::Value>,
    },
    Connectivity(bool),
    Typing {
        actors: Vec<String>,
        expires_at_ms: Option<i64>,
    },
    ReadCursor(String),
    OwnedAgents(std::collections::BTreeMap<String, String>),
    AgentParticipation(std::collections::BTreeMap<String, bool>),
    Presence {
        states: std::collections::BTreeMap<String, String>,
        labels: std::collections::BTreeMap<String, String>,
        status_messages: std::collections::BTreeMap<String, String>,
    },
    InitialSync {
        requested: bool,
        finished: bool,
    },
    MergeChannels(Vec<ChannelEntity>),
    MergeMessages(Vec<ChatMessage>),
    ReplaceMessages(Vec<ChatMessage>),
    ReplacePollProjection(Vec<crate::messaging::polls::PollCard>),
    AccountDisplayName(String),
}

#[derive(Clone, Copy)]
pub(super) struct ChatProjectionSink(ChatController);

impl ChatProjectionSink {
    pub fn new(controller: ChatController) -> Self {
        Self(controller)
    }

    pub fn emit(self, event: ChatProjectionEvent) {
        match event {
            ChatProjectionEvent::EnsureChannel(channel) => {
                // EnsureChannel runs in the route-derived effect. An observed
                // read here would subscribe that effect to user selection and
                // reset every newly selected Strand back to the route default.
                if self.0.selected_channel.get_untracked().trim().is_empty() {
                    {
                        let next_value = channel.strand_id.clone();
                        self.0.selected_channel.revise(|value| *value = next_value);
                    };
                }
                if !self
                    .0
                    .channels
                    .get_untracked()
                    .iter()
                    .any(|current| current.strand_id == channel.strand_id)
                {
                    self.0.channels.revise(|value| value.push(channel));
                }
            }
            ChatProjectionEvent::SharedPins(pins) => {
                let next_value = pins;
                self.0.shared_pins.revise(|value| *value = next_value);
            }
            ChatProjectionEvent::PrivateSaved { targets, entries } => {
                {
                    let next_value = targets;
                    self.0
                        .private_saved_targets
                        .revise(|value| *value = next_value);
                };
                {
                    let next_value = entries;
                    self.0
                        .private_saved_account_data
                        .revise(|value| *value = next_value);
                };
            }
            ChatProjectionEvent::Connectivity(online) => {
                let next_value = online;
                self.0.is_online.revise(|value| *value = next_value);
            }
            ChatProjectionEvent::Typing {
                actors,
                expires_at_ms,
            } => {
                {
                    let next_value = actors;
                    self.0.typing_actors.revise(|value| *value = next_value);
                };
                {
                    let next_value = expires_at_ms;
                    self.0
                        .typing_next_expires_at_ms
                        .revise(|value| *value = next_value);
                };
            }
            ChatProjectionEvent::ReadCursor(cursor) => {
                let next_value = cursor;
                self.0
                    .latest_read_cursor
                    .revise(|value| *value = next_value);
            }
            ChatProjectionEvent::OwnedAgents(agents) => {
                let next_value = agents;
                self.0.owned_agent_slugs.revise(|value| *value = next_value);
            }
            ChatProjectionEvent::AgentParticipation(visibility) => {
                let rows = self.0.agent_participation_visibility;
                if rows.with_untracked(|current| current != &visibility) {
                    rows.revise(|current| *current = visibility);
                }
            }
            ChatProjectionEvent::Presence {
                states,
                labels,
                status_messages,
            } => {
                {
                    let next_value = states;
                    self.0.presence_states.revise(|value| *value = next_value);
                };
                {
                    let next_value = labels;
                    self.0.presence_labels.revise(|value| *value = next_value);
                };
                {
                    let next_value = status_messages;
                    self.0
                        .presence_status_messages
                        .revise(|value| *value = next_value);
                };
            }
            ChatProjectionEvent::InitialSync {
                requested,
                finished,
            } => {
                {
                    let next_value = requested;
                    self.0
                        .initial_sync_requested
                        .revise(|value| *value = next_value);
                };
                {
                    let next_value = finished;
                    self.0
                        .initial_sync_finished
                        .revise(|value| *value = next_value);
                };
            }
            ChatProjectionEvent::MergeChannels(channels) => {
                self.0
                    .channels
                    .revise(|value| merge_channels(value, channels));
            }
            ChatProjectionEvent::MergeMessages(messages) => {
                self.0
                    .messages
                    .revise(|value| merge_chat_messages(value, messages));
            }
            ChatProjectionEvent::ReplaceMessages(messages) => {
                let next_value = messages;
                self.0.messages.revise(|value| *value = next_value);
            }
            ChatProjectionEvent::ReplacePollProjection(cards) => {
                self.0
                    .poll_cards
                    .revise(|value| replace_poll_projection(value, cards));
            }
            ChatProjectionEvent::AccountDisplayName(name) => {
                {
                    let next_value = name;
                    self.0
                        .account_display_name
                        .revise(|value| *value = next_value);
                };
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ChatController {
    pub channels: Cage<Vec<ChannelEntity>>,
    pub selected_channel: Cage<String>,
    pub messages: Cage<Vec<ChatMessage>>,
    pub draft: Cage<String>,
    pub draft_strand_id: Cage<String>,
    pub draft_storage: Cage<&'static str>,
    pub draft_saved: Cage<String>,
    pub draft_edited: Cage<bool>,
    pub pending_drafts: Cage<std::collections::BTreeMap<String, String>>,
    pub typing_throttle: crate::perf::TypingThrottle,
    pub compose_dragover: Cage<bool>,
    pub compose_upload_status: Cage<String>,
    pub compose_upload_failed: Cage<bool>,
    pub attachments: Cage<Vec<crate::attachments::DraftAttachment>>,
    pub attachment_target_key: Cage<String>,
    pub attachment_target_revision: Cage<u64>,
    pub attachment_upload_revision: Cage<u64>,
    pub selection_revision: Cage<u64>,
    pub shared_pins: Cage<Vec<SharedMessagePin>>,
    pub private_saved_targets: Cage<std::collections::BTreeSet<String>>,
    pub private_saved_account_data: Cage<std::collections::BTreeMap<String, serde_json::Value>>,
    pub message_context_menu: Cage<Option<String>>,
    pub new_channel_name: Cage<String>,
    pub new_channel_topic: Cage<String>,
    pub new_channel_create_card: Cage<bool>,
    pub create_dialog_open: Cage<bool>,
    pub strand_watch_level: Cage<WatchLevel>,
    pub strand_watch_current: Cage<Option<crate::watch_observation::StrandWatchObservation>>,
    pub strand_watch_pending: Cage<bool>,
    pub strand_watch_queued: Cage<bool>,
    pub strand_watch_request: Cage<u64>,
    pub strand_watch_refresh: Cage<WatchRefreshQueue>,
    pub watch_level_menu_open: Cage<bool>,
    pub status_msg: Cage<String>,
    /// Holder-local ids of the sends still sitting in the durable queue.
    ///
    /// Holder-local because a queued send has no accepted Message id: the
    /// Message is named by the create Event, and nothing has accepted it yet.
    pub queued_outbound_local_operation_ids: Cage<std::collections::BTreeSet<String>>,
    pub is_online: Cage<bool>,
    pub reply_to_message: Cage<Option<String>>,
    pub editing_message: Cage<Option<String>>,
    pub edit_draft: Cage<String>,
    pub redact_confirm: Cage<Option<String>>,
    pub reaction_picker: Cage<Option<String>>,
    pub initial_sync_requested: Cage<bool>,
    pub initial_sync_finished: Cage<bool>,
    pub mention_picker_state: Cage<crate::messaging::mentions::MentionPickerState>,
    pub owned_agent_slugs: Cage<std::collections::BTreeMap<String, String>>,
    pub owned_agent_sync_key_seen: Cage<String>,
    pub agent_participation_visibility: Cage<std::collections::BTreeMap<String, bool>>,
    pub agent_participation_sync_key_seen: Cage<String>,
    pub attachment_menu_open: Cage<bool>,
    pub poll_draft: Cage<Option<crate::messaging::polls::PollDraft>>,
    pub poll_cards: Cage<Vec<crate::messaging::polls::PollCard>>,
    pub typing_actors: Cage<Vec<String>>,
    pub typing_next_expires_at_ms: Cage<Option<i64>>,
    pub presence_states: Cage<std::collections::BTreeMap<String, String>>,
    pub presence_labels: Cage<std::collections::BTreeMap<String, String>>,
    pub presence_status_messages: Cage<std::collections::BTreeMap<String, String>>,
    pub presence_sync_key_seen: Cage<String>,
    pub presence_announce_key_seen: Cage<String>,
    pub presence_heartbeat_tick: Cage<u64>,
    pub latest_read_cursor: Cage<String>,
    pub viewport_message: Cage<Option<ChatMessage>>,
    pub blocked_show_anyway: Cage<std::collections::BTreeSet<String>>,
    pub account_display_name: Cage<String>,
    pub sidecar_send_pending: Cage<bool>,
    pub(crate) sidecar_route_pending: Cage<bool>,
    pub(crate) sidecar_enrollment: Cage<Option<crate::sidecar::PersonalSidecarEnrollment>>,
    /// Member handle lookups already in flight, so a re-render does not issue
    /// the same Directory request twice.
    pub member_handle_fetching: Cage<std::collections::BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CommonCoordinate<T> {
    Unselected,
    Typed(T),
    Invalid(String),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct CommonTarget {
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    realm: CommonCoordinate<arkret_sdk::RealmId>,
    initial_strand: CommonCoordinate<arkret_sdk::StrandId>,
    pinned_initial_strand: bool,
}
impl CommonTarget {
    fn new(
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        realm: &str,
        strand: &str,
    ) -> Self {
        let realm = if realm.trim().is_empty() {
            CommonCoordinate::Unselected
        } else {
            match arkret_sdk::RealmId::new(realm.to_owned()) {
                Ok(id) => CommonCoordinate::Typed(id),
                Err(_) => CommonCoordinate::Invalid(realm.to_owned()),
            }
        };
        let initial_strand = if strand.trim().is_empty() {
            CommonCoordinate::Unselected
        } else {
            match arkret_sdk::StrandId::new(strand.trim().to_owned()) {
                Ok(id) => CommonCoordinate::Typed(id),
                Err(_) => CommonCoordinate::Invalid(strand.to_owned()),
            }
        };
        Self {
            authority: authority.clone(),
            device_id: device.clone(),
            realm,
            initial_strand,
            pinned_initial_strand: true,
        }
    }

    fn for_initial_target(
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        realm: &str,
        strand: &str,
        pinned: bool,
    ) -> Self {
        let mut target = Self::new(authority, device, realm, strand);
        target.pinned_initial_strand = pinned;
        if !pinned {
            target.initial_strand = CommonCoordinate::Unselected;
        }
        target
    }
}

#[derive(Clone, Copy)]
pub(super) struct CachedChatController {
    pub(super) controller: ChatController,
    pub(super) revision: u64,
}

mod command_store;
mod poll_and_strand;
mod retry_message;
mod set_strand_watch_level;
mod toggle_shared_pin;

fn mark_message_command_succeeded(messages: &mut Cage<Vec<ChatMessage>>, message_id: &str) {
    messages.revise(|values| {
        if let Some(message) = values
            .iter_mut()
            .find(|message| message.matches_id_or_protocol(message_id))
        {
            message.pending = false;
            message.failed = false;
            message.error = None;
        }
    });
}

/// Show the exact reason a retried message did not land.
///
/// A submission whose result is unknown leaves the row pending: the signed
/// bytes are durable, and inviting another retry would risk a duplicate of a
/// message that may already be accepted.
fn present_retry_send_failure(
    messages: &mut Cage<Vec<ChatMessage>>,
    status_msg: &mut Cage<String>,
    message_id: &str,
    failure: &garth::MessageAuthoringFailure,
) {
    let message = crate::i18n::tr(chat_authoring_failure_message(failure));
    if !matches!(
        failure,
        garth::MessageAuthoringFailure::SubmissionOutcomeUnknown { .. }
    ) {
        mark_message_command_failed(messages, message_id, message.clone());
    }
    {
        let next_value = message;
        status_msg.revise(|value| *value = next_value);
    };
}

fn mark_message_command_failed(
    messages: &mut Cage<Vec<ChatMessage>>,
    message_id: &str,
    error: String,
) {
    messages.revise(|values| {
        if let Some(message) = values
            .iter_mut()
            .find(|message| message.matches_id_or_protocol(message_id))
        {
            message.pending = false;
            message.failed = true;
            message.error = Some(error);
        }
    });
}

/// What a Strand create still needs once the server has named the Strand.
pub(super) struct StrandCreateDraft {
    pub title: String,
    pub category: String,
    pub topic: Option<String>,
    pub create_card: bool,
    pub frontier_state: Cage<String>,
}

/// Each mounted target owns its signals for the lifetime of the panel. Async
/// send failures and uploads retain the original target's signals after a switch.
#[derive(Clone, Copy)]
pub(super) struct ComposerState {
    pub(super) strand_id: Cage<String>,
    pub(super) session_generation: u64,
    pub(super) draft: Cage<String>,
    pub(super) draft_storage: Cage<&'static str>,
    pub(super) draft_saved: Cage<String>,
    pub(super) draft_edited: Cage<bool>,
    pub(super) pending_drafts: Cage<std::collections::BTreeMap<String, String>>,
    pub(super) reply_to_message: Cage<Option<String>>,
    pub(super) editing_message: Cage<Option<String>>,
    pub(super) edit_draft: Cage<String>,
    pub(super) compose_dragover: Cage<bool>,
    pub(super) compose_upload_status: Cage<String>,
    pub(super) compose_upload_failed: Cage<bool>,
    pub(super) attachments: Cage<Vec<crate::attachments::DraftAttachment>>,
    pub(super) attachment_target_key: Cage<String>,
    pub(super) attachment_target_revision: Cage<u64>,
    pub(super) attachment_upload_revision: Cage<u64>,
    pub(super) message_context_menu: Cage<Option<String>>,
    pub(super) status_msg: Cage<String>,
    pub(super) redact_confirm: Cage<Option<String>>,
    pub(super) reaction_picker: Cage<Option<String>>,
    pub(super) mention_picker_state: Cage<crate::messaging::mentions::MentionPickerState>,
    pub(super) attachment_menu_open: Cage<bool>,
    pub(super) poll_draft: Cage<Option<crate::messaging::polls::PollDraft>>,
    pub(super) latest_read_cursor: Cage<String>,
    pub(super) viewport_message: Cage<Option<ChatMessage>>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ComposerTarget {
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    realm_id: String,
    strand_id: String,
}

fn composer_session_matches(
    context: &crate::presentation::InksonContext,
    target: &ComposerTarget,
    generation: u64,
) -> bool {
    context.session_generation.get_untracked() == generation
        && context
            .active_account
            .get_untracked()
            .as_ref()
            .is_some_and(|account| {
                account.authority == target.authority && account.device_id == target.device_id
            })
}

// A target can enter the pool before protected storage hydration completes.
// Reconcile only an untouched empty view; an edit, explicit saved clear or
// pending submission continues to own its current draft.
fn restore_untouched_composer_draft(state: ComposerState, stored: &str) -> bool {
    if stored.is_empty()
        || state.draft_edited.get_untracked()
        || !state.draft.get_untracked().is_empty()
        || !state.draft_saved.get_untracked().is_empty()
        || !state.pending_drafts.get_untracked().is_empty()
        || !matches!(state.draft_storage.get_untracked(), "memory" | "saved")
    {
        return false;
    }
    state.draft.revise(|draft| *draft = stored.to_owned());
    // Retained state is not a durable acknowledgement. The ordinary composer
    // writer must still capture and await this exact recovered value.
    state.draft_storage.revise(|status| *status = "memory");
    true
}

fn restore_hydrated_composer_draft(
    context: &crate::presentation::InksonContext,
    target: &ComposerTarget,
    state: ComposerState,
    generation: u64,
) {
    if !composer_session_matches(context, target, generation) {
        return;
    }
    let stored = context.state_store.read(|store| {
        (store.active_authority().as_ref() == Some(&target.authority))
            .then(|| {
                store.with_unoverlaid_account_fields(|cached| {
                    cached
                        .composer_drafts
                        .get(target.device_id.as_str())
                        .and_then(|realms| realms.get(&target.realm_id))
                        .and_then(|strands| strands.get(&target.strand_id))
                        .cloned()
                })
            })
            .flatten()
    });
    if let Some(stored) = stored {
        restore_untouched_composer_draft(state, &stored);
    }
}

fn composer_state(
    context: &Rc<crate::presentation::InksonContext>,
    target: ComposerTarget,
) -> glory::ui::Result<ComposerState> {
    let scope = context.state_scope().ok_or(glory::ui::Error::Gone)?;
    context.chat_state.install(context);
    let generation = context.session_generation.get_untracked();
    if let Some(mut state) = context
        .chat_state
        .drafts
        .get_untracked()
        .get(&target)
        .copied()
    {
        if state.session_generation != generation {
            state.session_generation = generation;
            context.chat_state.drafts.revise(|drafts| {
                drafts.insert(target.clone(), state);
            });
        }
        restore_hydrated_composer_draft(context, &target, state, generation);
        return Ok(state);
    }
    let restored = if composer_session_matches(context, &target, generation) {
        #[cfg(target_arch = "wasm32")]
        let ready = crate::secure_key_store::wasm_secure_store_ready();
        #[cfg(not(target_arch = "wasm32"))]
        let ready = true;
        if ready {
            let secure = crate::secure_key_store::default_secure_key_store("inkson");
            context.state_store.write(|store| {
                if store.active_authority().as_ref() != Some(&target.authority) {
                    return None;
                }
                if let Err(error) =
                    store.hydrate_e2ee_plaintext_cache_with_secure_store(secure.as_ref())
                {
                    tracing::warn!(?error, "composer secure-cache hydration failed");
                    return None;
                }
                Some(store.composer_draft(&target.device_id, &target.realm_id, &target.strand_id))
            })
        } else {
            None
        }
    } else {
        None
    };
    let state = ComposerState {
        strand_id: scope.cage(target.strand_id.clone()),
        session_generation: context.session_generation.get_untracked(),
        draft: scope.cage(restored.clone().unwrap_or_default()),
        draft_storage: scope.cage(if restored.is_some() {
            "saved"
        } else {
            "memory"
        }),
        draft_saved: scope.cage(restored.unwrap_or_default()),
        draft_edited: scope.cage(false),
        pending_drafts: scope.cage(std::collections::BTreeMap::new()),
        reply_to_message: scope.cage(None),
        editing_message: scope.cage(None),
        edit_draft: scope.cage(String::new()),
        compose_dragover: scope.cage(false),
        compose_upload_status: scope.cage(String::new()),
        compose_upload_failed: scope.cage(false),
        attachments: scope.cage(Vec::new()),
        attachment_target_key: scope.cage(String::new()),
        attachment_target_revision: scope.cage(0),
        attachment_upload_revision: scope.cage(0),
        message_context_menu: scope.cage(None),
        status_msg: scope.cage(String::new()),
        redact_confirm: scope.cage(None),
        reaction_picker: scope.cage(None),
        mention_picker_state: scope.cage(crate::messaging::mentions::MentionPickerState::new()),
        attachment_menu_open: scope.cage(false),
        poll_draft: scope.cage(None),
        latest_read_cursor: scope.cage(String::new()),
        viewport_message: scope.cage(None),
    };

    context.chat_state.last_seen.revise(|seen| {
        seen.insert(target.clone(), (generation, state.draft.get_untracked()));
    });
    context.chat_state.drafts.revise(|drafts| {
        drafts.insert(target, state);
    });
    Ok(state)
}

pub(super) fn install_composer_persistence(
    scope: &Scope,
    weak: std::rc::Weak<crate::presentation::InksonContext>,
) {
    scope.effect(move || {
        let Some(context) = weak.upgrade() else {
            return;
        };
        let pool = &context.chat_state;
        // Protected fields can hydrate after a target entered the pool. A
        // store wake must reconcile that existing view without a route rebind.
        let _ = context.state_revision.get();
        let generation = context.session_generation.get();
        let account = context.active_account.get();
        for (target, state) in pool.drafts.get() {
            if state.session_generation != generation
                || !account.as_ref().is_some_and(|account| {
                    account.authority == target.authority && account.device_id == target.device_id
                })
            {
                continue;
            }
            restore_hydrated_composer_draft(&context, &target, state, generation);
            let draft = state.draft.get();
            let inflight = state.pending_drafts.get();
            let durable = if draft.is_empty() {
                inflight.values().next_back().cloned().unwrap_or_default()
            } else {
                draft
            };
            let value = (generation, durable);
            if pool.last_seen.get_untracked().get(&target) == Some(&value) {
                continue;
            }
            state.draft_storage.revise(|status| *status = "saving");
            pool.last_seen.revise(|seen| {
                seen.insert(target.clone(), value.clone());
            });
            match context
                .state_store
                .read(|store| store.capture_e2ee_cache_write_intent(&target.realm_id))
            {
                Ok(intent) => {
                    pool.pending.revise(|pending| {
                        pending.insert(target, (value.0, value.1, intent));
                    });
                }
                Err(error) => {
                    tracing::warn!(?error, "composer intent provenance unavailable");
                    state.draft_storage.revise(|status| *status = "error");
                }
            }
        }
        if pool.running.get_untracked() || pool.pending.get_untracked().is_empty() {
            return;
        }
        pool.running.revise(|running| *running = true);
        let worker = context.clone();
        super::task::chat_task(context, async move {
            loop {
                let next = worker
                    .chat_state
                    .pending
                    .revise(|pending| pending.pop_first());
                let Some((target, (generation, draft, intent))) = next else {
                    break;
                };
                if !composer_session_matches(&worker, &target, generation) {
                    continue;
                }
                let result: anyhow::Result<()> = async {
                    #[cfg(target_arch = "wasm32")]
                    anyhow::ensure!(
                        crate::secure_key_store::wasm_secure_store_ready(),
                        "encrypted storage is unavailable"
                    );
                    let secure = crate::secure_key_store::default_secure_key_store("inkson");
                    let write = worker.state_store.write(|store| -> anyhow::Result<_> {
                        store.validate_e2ee_cache_write_intent(&intent, &target.realm_id)?;
                        store.hydrate_e2ee_plaintext_cache_with_secure_store(secure.as_ref())?;
                        store.prepare_composer_draft_write_captured(
                            &target.authority,
                            &target.device_id,
                            &target.realm_id,
                            &target.strand_id,
                            draft.clone(),
                        )
                    })?;
                    crate::state::LocalStateStore::persist_captured_e2ee_cache_write_durable(
                        secure.as_ref(),
                        write,
                    )
                    .await
                }
                .await;
                if !composer_session_matches(&worker, &target, generation)
                    || worker.chat_state.last_seen.get_untracked().get(&target)
                        != Some(&(generation, draft.clone()))
                {
                    continue;
                }
                if let Some(state) = worker
                    .chat_state
                    .drafts
                    .get_untracked()
                    .get(&target)
                    .copied()
                {
                    match result {
                        Ok(()) => {
                            state.draft_saved.revise(|value| *value = draft);
                            state.draft_storage.revise(|status| *status = "saved");
                        }
                        Err(error) => {
                            tracing::warn!(?error, "composer draft durable write failed");
                            state.draft_storage.revise(|status| *status = "error");
                        }
                    }
                }
            }
            worker.chat_state.running.revise(|running| *running = false);
        });
    });
}

#[cfg(test)]
mod controller_context_tests;

#[cfg(test)]
pub(super) fn chat_controller(
    _scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    selected_realm_id: &str,
    initial_strand_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
) -> glory::ui::Result<ChatController> {
    chat_controller_for_initial_target(
        _scope,
        context,
        selected_realm_id,
        initial_strand_id,
        authority,
        device_id,
        true,
    )
}

/// Ordinary discussion selection survives changes to the projected default.
/// Embedded and Direct surfaces retain their route-pinned initial target.
pub(super) fn chat_controller_for_initial_target(
    _scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    selected_realm_id: &str,
    initial_strand_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    pinned: bool,
) -> glory::ui::Result<ChatController> {
    let root_scope = context.state_scope().ok_or(glory::ui::Error::Gone)?;
    let scope = &root_scope;
    let initial_default_channel = (!selected_realm_id.trim().is_empty())
        .then(|| discussion_channel_for_strand(initial_strand_id))
        .flatten();
    let initial_selected_channel = initial_default_channel
        .as_ref()
        .map(|channel| channel.strand_id.clone())
        .unwrap_or_default();
    let initial_channels = initial_default_channel
        .clone()
        .into_iter()
        .collect::<Vec<_>>();
    let target = CommonTarget::for_initial_target(
        authority,
        device_id,
        selected_realm_id,
        initial_strand_id,
        pinned,
    );
    let revision = context.chat_state.revision();
    let cached = context
        .chat_state
        .controllers
        .borrow()
        .get(&target)
        .copied();
    if let Some(mut cached) = cached {
        if cached.revision != revision {
            cached
                .controller
                .selected_channel
                .revise(|value| *value = initial_selected_channel);
            cached
                .controller
                .channels
                .revise(|value| *value = initial_channels);
            cached.revision = revision;
            context
                .chat_state
                .controllers
                .borrow_mut()
                .insert(target, cached);
        }
        return Ok(cached.controller);
    }
    let selected_channel = scope.cage(initial_selected_channel);
    let selection_key = scope.cage((String::new)());
    let selection_revision = scope.cage(0_u64);
    let key = format!(
        "{authority:?}|{device_id}|{selected_realm_id}|{}",
        selected_channel.get()
    );
    if selection_key.get_untracked() != key {
        {
            let next_value = key;
            selection_key.revise(|value| *value = next_value);
        };
        let revision = selection_revision.get_untracked().wrapping_add(1);
        {
            let next_value = revision;
            selection_revision.revise(|value| *value = next_value);
        };
    }
    let composer = composer_state(
        &context,
        ComposerTarget {
            authority: authority.clone(),
            device_id: device_id.clone(),
            realm_id: selected_realm_id.to_owned(),
            strand_id: selected_channel.get(),
        },
    )?;
    let controller = ChatController {
        channels: scope.cage(initial_channels),
        selected_channel,
        messages: scope.cage((Vec::<ChatMessage>::new)()),
        draft: composer.draft,
        draft_strand_id: composer.strand_id,
        draft_storage: composer.draft_storage,
        draft_saved: composer.draft_saved,
        draft_edited: composer.draft_edited,
        pending_drafts: composer.pending_drafts,
        typing_throttle: crate::perf::typing_throttle(scope, 3_000, 4_000),
        compose_dragover: composer.compose_dragover,
        compose_upload_status: composer.compose_upload_status,
        compose_upload_failed: composer.compose_upload_failed,
        attachments: composer.attachments,
        attachment_target_key: composer.attachment_target_key,
        attachment_target_revision: composer.attachment_target_revision,
        attachment_upload_revision: composer.attachment_upload_revision,
        selection_revision,
        shared_pins: scope.cage((Vec::<SharedMessagePin>::new)()),
        private_saved_targets: scope.cage((std::collections::BTreeSet::<String>::new)()),
        private_saved_account_data: scope
            .cage((std::collections::BTreeMap::<String, serde_json::Value>::new)()),
        message_context_menu: composer.message_context_menu,
        new_channel_name: scope.cage((String::new)()),
        new_channel_topic: scope.cage((String::new)()),
        new_channel_create_card: scope.cage(false),
        create_dialog_open: scope.cage(false),
        strand_watch_level: scope.cage(WatchLevel::All),
        strand_watch_current: scope.cage(None),
        strand_watch_pending: scope.cage(false),
        strand_watch_queued: scope.cage(false),
        strand_watch_request: scope.cage(0),
        strand_watch_refresh: scope.cage((WatchRefreshQueue::default)()),
        watch_level_menu_open: scope.cage(false),
        status_msg: composer.status_msg,
        queued_outbound_local_operation_ids: scope
            .cage((std::collections::BTreeSet::<String>::new)()),
        is_online: scope.cage((navigator_online)()),
        reply_to_message: composer.reply_to_message,
        editing_message: composer.editing_message,
        edit_draft: composer.edit_draft,
        redact_confirm: composer.redact_confirm,
        reaction_picker: composer.reaction_picker,
        initial_sync_requested: scope.cage(false),
        initial_sync_finished: scope.cage(false),
        mention_picker_state: composer.mention_picker_state,
        owned_agent_slugs: scope.cage((std::collections::BTreeMap::<String, String>::new)()),
        owned_agent_sync_key_seen: scope.cage((String::new)()),
        agent_participation_visibility: scope
            .cage((std::collections::BTreeMap::<String, bool>::new)()),
        agent_participation_sync_key_seen: scope.cage((String::new)()),
        attachment_menu_open: composer.attachment_menu_open,
        poll_draft: composer.poll_draft,
        poll_cards: scope.cage((Vec::<crate::messaging::polls::PollCard>::new)()),
        typing_actors: scope.cage((Vec::<String>::new)()),
        typing_next_expires_at_ms: scope.cage(None),
        presence_states: scope.cage((std::collections::BTreeMap::<String, String>::new)()),
        presence_labels: scope.cage((std::collections::BTreeMap::<String, String>::new)()),
        presence_status_messages: scope.cage((std::collections::BTreeMap::<String, String>::new)()),
        presence_sync_key_seen: scope.cage((String::new)()),
        presence_announce_key_seen: scope.cage((String::new)()),
        presence_heartbeat_tick: scope.cage(0),
        latest_read_cursor: composer.latest_read_cursor,
        viewport_message: composer.viewport_message,
        blocked_show_anyway: scope.cage((std::collections::BTreeSet::<String>::new)()),
        account_display_name: scope.cage((String::new)()),
        sidecar_send_pending: scope.cage(false),
        sidecar_route_pending: scope.cage(false),
        sidecar_enrollment: scope.cage(None),
        member_handle_fetching: scope.cage((std::collections::BTreeSet::new)()),
    };
    context.chat_state.controllers.borrow_mut().insert(
        target,
        CachedChatController {
            controller,
            revision,
        },
    );
    Ok(controller)
}

#[cfg(test)]
mod composer_target_tests;
