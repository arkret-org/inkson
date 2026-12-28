use super::*;

impl ChatController {
    pub(super) fn command_store(self) -> Option<crate::presentation::SharedStateStore> {
        match crate::presentation::require_current_context() {
            Ok(context) => Some(context.state_store.clone()),
            Err(_) => {
                let _ = self
                    .status_msg
                    .try_revise(|status| *status = "The chat window is unavailable.".into());
                None
            }
        }
    }

    /// Retire operational projections after the pool fences and cancels work.
    /// Keep the allocated handles and the separately pooled composer drafts.
    pub(in super::super) fn retire_common_session(self) {
        macro_rules! clear { ($($field:ident),+ $(,)?) => { $(let _ = self.$field.try_revise(|value| value.clear());)+ }; }
        macro_rules! set {
            ($field:ident, $next:expr) => {
                let _ = self.$field.try_revise(|value| *value = $next);
            };
        }
        clear!(
            channels,
            selected_channel,
            messages,
            shared_pins,
            private_saved_targets,
            private_saved_account_data,
            new_channel_name,
            new_channel_topic,
            queued_outbound_local_operation_ids,
            owned_agent_slugs,
            owned_agent_sync_key_seen,
            agent_participation_visibility,
            agent_participation_sync_key_seen,
            poll_cards,
            typing_actors,
            presence_states,
            presence_labels,
            presence_status_messages,
            presence_sync_key_seen,
            presence_announce_key_seen,
            blocked_show_anyway,
            account_display_name,
            member_handle_fetching
        );
        set!(new_channel_create_card, false);
        set!(create_dialog_open, false);
        set!(strand_watch_level, WatchLevel::All);
        set!(strand_watch_current, None);
        set!(strand_watch_pending, false);
        set!(strand_watch_queued, false);
        set!(strand_watch_refresh, WatchRefreshQueue::default());
        set!(watch_level_menu_open, false);
        set!(is_online, navigator_online());
        set!(initial_sync_requested, false);
        set!(initial_sync_finished, false);
        set!(typing_next_expires_at_ms, None);
        set!(sidecar_send_pending, false);
        set!(sidecar_route_pending, false);
        set!(sidecar_enrollment, None);
        let _ = self
            .selection_revision
            .try_revise(|value| *value = value.wrapping_add(1));
        let _ = self
            .strand_watch_request
            .try_revise(|value| *value = value.wrapping_add(1));
        let _ = self
            .presence_heartbeat_tick
            .try_revise(|value| *value = value.wrapping_add(1));
        self.typing_throttle.retire_session();
    }

    pub(in super::super) fn for_strand(
        mut self,
        context: &Rc<crate::presentation::InksonContext>,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        realm: &str,
        strand: &str,
    ) -> glory::ui::Result<Self> {
        let composer = composer_state(
            context,
            ComposerTarget {
                authority: authority.clone(),
                device_id: device.clone(),
                realm_id: realm.to_owned(),
                strand_id: strand.to_owned(),
            },
        )?;
        self.draft = composer.draft;
        self.draft_strand_id = composer.strand_id;
        self.draft_storage = composer.draft_storage;
        self.draft_saved = composer.draft_saved;
        self.draft_edited = composer.draft_edited;
        self.pending_drafts = composer.pending_drafts;
        self.reply_to_message = composer.reply_to_message;
        self.editing_message = composer.editing_message;
        self.edit_draft = composer.edit_draft;
        self.compose_dragover = composer.compose_dragover;
        self.compose_upload_status = composer.compose_upload_status;
        self.compose_upload_failed = composer.compose_upload_failed;
        self.attachments = composer.attachments;
        self.attachment_target_key = composer.attachment_target_key;
        self.attachment_target_revision = composer.attachment_target_revision;
        self.attachment_upload_revision = composer.attachment_upload_revision;
        self.message_context_menu = composer.message_context_menu;
        self.status_msg = composer.status_msg;
        self.redact_confirm = composer.redact_confirm;
        self.reaction_picker = composer.reaction_picker;
        self.mention_picker_state = composer.mention_picker_state;
        self.attachment_menu_open = composer.attachment_menu_open;
        self.poll_draft = composer.poll_draft;
        self.latest_read_cursor = composer.latest_read_cursor;
        self.viewport_message = composer.viewport_message;
        Ok(self)
    }

    pub fn select_channel(self, strand_id: String) {
        self.prepare_channel_switch(&strand_id);
        self.selected_channel.revise(|value| *value = strand_id);
    }

    pub(in super::super) fn prepare_channel_switch(self, next_strand: &str) {
        if self.selected_channel.get_untracked() != next_strand {
            self.selection_revision
                .revise(|value| *value = value.wrapping_add(1));
        }
        {
            let next_value = None;
            self.message_context_menu
                .revise(|value| *value = next_value);
        };
        {
            let next_value = None;
            self.reaction_picker.revise(|value| *value = next_value);
        };
    }

    pub fn draft_storage_status(self) -> &'static str {
        let status = self.draft_storage.get();
        let draft = self.draft.get();
        if status == "saved"
            && (self.draft_saved.get() != draft
                || (draft.is_empty() && !self.pending_drafts.get().is_empty()))
        {
            "saving"
        } else {
            status
        }
    }

    pub fn update_draft(self, draft: String) {
        self.draft_edited.revise(|edited| *edited = true);
        {
            let next_value = draft;
            self.draft.revise(|value| *value = next_value);
        };
    }

    pub fn begin_reply(self, message_id: String) {
        {
            let next_value = Some(message_id);
            self.reply_to_message.revise(|value| *value = next_value);
        };
        {
            let next_value = None;
            self.editing_message.revise(|value| *value = next_value);
        };
        {
            let next_value = String::new();
            self.edit_draft.revise(|value| *value = next_value);
        };
        {
            let next_value = None;
            self.message_context_menu
                .revise(|value| *value = next_value);
        };
    }

    pub fn begin_edit(self, message_id: String, body: String) {
        {
            let next_value = Some(message_id);
            self.editing_message.revise(|value| *value = next_value);
        };
        {
            let next_value = body;
            self.edit_draft.revise(|value| *value = next_value);
        };
        {
            let next_value = None;
            self.reply_to_message.revise(|value| *value = next_value);
        };
        {
            let next_value = None;
            self.message_context_menu
                .revise(|value| *value = next_value);
        };
    }

    pub fn toggle_reaction_picker(self, message_id: String) {
        let next = self
            .reaction_picker
            .get()
            .filter(|current| current != &message_id)
            .map(|_| message_id.clone())
            .or(Some(message_id));
        if self.reaction_picker.get() == next {
            {
                let next_value = None;
                self.reaction_picker.revise(|value| *value = next_value);
            };
        } else {
            {
                let next_value = next;
                self.reaction_picker.revise(|value| *value = next_value);
            };
        }
    }

    pub fn confirm_redaction(self, message_id: String) {
        {
            let next_value = Some(message_id);
            self.redact_confirm.revise(|value| *value = next_value);
        };
    }

    pub fn toggle_message_menu(self, message_id: String) {
        let next = (self.message_context_menu.get().as_deref() != Some(message_id.as_str()))
            .then_some(message_id);
        {
            let next_value = next;
            self.message_context_menu
                .revise(|value| *value = next_value);
        };
    }

    pub fn close_message_menu(self) {
        {
            let next_value = None;
            self.message_context_menu
                .revise(|value| *value = next_value);
        };
    }

    pub fn show_blocked_message(self, message_id: String) {
        self.blocked_show_anyway
            .revise(|value| value.insert(message_id));
    }

    pub fn close_poll(self, context: ChatCommandContext, poll_ref: arkret_sdk::MessageId) {
        let actor = arkret_sdk::ActorId::account(context.authority.clone());
        let checked = || -> anyhow::Result<_> {
            let scope = arkret_sdk::ScopeRef::realm(arkret_sdk::RealmId::new(
                context.selected_realm_id.clone(),
            )?);
            let strand_id = arkret_sdk::StrandId::new(context.selected_channel_id.clone())?;
            let cards = self.poll_cards.get();
            let card = cards
                .iter()
                .find(|card| card.poll_ref.as_ref() == Some(&poll_ref))
                .ok_or_else(|| anyhow::anyhow!("accepted poll is unavailable"))?;
            anyhow::ensure!(
                card.creator.as_ref() == Some(&actor)
                    && card.verified_scope.as_ref() == Some(&scope)
                    && card.strand_id.as_ref() == Some(&strand_id)
                    && !card.closed
                    && !card.provisional,
                "poll is outside the active discussion or cannot be closed by this account"
            );
            Ok((scope, strand_id))
        };
        let (scope, strand_id) = match checked() {
            Ok(target) => target,
            Err(error) => {
                self.status_msg
                    .revise(|value| *value = format!("Poll close refused: {error}"));
                return;
            }
        };
        let Some(state_store) = self.command_store() else {
            return;
        };
        let protection = super::super::poll_submission::PollSubmissionContext {
            authority: context.authority,
            device_id: context.device_id,
        };
        let api_token = context.token.get();
        let status_msg = self.status_msg;
        super::super::task::dispatch(async move {
            status_msg.revise(|value| *value = "Submitting poll close".to_owned());
            let result = crate::transport::auth::with_authed_api(
                &context.base_url,
                api_token,
                |api| async move {
                    super::super::poll_submission::submit_poll_close(
                        &api,
                        state_store,
                        &protection,
                        scope,
                        strand_id,
                        poll_ref,
                    )
                    .await
                },
            )
            .await;
            status_msg.revise(|value| {
                *value = match result {
                    Ok(()) => String::new(),
                    Err(error) => format!("Poll close failed: {}", error.display()),
                }
            });
        });
    }

    pub fn update_edit_draft(self, content: String) {
        {
            let next_value = content;
            self.edit_draft.revise(|value| *value = next_value);
        };
    }

    pub fn cancel_edit(self) {
        {
            let next_value = None;
            self.editing_message.revise(|value| *value = next_value);
        };
    }

    pub fn cancel_redaction(self) {
        {
            let next_value = None;
            self.redact_confirm.revise(|value| *value = next_value);
        };
    }

    pub fn open_create_dialog(self) {
        {
            let next_value = true;
            self.create_dialog_open.revise(|value| *value = next_value);
        };
    }

    pub fn save_message_private(self, context: ChatCommandContext, target_ref: String) {
        let fence = crate::transport::auth::AuthoringSessionFence::capture();
        super::super::task::dispatch(async move {
            if let Ok(fence) = fence {
                self.save_message_private_after_stamp(context, target_ref, fence)
                    .await;
            }
        });
    }

    pub(super) async fn save_message_private_after_stamp(
        self,
        context: ChatCommandContext,
        target_ref: String,
        fence: crate::transport::auth::AuthoringSessionFence,
    ) {
        if fence.check().is_err()
            || !fence.belongs_to_account(&context.authority)
            || fence.signer.device_id() != Some(context.device_id.as_str())
        {
            return;
        }
        if self.private_saved_targets.get().contains(&target_ref) {
            {
                let next_value = None;
                self.message_context_menu
                    .revise(|value| *value = next_value);
            };
            return;
        }
        let namespace_key = match load_chat_productivity_namespace_key(&context.authority) {
            Ok(key) => key,
            Err(error) => {
                {
                    let next_value = format!("Private save failed: {error:#}");
                    self.status_msg.revise(|value| *value = next_value);
                };
                {
                    let next_value = None;
                    self.message_context_menu
                        .revise(|value| *value = next_value);
                };
                return;
            }
        };
        let hlc =
            match crate::signing_stamp::issue_station_scoped_hlc(&context.authority.station_id)
                .await
            {
                Ok(hlc) => hlc,
                Err(error) => {
                    {
                        let next_value = format!("Private save failed: {error:#}");
                        self.status_msg.revise(|value| *value = next_value);
                    };
                    {
                        let next_value = None;
                        self.message_context_menu
                            .revise(|value| *value = next_value);
                    };
                    return;
                }
            };
        if fence.check().is_err() {
            return;
        }
        let item = match chat_saved_account_data_item(&namespace_key, &target_ref, hlc.as_str()) {
            Ok(item) => item,
            Err(error) => {
                {
                    let next_value = format!("Private save failed: {error:#}");
                    self.status_msg.revise(|value| *value = next_value);
                };
                {
                    let next_value = None;
                    self.message_context_menu
                        .revise(|value| *value = next_value);
                };
                return;
            }
        };
        let account_data_value =
            match crate::account_data::saved_item_account_data_value(&item.value) {
                Ok(value) => value,
                Err(error) => {
                    {
                        let next_value = format!("Private save failed: {error:#}");
                        self.status_msg.revise(|value| *value = next_value);
                    };
                    {
                        let next_value = None;
                        self.message_context_menu
                            .revise(|value| *value = next_value);
                    };
                    return;
                }
            };
        let Some(state_store) = self.command_store() else {
            return;
        };
        if let Err(error) = state_store.write(|store| store.stage_saved_account_data_item(&item)) {
            {
                let next_value = format!("Private save failed: {error:#}");
                self.status_msg.revise(|value| *value = next_value);
            };
            {
                let next_value = None;
                self.message_context_menu
                    .revise(|value| *value = next_value);
            };
            return;
        }
        self.private_saved_targets
            .revise(|value| value.insert(target_ref.clone()));
        self.private_saved_account_data.revise(|value| {
            value.insert(item.account_data_key.clone(), account_data_value.clone())
        });
        {
            let next_value = None;
            self.message_context_menu
                .revise(|value| *value = next_value);
        };
        {
            let next_value = crate::i18n::tr("message.private_saved");
            self.status_msg.revise(|value| *value = next_value);
        };

        let base_url = context.base_url;
        let api_token = context.token.get();
        let wait_for = None;
        let key = item.account_data_key;
        let status_msg = self.status_msg;
        super::super::task::dispatch(async move {
            if fence.check().is_err() {
                return;
            }
            let result = match authed_api_with_sync(&base_url, api_token, wait_for)
                .and_then(|api| api.event_submitter())
            {
                Ok(submitter) => {
                    crate::transport::account::set_account_data(
                        &submitter,
                        &key,
                        account_data_value,
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                {
                    let next_value = format!(
                        "Private save stayed local: {}",
                        crate::api_error::display_user_facing(&error)
                    );
                    status_msg.revise(|value| *value = next_value);
                };
            }
        });
    }
}
