use super::*;

impl ChatController {
    pub fn vote_poll(
        self,
        context: ChatCommandContext,
        message_id: String,
        poll_ref: arkret_sdk::MessageId,
        option_id: String,
    ) {
        {
            let next_value = "Preparing poll vote".to_owned();
            self.status_msg.revise(|value| *value = next_value);
        };
        let actor = arkret_sdk::ActorId::account(context.authority.clone());
        let vote_check = self
            .poll_cards
            .get()
            .iter()
            .find(|card| card.message_id == message_id)
            .ok_or_else(|| anyhow::anyhow!("poll projection is unavailable"))
            .and_then(|card| {
                let realm_id = arkret_sdk::RealmId::new(context.selected_realm_id.clone())?;
                let scope = arkret_sdk::ScopeRef::Realm { realm_id };
                anyhow::ensure!(
                    card.verified_scope.as_ref() == Some(&scope),
                    "poll belongs to another Realm"
                );
                super::super::poll_submission::verified_poll_response_heads(card, &poll_ref, &actor)
            });
        let response_heads = match vote_check {
            Ok(heads) => heads,
            Err(error) => {
                {
                    let next_value = format!("Poll vote refused: {error}");
                    self.status_msg.revise(|value| *value = next_value);
                };
                return;
            }
        };
        self.messages.revise(|values| {
            if let Some(message) = values.iter_mut().find(|message| message.id == message_id) {
                message.pending = true;
                message.failed = false;
                message.error = None;
            }
        });
        let protection = super::super::poll_submission::PollSubmissionContext {
            authority: context.authority.clone(),
            device_id: context.device_id.clone(),
        };
        let Some(state_store) = self.command_store() else {
            return;
        };
        let base_url = context.base_url;
        let realm_id = context.selected_realm_id;
        let strand_id = context.selected_channel_id;
        let actor = context.principal_id;
        let api_token = context.token.get();
        let mut messages = self.messages;
        let status_msg = self.status_msg;
        // The option Button can unmount when pending/projection state changes.
        // Keep the command with the chat controller that owns these signals.
        super::super::task::dispatch(async move {
            {
                let next_value = "Submitting poll vote".to_owned();
                status_msg.revise(|value| *value = next_value);
            };
            let result =
                crate::transport::auth::with_authed_api(&base_url, api_token, |api| async move {
                    let operation = crate::messaging::polls::build_poll_vote_op_with_heads_scoped(
                        &realm_id,
                        actor.as_str(),
                        &strand_id,
                        poll_ref.as_str(),
                        &[option_id],
                        response_heads.clone(),
                    )?;
                    super::super::poll_submission::submit_poll_operation(
                        &api,
                        state_store,
                        &protection,
                        &operation,
                        &realm_id,
                        &strand_id,
                        response_heads,
                    )
                    .await
                })
                .await;
            match result {
                Ok(_) => {
                    mark_message_command_succeeded(&mut messages, &message_id);
                    {
                        let next_value = "Poll vote sent".to_owned();
                        status_msg.revise(|value| *value = next_value);
                    };
                }
                Err(error) => {
                    let error = error.display();
                    mark_message_command_failed(
                        &mut messages,
                        &message_id,
                        format!("Poll vote failed: {error}"),
                    );
                    {
                        let next_value = format!("Poll vote failed: {error}");
                        status_msg.revise(|value| *value = next_value);
                    };
                }
            }
        });
    }

    /// Submit an already-built `ak.strand.create`, then adopt the Strand the
    /// server named.
    ///
    /// The Strand is named by its own create Event, so its id exists only once
    /// that Event is accepted; until then the write is known by its
    /// holder-local operation id.
    pub fn create_strand(
        self,
        base_url: String,
        api_token: String,
        wait_for: Option<String>,
        realm_id: String,
        operation: crate::operation::LocalOperation,
        draft: StrandCreateDraft,
    ) {
        let Some(state_store) = self.command_store() else {
            return;
        };
        let Ok(context) = crate::presentation::require_current_context() else {
            return;
        };
        let account = context.active_account.get_untracked();
        let generation = context.session_generation.get_untracked();
        let request_route = context.route.get_untracked();
        let frontier_state = draft.frontier_state;
        super::super::task::dispatch(async move {
            let api = match authed_api_with_sync(&base_url, api_token, wait_for) {
                Ok(api) => api,
                Err(error) => {
                    {
                        let next_value = format!("Invalid server URL: {error}");
                        self.status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
            };
            let submitted = match api.event_submitter() {
                Ok(sub) => sub.submit_sdk_event(&operation).await,
                Err(err) => Err(err),
            };
            let submitted = match submitted {
                Ok(submitted) => submitted,
                Err(error) => {
                    {
                        let next_value = format!("Strand create failed: {error}");
                        self.status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
            };
            if !context.session_matches(generation, &account) {
                return;
            }
            let strand_id = match arkret_sdk::EventId::new(submitted.event_id.clone()) {
                Ok(event_id) => arkret_sdk::StrandId::from_event_id(&event_id).into_string(),
                Err(error) => {
                    {
                        let next_value =
                            format!("Strand created but its accepted id is invalid: {error}");
                        self.status_msg.revise(|value| *value = next_value);
                    };
                    return;
                }
            };
            self.channels.revise(|value| {
                value.push(ChannelEntity {
                    strand_id: strand_id.clone(),
                    name: draft.title.clone(),
                    kind: "discussion".to_owned(),
                    category: draft.category.clone(),
                    topic: draft.topic.clone(),
                    unread: 0,
                    is_default: false,
                    is_private_sidecar: false,
                    security_encrypted: None,
                })
            });
            self.select_channel(strand_id.clone());
            {
                let next_value = submitted.event_id.clone();
                frontier_state.revise(|value| *value = next_value);
            };
            state_store.write(|store| {
                // Keep POST /events sync_token out of the persisted
                // account-subscribe cursor; the background sync loop must
                // resume only from /account/subscribe cursors.
                store.append_raw_operation(
                    operation.local_operation_id().to_string(),
                    Some(realm_id.clone()),
                    json!({
                        "strand_id": strand_id,
                        "kind": event_kind_str::STRAND_CREATE,
                        "write_state": "accepted",
                        "title": draft.title,
                        "category": draft.category,
                        "summary": draft.topic,
                        "create_card": draft.create_card,
                        "object": operation.payload()["object"].clone(),
                        "event_id": submitted.event_id,
                    }),
                );
            });
            {
                let next_value = "Strand created".to_owned();
                self.status_msg.revise(|value| *value = next_value);
            };
            {
                let next_value = String::new();
                self.new_channel_name.revise(|value| *value = next_value);
            };
            {
                let next_value = String::new();
                self.new_channel_topic.revise(|value| *value = next_value);
            };
            {
                let next_value = false;
                self.new_channel_create_card
                    .revise(|value| *value = next_value);
            };
            {
                let next_value = false;
                self.create_dialog_open.revise(|value| *value = next_value);
            };
            if context.route.get_untracked() == request_route {
                context.replace_route(crate::routes::Route::ChatThread {
                    realm_id,
                    strand_id,
                });
            }
        });
    }

    pub(super) fn invalidate_strand_watch_observation(&mut self, queued: bool) {
        {
            let next_value = None;
            self.strand_watch_current
                .revise(|value| *value = next_value);
        };
        {
            let next_value = queued;
            self.strand_watch_queued.revise(|value| *value = next_value);
        };
        {
            let next_value = false;
            self.watch_level_menu_open
                .revise(|value| *value = next_value);
        };
    }

    pub(super) fn clear_strand_watch_observation(&mut self) {
        self.invalidate_strand_watch_observation(false);
    }

    pub fn strand_watch_write_pending(&self) -> bool {
        self.strand_watch_refresh.get().write.is_some()
    }

    pub fn strand_watch_read_running(&self) -> bool {
        self.strand_watch_refresh.get().running
    }

    pub fn strand_watch_target_is_current(
        &self,
        base_url: &str,
        credential: &str,
        request: &crate::watch_observation::StrandWatchTarget,
    ) -> bool {
        self.strand_watch_refresh
            .get()
            .latest
            .as_ref()
            .is_some_and(|(_, target)| {
                target.base_url == base_url
                    && target.credential == credential
                    && &target.request == request
                    && target.session.check_session_identity().is_ok()
            })
    }

    /// Same-target background reads retain only a validated presentation. Each
    /// write still obtains a fresh authenticated preimage in transport::write.
    pub fn refresh_strand_watch(
        mut self,
        base_url: String,
        api_token: String,
        request: Option<crate::watch_observation::StrandWatchTarget>,
        cell: Option<Option<arkret_wire::CurrentState>>,
    ) {
        let sequence = self.strand_watch_request.get_untracked().wrapping_add(1);
        let target =
            request.and_then(|request| WatchRefreshTarget::capture(base_url, api_token, request));
        let mut queue = self.strand_watch_refresh.get_untracked().clone();
        let valid_display = target.as_ref().is_some_and(|target| {
            self.strand_watch_current
                .get_untracked()
                .as_ref()
                .is_some_and(|current| current.validate_for_request(&target.request).is_ok())
        });
        if !queue.needs_read(target.as_ref(), cell, valid_display) {
            return;
        }
        let queued = self.strand_watch_queued.get_untracked()
            && self.strand_watch_current.get_untracked().is_none();
        if !queue.may_retain_presentation(target.as_ref(), valid_display, queued) {
            self.clear_strand_watch_observation();
        }
        {
            let next_value = sequence;
            self.strand_watch_request
                .revise(|value| *value = next_value);
        };
        let start = queue.enqueue(target.map(|target| (sequence, target)));
        {
            let next_value = queue.pending(
                self.strand_watch_current.get_untracked().is_some(),
                self.strand_watch_queued.get_untracked(),
            );
            self.strand_watch_pending
                .revise(|value| *value = next_value);
        };
        {
            let next_value = queue;
            self.strand_watch_refresh
                .revise(|value| *value = next_value);
        };
        if !start {
            return;
        }
        // One owner-scoped worker drains the latest read. Its publication fence
        // is invalidated before a write; it never settles the write's ticket.
        super::super::task::dispatch(async move {
            let mut attempted_target = None;
            let mut attempts = 0u32;
            let mut backoff = garth::RetrySchedule::new(
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(4),
            );
            loop {
                let queue = self.strand_watch_refresh.get_untracked().clone();
                if queue.write.is_some() {
                    break;
                }
                let Some((sequence, target)) = queue.latest else {
                    break;
                };
                let publication = queue.publication;
                if target.session.check_session_identity().is_err() {
                    self.clear_strand_watch_observation();
                    break;
                }
                if attempted_target.as_ref() != Some(&target) {
                    attempted_target = Some(target.clone());
                    attempts = 0;
                    backoff.reset();
                }
                attempts += 1;
                let request = target.request.clone();
                let result =
                    crate::transport::auth::with_authed_sdk_client(
                        &target.base_url,
                        target.credential.clone(),
                        |http| async move {
                            crate::transport::strand_watch::read(&http, &request).await
                        },
                    )
                    .await;
                let queue = self.strand_watch_refresh.get_untracked().clone();
                if !queue.may_publish(sequence, publication, &target) {
                    // A newer benign read does not erase a known failure for
                    // this same session/cell. A pre-write or retired-target
                    // read, however, cannot invalidate its successor's state.
                    if queue.read_owns_target(publication, &target)
                        && let Err(error) = &result
                    {
                        self.invalidate_strand_watch_observation(
                            crate::event_submit::is_durably_queued_error(error.inner()),
                        );
                    }
                    continue;
                }
                if target.session.check_session_identity().is_err() {
                    self.clear_strand_watch_observation();
                    break;
                }
                match result {
                    Ok(current) if current.validate_for_request(&target.request).is_ok() => {
                        {
                            let next_value = false;
                            self.strand_watch_queued.revise(|value| *value = next_value);
                        };
                        {
                            let next_value = super::super::watch_level_from_wire(
                                crate::transport::strand_watch::current_level(&current),
                            );
                            self.strand_watch_level.revise(|value| *value = next_value);
                        };
                        {
                            let next_value = Some(current);
                            self.strand_watch_current
                                .revise(|value| *value = next_value);
                        };
                        break;
                    }
                    Ok(_) => {
                        self.clear_strand_watch_observation();
                        break;
                    }
                    Err(error) => {
                        // Even a retryable read failure invalidates the old display.
                        let queued = crate::event_submit::is_durably_queued_error(error.inner());
                        self.invalidate_strand_watch_observation(queued);
                        if queued {
                            {
                                let next_value = crate::i18n::tr("chat.watch_level.queued");
                                self.status_msg.revise(|value| *value = next_value);
                            };
                        }
                        tracing::warn!(error = %error.display_diagnostic(), attempt = attempts,
                            "self watch current observation failed");
                        let Some(delay) =
                            watch_read_retry_delay(error.inner(), attempts, &mut backoff)
                        else {
                            break;
                        };
                        crate::runtime_helpers::sleep_for(delay).await;
                    }
                }
            }
            let mut queue = self.strand_watch_refresh.get_untracked().clone();
            {
                let next_value = queue.finish_read();
                self.strand_watch_pending
                    .revise(|value| *value = next_value);
            };
            {
                let next_value = queue;
                self.strand_watch_refresh
                    .revise(|value| *value = next_value);
            };
        });
    }
}
