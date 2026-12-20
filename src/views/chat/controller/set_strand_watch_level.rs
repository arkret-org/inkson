use super::*;

impl ChatController {
    /// Read the real preimage immediately before signing; never fold raw watch Events.
    pub fn set_strand_watch_level(
        mut self,
        base_url: String,
        api_token: String,
        request: crate::watch_observation::StrandWatchTarget,
        level: Option<arkret_sdk::StrandWatchLevel>,
    ) {
        if self.strand_watch_pending.get_untracked()
            || self
                .strand_watch_current
                .get_untracked()
                .as_ref()
                .is_none_or(|current| current.validate_for_request(&request).is_err())
        {
            return;
        }
        let Some(target) =
            WatchRefreshTarget::capture(base_url.clone(), api_token.clone(), request.clone())
        else {
            self.clear_strand_watch_observation();
            return;
        };
        let mut queue = self.strand_watch_refresh.get_untracked().clone();
        let Some(ticket) = queue.begin_write(&target) else {
            return;
        };
        {
            let next_value = queue;
            self.strand_watch_refresh
                .revise(|value| *value = next_value);
        };
        {
            let next_value = true;
            self.strand_watch_pending
                .revise(|value| *value = next_value);
        };
        {
            let next_value = false;
            self.watch_level_menu_open
                .revise(|value| *value = next_value);
        };
        super::super::task::dispatch(async move {
            let result =
                crate::transport::auth::with_authed_sdk_client(
                    &base_url,
                    api_token.clone(),
                    |http| {
                        let request = request.clone();
                        async move {
                            crate::transport::strand_watch::write(&http, &request, level).await
                        }
                    },
                )
                .await;
            self.finish_strand_watch_write(ticket, target, result);
        });
    }

    pub(super) fn finish_strand_watch_write(
        mut self,
        ticket: u64,
        target: WatchRefreshTarget,
        result: std::result::Result<
            crate::watch_observation::StrandWatchObservation,
            crate::transport::auth::ApiCallError,
        >,
    ) {
        let mut queue = self.strand_watch_refresh.get_untracked().clone();
        if !queue.finish_write(ticket, &target) {
            return;
        }
        {
            let next_value = queue;
            self.strand_watch_refresh
                .revise(|value| *value = next_value);
        };
        {
            let next_value = false;
            self.strand_watch_pending
                .revise(|value| *value = next_value);
        };
        if target.session.check_session_identity().is_err() {
            self.clear_strand_watch_observation();
            return;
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
                {
                    let next_value = crate::i18n::tr("chat.watch_level.saved");
                    self.status_msg.revise(|value| *value = next_value);
                };
            }
            result => {
                let queued = result.as_ref().err().is_some_and(|error| {
                    crate::event_submit::is_durably_queued_error(error.inner())
                });
                self.invalidate_strand_watch_observation(queued);
                {
                    let next_value = crate::i18n::tr(if queued {
                        "chat.watch_level.queued"
                    } else {
                        "chat.watch_level.failed"
                    });
                    self.status_msg.revise(|value| *value = next_value);
                };
                if !queued {
                    self.refresh_strand_watch(
                        target.base_url,
                        target.credential,
                        Some(target.request),
                    );
                }
            }
        }
    }

    /// Retry only the exact durable original; a current read never settles an
    /// unknown submission and this path never authors the selected level again.
    pub fn recover_strand_watch(
        mut self,
        base_url: String,
        credential: String,
        request: crate::watch_observation::StrandWatchTarget,
    ) {
        if self.strand_watch_pending.get_untracked() || !self.strand_watch_queued.get_untracked() {
            return;
        }
        let Some(target) =
            WatchRefreshTarget::capture(base_url.clone(), credential.clone(), request.clone())
        else {
            self.clear_strand_watch_observation();
            return;
        };
        let mut queue = self.strand_watch_refresh.get_untracked().clone();
        let Some(ticket) = queue.begin_write(&target) else {
            return;
        };
        {
            let next_value = queue;
            self.strand_watch_refresh
                .revise(|value| *value = next_value);
        };
        {
            let next_value = true;
            self.strand_watch_pending
                .revise(|value| *value = next_value);
        };
        {
            let next_value = false;
            self.watch_level_menu_open
                .revise(|value| *value = next_value);
        };
        super::super::task::dispatch(async move {
            let result = crate::transport::auth::with_authed_sdk_client(
                &base_url,
                credential,
                |http| async move {
                    crate::app::runtime_adapter::event_submitter(http.clone())
                        .recover_pending_strand_watch(&request)
                        .await?;
                    crate::transport::strand_watch::read(&http, &request).await
                },
            )
            .await;
            self.finish_strand_watch_write(ticket, target, result);
        });
    }
}
