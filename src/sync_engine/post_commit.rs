use super::*;

impl InksonAccountProjector {
    /// Product work that runs after the frame is durable.
    ///
    /// Invite-delivery recovery, MLS reconciliation, calls and to-device
    /// acknowledgement are not covered WebSocket operations, so they always use
    /// the canonical HTTPS client the rail keeps.
    pub(super) fn post_commit<'a>(
        &'a self,
        response: &'a AccountFrameStep,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = garth::Result<()>> + 'a>> {
        crate::runtime::boxed_future_from(|| async move {
            let http = self.transport.http().http();
            if !self
                .drain_durable_outbound(
                    changed_device_accounts(&response.device_lists())
                        .contains(&self.ctx.account.authority),
                )
                .await?
            {
                return Ok(());
            }

            let agent_evidence_changed =
                crate::identity::agent_signer_evidence::prefetch_durable_historical_agent_keys(
                    http,
                    &self.ctx.state_store,
                )
                .await;

            // A durable frame can contain only batch context. Product projection
            // remains delta-driven after the outbound retry pass above.
            if response.is_empty() {
                crate::runtime::boxed_future_from(|| self.reconcile_mls_scopes(response)).await;
                if agent_evidence_changed {
                    refresh_projection_events_from_sync_response(response, &self.ctx);
                }
                return Ok(());
            }
            let api = TransportClient::from_http(
                http.clone(),
                crate::transport::RequestContext::new(self.ctx.token.get()),
            );
            if agent_evidence_changed {
                refresh_projection_events_from_sync_response(response, &self.ctx);
            }
            crate::runtime::boxed_future_from(|| {
                prefetch_member_identity_proof_keys(&api, response, self.ctx.state_store.clone())
            })
            .await;
            crate::runtime::boxed_future_from(|| self.process_device_queue(&api, Some(response)))
                .await?;

            crate::runtime::boxed_future_from(|| self.reconcile_mls_scopes(response)).await;
            Ok(())
        })
    }

    pub(super) fn notify_device_consumers(&self) {
        if self.fence() {
            self.ctx
                .projection_sink
                .projection(ClientProjectionEvent::DeviceQueue {
                    pending: self
                        .ctx
                        .state_store
                        .read(|store| store.load().to_device_inbox.len()),
                });
        }
    }

    pub(super) fn delivery_failure(&self, failure: RecipientJournalError) -> garth::Error {
        match failure {
            RecipientJournalError::Full(_) => {
                self.notify_device_consumers();
                garth::Error::Storage(failure.to_string())
            }
            RecipientJournalError::Storage(_) => garth::Error::Storage(failure.to_string()),
            RecipientJournalError::Conflict(_) | RecipientJournalError::Invalid(_) => {
                garth::Error::Protocol(failure.to_string())
            }
        }
    }

    pub(super) async fn process_device_queue(
        &self,
        api: &TransportClient,
        response: Option<&AccountFrameStep>,
    ) -> garth::Result<()> {
        use std::sync::atomic::Ordering;
        self.pending_device_pull.store(true, Ordering::Relaxed);
        let result = process_to_device_delivery(api, response, self).await;
        match result {
            Ok(()) => {
                self.pending_device_pull.store(false, Ordering::Relaxed);
                self.notify_device_consumers();
                Ok(())
            }
            Err(error) => match error.downcast::<RecipientJournalError>() {
                Ok(failure) => Err(self.delivery_failure(failure)),
                Err(error) => {
                    let detail = error.to_string();
                    self.defer(error)?;
                    Err(garth::Error::Http(detail))
                }
            },
        }
    }

    /// Retry durable sends only while the account and local device remain current.
    pub(super) async fn drain_durable_outbound(
        &self,
        device_view_changed: bool,
    ) -> garth::Result<bool> {
        let http = self.transport.http().http();
        if !self.fence() {
            return Ok(false);
        }
        if self
            .ctx
            .state_store
            .read(LocalStateStore::local_device_refresh_pending)
            || device_view_changed
        {
            match self.refresh_local_device_view(http).await {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(error) => {
                    self.defer(error)?;
                    return Ok(false);
                }
            }
        }
        let submitter = crate::event_submit::EventSubmitter::new(http.clone())
            .with_state_store(self.ctx.state_store.clone());
        if let Err(error) = crate::runtime::boxed_future_from(|| submitter.drain_outbound()).await {
            tracing::debug!(?error, "account checkpoint deferred durable outbound drain");
        }
        if let Err(error) =
            crate::runtime::boxed_future_from(|| submitter.drain_mls_outbound()).await
        {
            tracing::debug!(?error, "account checkpoint deferred MLS outbound drain");
        }

        Ok(true)
    }

    pub(super) async fn reconcile_mls_scopes(&self, response: &AccountFrameStep) {
        // Momentary Signal deltas cannot create MLS removal obligations. A
        // previously discovered PendingMlsBinding does need a retry on a later
        // bounded poll, however, even when that poll carries no new durable
        // Realm delta (for example after a transient proof fetch failure).
        let realm_ids = self
            .ctx
            .state_store
            .read(|store| scope_rotate_realm_ids(response, store));
        if !realm_ids.is_empty()
            || removal_schedule_lock(&self.removal_schedule)
                .is_some_and(|schedule| schedule.has_pending())
        {
            crate::runtime::boxed_future_from(|| {
                run_realm_membership_removal_pass(
                    self.transport.http().http(),
                    self.start_generation,
                    self.generation.clone(),
                    &self.ctx,
                    &realm_ids,
                    &self.removal_schedule,
                )
            })
            .await;
            // This remains an opportunistic durability pass, driven by new
            // durable Realm work or an explicit pending reconciliation.
            crate::runtime::boxed_future_from(|| {
                run_idle_self_update_pass(self.start_generation, self.generation.clone(), &self.ctx)
            })
            .await;
        }
    }

    /// `Ok(false)` means the run is no longer current and the caller returns.
    pub(super) async fn refresh_local_device_view(
        &self,
        http: &arkret_sdk::http_client::Client,
    ) -> anyhow::Result<bool> {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        self.rotate_captured_transport_for_test(http).await?;
        let viewer = http.account_viewer().await?;
        if !self.fence() {
            return Ok(false);
        }
        anyhow::ensure!(
            viewer.principal_id == self.ctx.principal_id,
            "account viewer principal mismatch"
        );
        for device in &viewer.devices {
            device.validate()?;
        }
        if device_summary_revokes_local_device(
            &viewer,
            &self.ctx.account.authority,
            &self.ctx.device_id,
        ) {
            self.ctx
                .state_store
                .write(LocalStateStore::clear_device_scoped);
            rotate_live_device_id_after_revocation(&self.ctx.live_device_id);
            self.ctx
                .session
                .invalidate("this device was revoked by its Station");
            self.control.cancel();
            return Ok(false);
        }
        refresh_local_device_authoring_authority(http, &self.ctx).await?;
        self.ctx
            .state_store
            .write(|store| store.set_local_device_refresh_pending(false));
        Ok(true)
    }

    /// Only the explicitly opted-in joint bundle contains this one-shot fault.
    /// Pause after capturing `http`, before its request/DPoP is constructed; the
    /// old transport then receives a genuine issuer-backed 401 after rotation.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    pub(super) async fn rotate_captured_transport_for_test(
        &self,
        http: &arkret_sdk::http_client::Client,
    ) -> anyhow::Result<()> {
        const HOOK: &str = "__inkson_captured_transport_rotation_v1";
        let Some(window) = web_sys::window() else {
            return Ok(());
        };
        if js_sys::Reflect::get(&window, &HOOK.into()).ok().as_ref()
            != Some(&wasm_bindgen::JsValue::TRUE)
        {
            return Ok(());
        }
        // Consume synchronously so concurrent readers cannot rotate twice.
        js_sys::Reflect::set(&window, &HOOK.into(), &wasm_bindgen::JsValue::FALSE)
            .map_err(|_| anyhow::anyhow!("could not consume the transport scheduling fault"))?;
        let generation = self.ctx.session.generation();
        let device = arkret_sdk::DeviceId::new(self.ctx.device_id.clone())?;
        let result = crate::identity::session_refresh::rotate_captured_transport_for_test(
            http.base_url().as_str(),
            &self.ctx.account.authority,
            &device,
        )
        .await;
        let evidence = match &result {
            Ok((previous, successor)) => serde_json::json!({
                "phase": "rotated_before_request",
                "predecessor_grant_id": previous,
                "successor_grant_id": successor,
                "account_id": self.ctx.account.authority,
                "device_id": device,
                "session_generation_before": generation,
                "session_generation_after": self.ctx.session.generation(),
            }),
            Err(_) => serde_json::json!({"phase": "rotation_failed"}),
        };
        js_sys::Reflect::set(
            &window,
            &HOOK.into(),
            &wasm_bindgen::JsValue::from_str(&evidence.to_string()),
        )
        .map_err(|_| anyhow::anyhow!("could not record the transport scheduling fault"))?;
        result?;
        anyhow::ensure!(
            self.active() && self.ctx.session.generation() == generation,
            "captured transport test outlived its account session"
        );
        Ok(())
    }

    /// Post-commit work is retried on the next bounded poll. A 401 retires
    /// this transport attempt so the outer runner can reacquire the shared
    /// session grant. Other typed terminal failures retain their existing gate.
    pub(super) fn defer(&self, error: anyhow::Error) -> garth::Result<()> {
        if let Some((status, envelope)) = crate::api_error::api_error_status_and_envelope(&error)
            && status == reqwest::StatusCode::UNAUTHORIZED
        {
            // Another task may have refreshed the grant after this transport
            // was created. Preserve the original typed denial for the outer
            // Unauthorized recovery path instead of clearing its successor.
            self.control.cancel();
            return Err(garth::Error::Api {
                status: status.as_u16(),
                error: Box::new(envelope.clone()),
                retry_after: None,
            });
        }
        if is_auth_expired_error(&error) || is_terminal_session_grant_error(&error) {
            self.ctx
                .session
                .invalidate_if_generation(self.session_generation, error.to_string());
            self.control.cancel();
            return Err(garth::Error::Http(error.to_string()));
        }
        tracing::debug!(error = %error, "account post-commit work deferred");
        Ok(())
    }
}
