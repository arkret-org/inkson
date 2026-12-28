use super::*;

impl AgentAdminController {
    /// Refresh the directory and re-read the selection against the same session.
    pub(in super::super) fn refresh_agents(self, base: String, api_token: String) {
        let generation = self.context.session_generation.get_untracked();
        let account = self.context.active_account.get_untracked();
        let owner = self.owner.clone();
        let Self {
            agents,
            list_status,
            list_phase,
            refresh_epoch,
            ..
        } = self.clone();
        let request_epoch = (refresh_epoch.get_untracked()).saturating_add(1);
        refresh_epoch.revise(|value| {
            let next = request_epoch;
            *value = next;
        });
        if let Some(scope) = owner.upgrade() {
            list_phase.revise(|phase| *phase = AgentListPhase::Loading);
            list_status.revise(String::clear);
            {
                let _ = scope.owner().spawn(async move {
                    let current = || {
                        self.context.session_matches(generation, &account)
                            && refresh_epoch.is_alive()
                            && refresh_epoch.get_untracked() == request_epoch
                    };
                    crate::runtime_helpers::sleep_for(Duration::from_millis(1)).await;
                    if !current() {
                        return;
                    }
                    if api_token.trim().is_empty() {
                        list_phase.revise(|phase| *phase = AgentListPhase::SignInRequired);
                        list_status.revise(|value| *value = "Sign in to load your agents.".into());
                        return;
                    }
                    let response =
                        with_authed_sdk_client(&base, api_token.clone(), |http| async move {
                            garth::agent_runtime::owned_agents(&http)
                                .await
                                .map_err(anyhow::Error::from)
                        })
                        .await;
                    if !current() {
                        return;
                    }
                    match response {
                        Ok(resp) => {
                            let selected = self.selected_agent_id.get_untracked();
                            let reload = resp.iter().any(|row| row.agent_id.as_str() == selected);
                            agents.revise(|current| replace_agent_directory(current, resp));
                            list_phase.revise(|phase| *phase = AgentListPhase::Ready);
                            if reload {
                                self.load_agent_details(base, api_token, selected);
                            } else {
                                self.detail_refresh_epoch
                                    .revise(|epoch| *epoch = epoch.saturating_add(1));
                                self.runtime_target.revise(|target| *target = None);
                            }
                        }
                        Err(err) => {
                            list_phase.revise(|phase| *phase = AgentListPhase::Failed);
                            list_status.revise(|value| {
                                let next = format!("Failed to load agents: {}", err.display());
                                *value = next;
                            });
                        }
                    }
                });
            };
        };
    }

    /// Publish details only while the same device, session and selection own this read.
    pub(in super::super) fn load_agent_details(self, base: String, api_token: String, id: String) {
        let context = self.context.clone();
        let generation = context.session_generation.get_untracked();
        let account = context.active_account.get_untracked();
        if account.is_none() || id.is_empty() || self.selected_agent_id.get_untracked() != id {
            return;
        }
        let Some(scope) = self.owner.upgrade() else {
            return;
        };
        let epoch = self.detail_refresh_epoch;
        let request = epoch.get_untracked().saturating_add(1);
        epoch.revise(|value| *value = request);
        self.runtime_target.revise(|value| *value = None);
        let _ = scope.owner().spawn(async move {
            let Some(controller) = account.as_ref() else {
                return;
            };
            let current = || {
                context.session_matches(generation, &account)
                    && epoch.is_alive()
                    && epoch.get_untracked() == request
                    && self.selected_agent_id.get_untracked() == id
            };
            if !current() {
                return;
            }
            let result = fetch_agent_details(&base, &api_token, &controller.authority, &id).await;
            if !current() {
                return;
            }
            let view = match result {
                Ok(view) => view,
                Err(err) => {
                    tracing::warn!("Agent controller detail read failed");
                    self.last_op_status.revise(|value| {
                        *value = format!("Failed to load agent details: {}", err.display());
                    });
                    return;
                }
            };
            let mut target = None;
            if let Ok(vault) = crate::outbound_store::InksonOutboundStore::open(
                &controller.authority,
                crate::outbound_store::OutboundLane::Standard,
            ) && let Ok(receipt) = vault
                .agent_runtime_target(&controller.authority, &base, &id)
                .await
                && current()
            {
                target = trusted_runtime_target(&base, receipt.as_ref()).await;
            }
            if !current() {
                return;
            }
            self.agents.revise(|rows| {
                if let Some(row) = rows.iter_mut().find(|row| agent_id(row) == id) {
                    *row = view;
                }
            });
            if target.is_none() {
                tracing::debug!("No trusted Agent provision receipt for the selected controller");
            }
            self.runtime_target.revise(|value| *value = target);
        });
    }

    pub(super) fn invalidate_key_details(&self, id: &str) {
        self.refresh_epoch
            .revise(|epoch| *epoch = epoch.saturating_add(1));
        if self.selected_agent_id.get_untracked() == id {
            self.detail_refresh_epoch
                .revise(|epoch| *epoch = epoch.saturating_add(1));
            self.runtime_target.revise(|target| *target = None);
        }
        self.agents.revise(|rows| {
            if let Some(row) = rows.iter_mut().find(|row| agent_id(row) == id) {
                row.key_state = None;
            }
        });
        bump_owned_agents_rev(self.owned_agents_rev);
    }

    /// Keep the reviewed selection and the authoring session through publication.
    pub(in super::super) fn change_lifecycle(
        self,
        base: String,
        api_token: String,
        id: String,
        controller_principal_id: arkret_sdk::DidCoreId,
        key_state: Option<KeyState>,
        action: garth::agent_runtime::LifecycleAction,
    ) {
        let Some(scope) = self.owner.upgrade() else {
            return;
        };
        let Some(reviewed) = key_state.filter(|state| {
            self.selected_agent_id.get_untracked() == id
                && selected_agent_binding_matches(&id, &controller_principal_id, state)
        }) else {
            self.last_op_status.revise(|status| {
                *status = "Refresh the selected Agent before changing its status.".into();
            });
            return;
        };
        let Some(fence) = self.begin_key_action(&reviewed) else {
            return;
        };
        let generation = self.context.session_generation.get_untracked();
        let account = self.context.active_account.get_untracked();
        let detail_epoch = self.detail_refresh_epoch.get_untracked();
        let _ = scope.owner().spawn(async move {
            let current_session = || {
                self.context.session_matches(generation, &account)
                    && self.context.base_url.get_untracked() == base
                    && self.context.token.get_untracked() == api_token
                    && self.key_auth_state.is_alive()
                    && fence.check().is_ok()
            };
            let current_selection = || {
                self.detail_refresh_epoch.get_untracked() == detail_epoch
                    && self.selected_agent_id.get_untracked() == id
            };
            let check = || {
                anyhow::ensure!(
                    current_session() && current_selection(),
                    "Agent session or selection changed"
                );
                Ok(())
            };
            let result = with_event_submitter(&base, api_token.clone(), |submitter| async move {
                check()?;
                let (intent, status) = garth::agent_runtime::prepare_lifecycle_change(
                    submitter.http(),
                    &reviewed,
                    action,
                    &crate::event_submit::InksonHostClock,
                )
                .await?;
                let operation = crate::operation::LocalOperation::new(intent);
                submit_lifecycle_event(&submitter, &operation, check).await?;
                Ok(status)
            })
            .await;
            if !current_session() {
                return;
            }
            self.key_auth_state
                .revise(|value| *value = RuntimeKeyOpState::Idle);
            if !current_selection() {
                if result.is_ok() {
                    self.invalidate_key_details(&id);
                }
                return;
            }
            match result {
                Ok(status) => {
                    self.agents
                        .revise(|rows| update_agent_status(rows, &id, status));
                    if status == AgentLifecycleState::Deactivated {
                        self.deactivate_dialog_open.revise(|value| *value = false);
                        self.deactivate_confirm.revise(String::clear);
                    }
                    self.last_op_status.revise(|value| {
                        *value = match status {
                            AgentLifecycleState::Active => "Resumed. Status: active.",
                            AgentLifecycleState::Paused => "Paused. Status: paused.",
                            AgentLifecycleState::Deactivated => "Agent deactivated permanently.",
                        }
                        .to_owned();
                    });
                    self.invalidate_key_details(&id);
                }
                Err(error) => {
                    self.last_op_status.revise(|value| {
                        *value = format!("Agent lifecycle change failed: {}", error.display());
                    });
                    self.load_agent_details(base, api_token, id);
                }
            }
        });
    }

    /// Create the local Agent birth key, prepare the
    /// allocation, seal the controller PCR, then commit.
    pub(in super::super) fn provision_agent(
        self,
        base: String,
        api_token: String,
        request: ProvisionAgentRequest,
    ) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let Self {
            last_op_status,
            provision_in_flight,
            provision_operation_id,
            state_store,
            ..
        } = self.clone();
        if provision_in_flight.get_untracked() {
            last_op_status.revise(|value| {
                let next = "Agent creation is already in progress.".to_owned();
                *value = next;
            });
            return;
        }
        let Some(account) = context.active_account.get() else {
            last_op_status.revise(|value| {
                let next = "Create failed: active controller account is unavailable".to_owned();
                *value = next;
            });
            return;
        };
        let fence = match crate::transport::auth::AuthoringSessionFence::capture() {
            Ok(fence) if fence.belongs_to_account(&account.authority) => fence,
            _ => {
                last_op_status.revise(|value| {
                    let next =
                        "Create failed: active controller authority is unavailable".to_owned();
                    *value = next;
                });
                return;
            }
        };
        provision_in_flight.revise(|value| {
            let next = true;
            *value = next;
        });
        let ProvisionAgentRequest {
            controller_principal_id,
            slug,
            avatar_blob_ref,
            content_presets,
            service_scopes,
        } = request;
        if let Some(scope) = owner.upgrade() {
            {
                let _ = scope.owner().spawn( async move {
                    let _provision_in_flight_reset = ProvisionInFlightReset(provision_in_flight);
                    if fence.check().is_err() {
                        return;
                    }
                    if account.principal_id() != &controller_principal_id {
                        last_op_status.revise(|value|{let next="Create failed: active controller authority changed".to_owned();*value=next;});
                        return;
                    }
                    let slug = normalize_agent_slug(&slug);
                    let avatar_blob_ref = match avatar_blob_ref.trim() {
                        "" => None,
                        value => match arkret_sdk::BlobRef::new(value.to_owned()) {
                            Ok(value) => Some(value),
                            Err(error) => {
                                last_op_status.revise(|value|{let next=format!("Create failed: invalid avatar: {error}");*value=next;});
                                return;
                            }
                        },
                    };
                    if slug.is_empty() {
                        last_op_status.revise(|value|{let next="Slug is required.".to_owned();*value=next;});
                        return;
                    }
                    if let Err(error) = arkret_models_identity::validate_agent_slug(&slug) {
                        last_op_status.revise(|value|{let next=format!("Slug is invalid: {error}");*value=next;});
                        return;
                    }
                    let controller_did = account.did().clone();
                    let controller_recovery_evidence = match state_store
                        .read(|store| store.recovery_material_evidence())
                    {
                        Some(evidence)
                            if evidence.controller_authority.as_ref()
                                == Some(&account.authority)
                                && evidence.principal_did == controller_did =>
                        {
                            evidence
                        }
                        Some(_) => {
                            last_op_status.revise(|value|{let next="Create failed: the saved controller PCR evidence does not match the signed-in identity and authority pair. Refresh identity recovery material before provisioning an Agent."
                                .to_owned();*value=next;});
                            return;
                        }
                        None => {
                            last_op_status.revise(|value|{let next="Create failed: this device has no controller authority pair. Refresh identity recovery material before provisioning an Agent."
                                .to_owned();*value=next;});
                            return;
                        }
                    };
                    let Some(requested_scope) =
                        requested_scope_for_presets(&account.authority.principal_id, &content_presets, &service_scopes)
                    else {
                        last_op_status.revise(|value|{let next="Select at least one runtime service surface.".to_owned();*value=next;});
                        return;
                    };
                    let recovery =
                        match with_authed_sdk_client(&base, api_token.clone(), |http| async move {
                            crate::transport::key_backup::fetch_recovery_policy(&http).await
                        })
                        .await
                        {
                            Ok(value) => value,
                            Err(_) => {
                                last_op_status.revise(|value|{let next="Could not check your recovery policy. Refresh and try again."
                                .to_owned();*value=next;});
                                return;
                            }
                        };
                    if recovery
                        .account_id
                        .as_ref()
                        .is_some_and(|identity| identity != &account.authority)
                    {
                        last_op_status.revise(|value|{let next="The recovery policy does not match this account. Refresh and try again."
                        .to_owned();*value=next;});
                        return;
                    }
                    let Some(policy) = recovery.active_policy else {
                        last_op_status.revise(|value|{let next="Set up your recovery policy before creating an Agent.".to_owned();*value=next;});
                        return;
                    };
                    if policy.account_id != account.authority {
                        last_op_status.revise(|value|{let next="The recovery policy does not match this account. Refresh and try again."
                        .to_owned();*value=next;});
                        return;
                    }
                    if !context.active_account.get().is_some_and(|current| {
                        current.authority == account.authority && current.did() == account.did()
                    }) {
                        last_op_status.revise(|value|{let next="The active account changed. Start Agent creation again.".to_owned();*value=next;});
                        return;
                    }
                    if fence.check().is_err() {
                        return;
                    }
                    let vault = match crate::outbound_store::InksonOutboundStore::open(
                        &account.authority,
                        crate::outbound_store::OutboundLane::Standard,
                    ) {
                        Ok(vault) => vault,
                        Err(error) => {
                            last_op_status.revise(|value|{let next=format!("Create failed: open durable Agent intent: {error}");*value=next;});
                            return;
                        }
                    };
                    let pending = match vault.pending_agent_provisions(&account.authority).await {
                        Ok(pending) => pending,
                        Err(error) => {
                            last_op_status.revise(|value|{let next=format!("Create failed: read durable Agent intent: {error}");*value=next;});
                            return;
                        }
                    };
                    let original_id = provision_operation_id.get_untracked().clone();
                    if let Some(original_id) = original_id
                        && let Ok(saved) = vault
                            .agent_provision_record(&account.authority, &original_id)
                            .await
                        && saved.is_complete()
                    {
                        self.clone()
                            .install_completed_provision(saved, api_token, fence)
                            .await;
                        return;
                    }
                    let record = if let Some(original) = pending.into_iter().next() {
                        if original.device_id != account.device_id
                            || original.slug != slug
                            || original.avatar_blob_ref != avatar_blob_ref
                            || original.controller_did != controller_did
                            || original.principal_endpoint != base
                            || !matches!(
                                (crate::canonical::canonical_json_bytes(&original.requested_scope), crate::canonical::canonical_json_bytes(&requested_scope)),
                                (Ok(original), Ok(requested)) if original == requested
                            )
                        {
                            last_op_status.revise(|value|{let next="An original Agent creation is pending for this controller. Resume it with its original device and intent.".to_owned();*value=next;});
                            return;
                        }
                        original
                    } else {
                        let nonce = crate::operation::uuid_v7();
                        let operation_id = match arkret_sdk::LocalOperationId::new(nonce.clone()) {
                            Ok(value) => value,
                            Err(error) => {
                                last_op_status.revise(|value|{let next=format!("Create failed: operation id: {error}");*value=next;});
                                return;
                            }
                        };
                        let idempotency_key = match arkret_sdk::IdempotencyKey::new(nonce.clone()) {
                            Ok(value) => value,
                            Err(error) => {
                                last_op_status.revise(|value|{let next=format!("Create failed: idempotency key: {error}");*value=next;});
                                return;
                            }
                        };
                        let (inception, keys) = match crate::agent_identity::prepare_inception(
                            &base,
                            &format!("agent-{nonce}"),
                            &controller_principal_id,
                        ) {
                            Ok(value) => value,
                            Err(error) => {
                                last_op_status.revise(|value|{let next=format!("Create failed: Agent DID inception: {error}");*value=next;});
                                return;
                            }
                        };
                        let candidate = crate::agent_identity::provision::ProvisionCeremony {
                            authority: account.authority.clone(),
                            device_id: account.device_id.clone(),
                            controller_did,
                            principal_endpoint: base.clone(),
                            operation_id,
                            idempotency_key,
                            slug: slug.clone(),
                            avatar_blob_ref,
                            requested_scope,
                            inception,
                            keys,
                            authored: None,
                            outcome: None,
                            profile_event: None,
                            profile_commit: None,
                            attempts: 0,
                            terminal_failure: None,
                        };
                        match vault.freeze_agent_provision(candidate).await {
                            Ok(record) => record,
                            Err(error) => {
                                last_op_status.revise(|value|{let next=format!(
                                        "Create failed: freeze original Agent intent: {error}"
                                    );*value=next;});
                                return;
                            }
                        }
                    };
                    provision_operation_id
                        .revise(|value|{let next=Some(record.operation_id.clone());*value=next;});
                    if fence.check().is_err() {
                        return;
                    }
                    let operation_id = record.operation_id.clone();
                    let resumed = crate::agent_identity::provision::resume_ceremony(
                        record,
                        controller_recovery_evidence,
                        api_token.clone(),
                    )
                    .await;
                    if fence.check().is_err() {
                        return;
                    }
                    match resumed {
                        Ok(_) => {}
                        Err(error) => {
                            let saved = vault
                                .agent_provision_record(&account.authority, &operation_id)
                                .await
                                .ok();
                            if fence.check().is_err() {
                                return;
                            }
                            last_op_status.revise(|value| {
                                *value = match saved {
                                    Some(ref record) if record.terminal_failure.is_some() => {
                                        format!("Agent creation was rejected. Submitting again starts a new request: {error}")
                                    }
                                    Some(ref record) if record.outcome.is_some() => {
                                        format!("Agent was created; its avatar is still pending. The original request is saved: {error}")
                                    }
                                    Some(_) => format!("Agent creation remains recoverable: {error}"),
                                    None => format!("Could not verify the saved Agent creation status: {error}"),
                                };
                            });
                            return;
                        }
                    }
                    match vault
                .agent_provision_record(&account.authority, &operation_id)
                .await
            {
                Ok(record) => {
                    self.clone().install_completed_provision(record, api_token, fence)
                        .await
                }
                Err(error) => last_op_status.revise(|value|{let next=format!(
                    "Agent creation is saved; reading its accepted result failed: {error}"
                );*value=next;}),
            }
                });
            };
        };
    }
}
