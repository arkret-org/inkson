use super::*;

impl AgentAdminController {
    /// Observe the original journal after the route-independent worker finishes.
    /// This never provisions an Agent or authors a second profile Event.
    pub(in super::super) fn reconcile_completed_provision(self, base: String, api_token: String) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let Some(operation_id) = self.provision_operation_id.get_untracked().clone() else {
            return;
        };
        if let Some(scope) = owner.upgrade() {
            {
                let _ = scope.owner().spawn(async move {
                    let Ok(fence) = crate::transport::auth::AuthoringSessionFence::capture() else {
                        return;
                    };
                    let Some(account) = context.active_account.get() else {
                        return;
                    };
                    if !fence.belongs_to_account(&account.authority) {
                        return;
                    }
                    let Ok(vault) = crate::outbound_store::InksonOutboundStore::open(
                        &account.authority,
                        crate::outbound_store::OutboundLane::Standard,
                    ) else {
                        return;
                    };
                    let Ok(record) = vault
                        .agent_provision_record(&account.authority, &operation_id)
                        .await
                    else {
                        return;
                    };
                    if record.principal_endpoint == base && record.is_complete() {
                        self.clone()
                            .install_completed_provision(record, api_token, fence)
                            .await;
                    }
                });
            };
        };
    }

    pub(super) async fn install_completed_provision(
        self,
        record: crate::agent_identity::provision::ProvisionCeremony,
        api_token: String,
        fence: crate::transport::auth::AuthoringSessionFence,
    ) {
        if !record.is_complete()
            || !fence.belongs_to_account(&record.authority)
            || fence.check().is_err()
            || self.provision_operation_id.get_untracked().as_ref() != Some(&record.operation_id)
        {
            return;
        }
        let Some(outcome) = record.outcome else {
            return;
        };
        let base = record.principal_endpoint;
        let Self {
            agents,
            refresh_epoch,
            detail_refresh_epoch,
            selected_agent_id,
            create_mode,
            new_agent_avatar_blob_ref,
            last_op_status,
            provision_operation_id,
            owned_agents_rev,
            ..
        } = self.clone();
        let agent_id = outcome.agent_id.clone();
        let details =
            fetch_agent_details(&base, &api_token, &record.authority, agent_id.as_str()).await;
        let target = trusted_runtime_target(&base, Some(&outcome)).await;
        if fence.check().is_err()
            || provision_operation_id.get_untracked().as_ref() != Some(&record.operation_id)
        {
            return;
        }
        let created_view = match details {
            Ok(view) => view,
            Err(error) => {
                last_op_status.revise(|value| {
                    let next = format!(
                        "Agent was created, but loading its authoritative details failed: {}",
                        error.display()
                    );
                    *value = next;
                });
                self.clone().refresh_agents(base, api_token);
                return;
            }
        };
        // Older directory/detail responses must not remove or overwrite the
        // newly committed row between installing it and selecting it.
        let next_refresh_epoch = (refresh_epoch.get_untracked()).saturating_add(1);
        let next_detail_epoch = (detail_refresh_epoch.get_untracked()).saturating_add(1);
        refresh_epoch.revise(|value| {
            let next = next_refresh_epoch;
            *value = next;
        });
        detail_refresh_epoch.revise(|value| {
            let next = next_detail_epoch;
            *value = next;
        });
        let selected_id =
            match agents.revise(|rows| {
                apply_provisioned_agent_view(
                    rows,
                    created_view,
                    &outcome,
                    &record.authority.principal_id,
                    &record.authority.station_id,
                )
            }) {
                Ok(id) => id,
                Err(reason) => {
                    last_op_status.revise(|value|{let next=format!(
                    "Agent was created, but its authoritative details were rejected: {reason}"
                );*value=next;});
                    return;
                }
            };
        self.runtime_target.revise(|current| *current = target);
        last_op_status.revise(|value| {
            let next = format!(
                "Created {} with a Station-committed Agent PCR.",
                short_protocol_id(agent_id.as_str())
            );
            *value = next;
        });
        selected_agent_id.revise(|value| {
            let next = selected_id;
            *value = next;
        });
        create_mode.revise(|value| {
            let next = false;
            *value = next;
        });
        new_agent_avatar_blob_ref.revise(|value| {
            let next = String::new();
            *value = next;
        });
        provision_operation_id.revise(|value| {
            let next = None;
            *value = next;
        });
        bump_owned_agents_rev(owned_agents_rev);
        self.clone().refresh_agents(base, api_token);
    }

    pub(super) fn begin_key_action(
        &self,
        state: &KeyState,
    ) -> Option<crate::transport::auth::AuthoringSessionFence> {
        if matches!(
            self.key_auth_state.get_untracked(),
            RuntimeKeyOpState::Submitting
        ) {
            return None;
        }
        let fence = crate::transport::auth::AuthoringSessionFence::capture()
            .ok()
            .filter(|fence| {
                fence.belongs_to_account(&state.controller_account_id)
                    && self
                        .context
                        .active_account
                        .get_untracked()
                        .is_some_and(|account| account.authority == state.controller_account_id)
            });
        self.key_auth_state.revise(|value| {
            *value = if fence.is_some() {
                RuntimeKeyOpState::Submitting
            } else {
                RuntimeKeyOpState::Rejected("Active controller session changed".to_owned())
            };
        });
        fence
    }

    /// Directly sign and submit `ak.agent.key.authorize` with a locally
    /// verified `AgentRuntimeKeyClaim` (`0940`).
    pub(in super::super) fn authorize_agent_runtime_key(
        self,
        base: String,
        api_token: String,
        id: String,
        key_state: KeyState,
        command: RuntimeAuthorization,
    ) {
        let owner = self.owner.clone();
        let Self {
            last_op_status,
            key_auth_state,
            ..
        } = self.clone();
        let Some(scope) = owner.upgrade() else {
            return;
        };
        let Some(fence) = self.begin_key_action(&key_state) else {
            return;
        };
        let refresh = self.clone();
        let _ = scope.owner().spawn(async move {
            let (claim, fingerprint) = match &command {
                RuntimeAuthorization::Claim(data) => (
                    Some(data.verified().claim().clone()),
                    short_protocol_id(data.verified().public_key_digest().as_str()),
                ),
                RuntimeAuthorization::Reconfirm(key) => (None, short_protocol_id(key)),
            };
            let submitted =
                crate::transport::auth::with_authed_sdk_client(&base, api_token.clone(), {
                    let fence = fence.clone();
                    move |http| async move {
                        fence.check()?;
                        let key_state =
                            garth::agent_runtime::refresh_reviewed_state(&http, &key_state).await?;
                        fence.check()?;
                        let reviewed = match command {
                            RuntimeAuthorization::Claim(data) => *data,
                            RuntimeAuthorization::Reconfirm(key) => {
                                return reconfirm_authorization(&http, &key_state, &key, &fence)
                                    .await;
                            }
                        };
                        let proof = reviewed
                            .proof_for_issuance(&key_state, crate::clock::now_utc_millis())?;
                        let certificate = crate::identity::endpoint_issuance::issue(
                            &http,
                            &key_state.controller_account_id,
                            proof.proposal.endpoint_subject.clone(),
                            &proof.proposal,
                            proof.clone(),
                        )
                        .await?;
                        Ok(reviewed.finish(
                            &key_state,
                            certificate,
                            crate::clock::now_utc_millis(),
                        )?)
                    }
                })
                .await
                .map_err(|error| error.display());
            if fence.check().is_err() {
                return;
            }
            let intent = match submitted {
                Ok(intent) => intent,
                Err(error) => {
                    key_auth_state.revise(|v| *v = RuntimeKeyOpState::Rejected(error.to_string()));
                    return;
                }
            };
            let operation = crate::operation::LocalOperation::new(intent);
            let submit_fence = fence.clone();
            let result =
                with_event_submitter(&base, api_token.clone(), move |submitter| async move {
                    submit_fence.check()?;
                    submit_agent_key_authorize_event(&submitter, &operation, claim).await
                })
                .await;
            if fence.check().is_err() {
                return;
            }
            match result {
                Ok(event_id) => {
                    key_auth_state.revise(|v| {
                        *v = RuntimeKeyOpState::Accepted(short_protocol_id(event_id.as_str()));
                    });
                    last_op_status.revise(|v| {
                        *v = format!("Authorized runtime key ({fingerprint}).");
                    });
                    refresh.invalidate_key_details(&id);
                }
                Err(error) => {
                    let msg = error.display();
                    key_auth_state.revise(|v| *v = RuntimeKeyOpState::Rejected(msg.clone()));
                    last_op_status.revise(|v| *v = format!("Key authorization failed: {msg}"));
                }
            }
        });
    }

    /// Directly sign and submit `ak.agent.key.revoke` for an active runtime key.
    pub(in super::super) fn revoke_agent_runtime_key(
        self,
        base: String,
        api_token: String,
        id: String,
        key_state: KeyState,
        key_id: arkret_wire::NonEmptyString,
    ) {
        let owner = self.owner.clone();
        let Self {
            last_op_status,
            key_auth_state,
            ..
        } = self.clone();
        let Some(scope) = owner.upgrade() else {
            return;
        };
        let Some(fence) = self.begin_key_action(&key_state) else {
            return;
        };
        let refresh = self.clone();
        let _ = scope.owner().spawn(async move {
            let submit_fence = fence.clone();
            let selected = key_id.clone();
            let result =
                with_event_submitter(&base, api_token.clone(), move |submitter| async move {
                    submit_fence.check()?;
                    let current =
                        garth::agent_runtime::refresh_reviewed_state(submitter.http(), &key_state)
                            .await?;
                    submit_fence.check()?;
                    let intent = garth::agent_runtime::revoke_runtime_key(
                        &current,
                        selected,
                        crate::clock::now_utc_millis(),
                    )?;
                    let operation = crate::operation::LocalOperation::new(intent);
                    submit_lifecycle_event(&submitter, &operation, || submit_fence.check()).await
                })
                .await;
            if fence.check().is_err() {
                return;
            }
            match result {
                Ok(()) => {
                    key_auth_state.revise(|v| *v = RuntimeKeyOpState::Idle);
                    last_op_status.revise(|v| *v = format!("Revoked key {}.", key_id.as_str()));
                    refresh.invalidate_key_details(&id);
                }
                Err(error) => {
                    let msg = error.display();
                    key_auth_state.revise(|v| *v = RuntimeKeyOpState::Rejected(msg.clone()));
                    last_op_status.revise(|v| *v = format!("Key revocation failed: {msg}"));
                }
            }
        });
    }
}
