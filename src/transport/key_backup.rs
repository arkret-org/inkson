use std::sync::Arc;

fn key_backup_authorized_event_ref_for_device(
    devices: &[arkret_sdk::AccountDeviceSummary],
    device_id: &arkret_sdk::DeviceId,
) -> Option<arkret_sdk::EventId> {
    devices
        .iter()
        .find(|device| {
            &device.device_id == device_id
                && device.status == arkret_sdk::DeviceSummaryStatus::Active
                && device.verification_state == arkret_sdk::DeviceSummaryVerificationState::Verified
                && device.validate().is_ok()
        })
        .and_then(|device| device.authorized_event_ref.clone())
}

pub(crate) async fn fetch_recovery_policy(
    http: &arkret_sdk::http_client::Client,
) -> anyhow::Result<arkret_sdk::RecoveryPolicyStatusView> {
    let view: arkret_sdk::RecoveryPolicyStatusView = http
        .get(crate::wire_helpers::operation_http_path(
            arkret_sdk::ServiceOperationId::SelfRecoveryPolicyResourceGetV1,
        ))
        .await?;
    view.validate_shape()?;
    if let Some(account) = view.account_id.as_ref()
        && let Some(known) =
            crate::config::LocalConfigStore::default().known_account_context(account)
    {
        view.validate_for_pcr(account, &known.principal_control_realm_id)?;
    }
    Ok(view)
}

impl crate::transport::TransportClient {
    pub async fn put_key_backup(
        &self,
        backup_id: &str,
        record: arkret_sdk::KeyBackup,
        initial_active_series_event: Option<arkret_sdk::Event>,
    ) -> anyhow::Result<arkret_sdk::KeysBackupsReplaceResponseBody> {
        let backup_id = arkret_sdk::BackupId::new(backup_id.to_owned())
            .map_err(|err| anyhow::anyhow!("invalid key backup id: {err}"))?;
        if record.backup_id != backup_id {
            anyhow::bail!("key backup path id does not match envelope backup_id");
        }
        record
            .validate()
            .map_err(|err| anyhow::anyhow!("invalid signed key backup envelope: {err}"))?;
        arkret_sdk::http_client::KeyBackupClient::new(self.sdk_http_client()?)
            .put_key_backup_unit(&record, initial_active_series_event)
            .await
            .map_err(anyhow::Error::from)
    }

    pub(crate) async fn key_backup_authorization_binding(
        &self,
        account_id: &arkret_sdk::AccountId,
        signer: &Arc<crate::event_signer::InksonEventSigner>,
    ) -> anyhow::Result<arkret_crypto::backup::KeyBackupAuthorizationBinding> {
        let signer_device_id = signer
            .device_id()
            .ok_or_else(|| anyhow::anyhow!("active key backup signer has no bound device id"))?;
        let device_id = arkret_sdk::DeviceId::new(signer_device_id.to_owned())?;
        let http = self.sdk_http_client()?;
        let viewer = crate::transport::keys::list_devices(&http).await.ok();
        let viewer_event_id = viewer
            .as_ref()
            .filter(|viewer| viewer.principal_id == account_id.principal_id)
            .and_then(|viewer| {
                key_backup_authorized_event_ref_for_device(&viewer.devices, &device_id)
            });
        let query_event_id = if viewer_event_id.is_none() {
            let outcome =
                crate::transport::keys::query_keys(&http, account_id, device_id.as_str()).await?;
            let generation = outcome.generation_for(account_id);
            let now = arkret_canonical::Timestamp::now();
            outcome
                .devices_for(account_id)
                .and_then(|devices| devices.get(&device_id))
                .filter(|record| record.is_usable_in_generation(generation))
                // The row was read at the exact `(account_id, device_id)`
                // selectors; the remaining client-side checks are the evidence
                // reference, the status and the temporal windows.
                .and_then(|record| {
                    crate::identity::device_directory::validate_self_device_row(record).ok()
                })
                .filter(|projection| {
                    crate::identity::device_directory::projection_observation_is_fresh(
                        projection, now,
                    ) && crate::identity::device_directory::projection_authorization_window_contains(
                        projection, now,
                    )
                })
                .map(|projection| projection.device_authorize_event_id.clone())
        } else {
            None
        };
        let Some(event_id) = viewer_event_id.or(query_event_id) else {
            anyhow::bail!("current device has no accepted device.authorize event");
        };
        Ok(arkret_crypto::backup::KeyBackupAuthorizationBinding {
            device_id,
            verification_method: arkret_sdk::DidUrl::new(signer.verification_method().to_owned())
                .map_err(anyhow::Error::msg)?,
            signature_algorithm: arkret_sdk::KeyBackupSignatureAlgorithm::Ed25519,
            device_authorize_event_id: event_id,
        })
    }

    pub async fn list_key_backups(&self) -> anyhow::Result<arkret_sdk::KeysBackupsPage> {
        self.list_key_backups_page(&arkret_sdk::KeyBackupsListQuery {
            series_id: None,
            backup_kind: None,
            cursor: None,
            limit: None,
        })
        .await
    }

    pub async fn list_key_backups_page(
        &self,
        query: &arkret_sdk::KeyBackupsListQuery,
    ) -> anyhow::Result<arkret_sdk::KeysBackupsPage> {
        self.sdk_http_client()?
            .list_key_backups(query)
            .await
            .map_err(anyhow::Error::from)
    }

    // ── REC-1 recovery policy + session (6.1 / 6.3) ─────────────────────────

    /// 6.1 — read the principal's currently accepted recovery policy.
    /// Returns `{ "active_policy": <policy summary | null> }`.
    pub async fn get_recovery_policy(
        &self,
    ) -> anyhow::Result<arkret_sdk::RecoveryPolicyStatusView> {
        fetch_recovery_policy(&self.sdk_http_client()?).await
    }

    /// A missing approval denotes the pre-submit stage only. Persist the
    /// signed Event first and the complete approved submission before sending.
    pub(crate) async fn put_recovery_policy(
        &self,
        mut submission: arkret_wire::EventAdmissionSubmission,
        store: &(dyn crate::secure_key_store::SecureKeyStore + Send + Sync),
        pending_key: &str,
        grant_binding: &str,
    ) -> anyhow::Result<arkret_sdk::StreamCommit> {
        let http = self.sdk_http_client()?;
        let target = arkret_sdk::RecoveryPolicyApprovalRequestBody::for_event(&submission.event)?;
        if submission.recovery_policy_approval.is_none() {
            store
                .store_secret_durable(
                    pending_key,
                    &serde_json::to_string(&(grant_binding, &submission))?,
                )
                .await?;
            let gate = crate::identity::account_auth::resolve_principal_gate_account_base_url(
                self.base_url().as_str(),
            )
            .await?;
            let approval = http
                .with_account_gate(&gate)?
                .issue_recovery_policy_approval(&target)
                .await?;
            anyhow::ensure!(
                approval.core.target == target,
                "approval target differs from the signed recovery policy"
            );
            submission.recovery_policy_approval = Some(Box::new(approval));
            store
                .store_secret_durable(
                    pending_key,
                    &serde_json::to_string(&(grant_binding, &submission))?,
                )
                .await?;
        }
        let verified =
            super::own_station_results::verify_local_publication(&http, submission).await?;
        let commit = http.submit_recovery_policy(&verified).await?;
        store.delete_secret_durable(pending_key).await?;
        Ok(commit)
    }

    /// 6.3 — open a recovery session bound to the active policy. `body` is the
    /// closed `recovery_session_create_request_body`: exact AccountId,
    /// replacement device id/key, possession signature, trust domain and an
    /// optional accepted-policy CAS hint. The server derives the identity model
    /// and authoritative generation snapshot; the client cannot self-report
    /// them.
    pub async fn create_recovery_session(
        &self,
        body: &arkret_models_crypto::RecoverySessionCreateRequestBody,
    ) -> anyhow::Result<arkret_sdk::RecoverySession> {
        self.sdk_http_client()?
            .create_recovery_session(body)
            .await
            .map_err(anyhow::Error::from)
    }

    /// Read the server-authoritative recovery session after proof submission.
    pub async fn recovery_session(
        &self,
        recovery_session_id: &str,
    ) -> anyhow::Result<arkret_sdk::RecoverySession> {
        let path = crate::wire_helpers::bind_operation_path(
            arkret_sdk::ServiceOperationId::SelfRecoverySessionResourceGetV1,
            "recovery_session_id",
            recovery_session_id,
        )?;
        self.sdk_http_client()?
            .get(&path)
            .await
            .map_err(anyhow::Error::from)
    }

    /// 6.3 — submit a recovery proof (e.g. from
    /// signed by the recovering device) for a pending
    /// session. `body` is `{ "proof": <proof> }`.
    pub async fn submit_recovery_proof(
        &self,
        recovery_session_id: &str,
        body: &arkret_models_crypto::RecoverySessionProofSubmitRequestBody,
    ) -> anyhow::Result<arkret_sdk::RecoverySessionProofSubmitResponseBody> {
        self.sdk_http_client()?
            .submit_recovery_proof(recovery_session_id, body)
            .await
            .map_err(anyhow::Error::from)
    }

    pub async fn get_key_backup_with_unlock_proof(
        &self,
        backup_id: &str,
        proof: &arkret_sdk::AccountKeyBackupUnlockProof,
    ) -> anyhow::Result<arkret_sdk::KeyBackup> {
        let backup_id = arkret_sdk::BackupId::new(backup_id.to_owned())
            .map_err(|err| anyhow::anyhow!("invalid key backup id: {err}"))?;
        let body = arkret_sdk::KeysBackupsUnlockRequestBody::account(proof.clone());
        self.sdk_http_client()?
            .unlock_key_backup(&backup_id, &body)
            .await
            .map_err(anyhow::Error::from)
    }

    /// Issue a server-bound delete challenge for a single package (`G-10`).
    pub async fn issue_key_backup_delete_challenge(
        &self,
        backup_id: &str,
        request_id: arkret_sdk::RequestId,
    ) -> anyhow::Result<arkret_sdk::KeysBackupsDeleteChallenge> {
        let backup_id = arkret_sdk::BackupId::new(backup_id.to_owned())
            .map_err(|err| anyhow::anyhow!("invalid key backup id: {err}"))?;
        let body = arkret_sdk::KeysBackupsIssueDeleteChallengeRequestBody { request_id };
        self.sdk_http_client()?
            .issue_key_backup_delete_challenge(&backup_id, &body)
            .await
            .map_err(anyhow::Error::from)
    }

    /// Erase a challenge-bound package or an already superseded secret storage series.
    pub async fn erase_key_backup(
        &self,
        request: &arkret_models_crypto::KeysBackupsEraseRequestBody,
    ) -> anyhow::Result<()> {
        request.validate()?;
        self.sdk_http_client()?
            .erase_key_backup(request)
            .await
            .map_err(anyhow::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn backup_trust_anchor_uses_active_device_committed_authorization_event() {
        let device_id =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        let event_id =
            arkret_sdk::EventId::new("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e")
                .unwrap();
        let active: arkret_sdk::AccountDeviceSummary = serde_json::from_value(json!({
            "device_id": device_id,
            "status": "active",
            "verification_state": "verified",
            "verification_source": "pairing_code",
            "authorized_event_id": event_id
        }))
        .unwrap();
        let expected = active.authorized_event_ref.clone().unwrap();

        assert_eq!(
            key_backup_authorized_event_ref_for_device(&[active], &device_id),
            Some(expected)
        );
    }

    #[test]
    fn backup_trust_anchor_rejects_non_active_or_uncommitted_device() {
        let device_id =
            arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        let revoked: arkret_sdk::AccountDeviceSummary = serde_json::from_value(json!({
            "device_id": device_id,
            "status": "revoked",
            "verification_state": "verified",
            "verification_source": "recovery",
            "authorized_event_id": "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"
        }))
        .unwrap();
        let active_without_commit: arkret_sdk::AccountDeviceSummary =
            serde_json::from_value(json!({
                "device_id": device_id,
                "status": "active",
                "verification_state": "unresolved"
            }))
            .unwrap();

        assert!(key_backup_authorized_event_ref_for_device(&[revoked], &device_id).is_none());
        assert!(
            key_backup_authorized_event_ref_for_device(&[active_without_commit], &device_id)
                .is_none()
        );
    }
}
