//! Frozen administrator requests and observed receipts share the account vault.
//! They are locators for verified reads, never local authorization facts.
use arkret_models_integration::{
    AppletInstallRequestBody, AppletInstallResponseBody, AppletRevokePlan, AppletRevokeRequestBody,
    AppletRevokeResponseBody, AppletRevokeSagaStatus,
};
use arkret_sdk::{AccountId, AppletId, DidCoreId, ScopeRef};

use super::*;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuditRecord {
    pub authority: AccountId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub effective_scope: ScopeRef,
    pub attempt: AuditAttempt,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AuditAttempt {
    Observed {
        key: String,
        grant_ids: Vec<arkret_sdk::GrantId>,
    },
    Install {
        request: Box<AppletInstallRequestBody>,
        outcome: Option<AppletInstallResponseBody>,
    },
    Revoke {
        idempotency_key: String,
        plan: AppletRevokePlan,
        request: Box<AppletRevokeRequestBody>,
        outcome: Option<AppletRevokeResponseBody>,
    },
}

impl AuditRecord {
    pub fn key(&self) -> &str {
        match &self.attempt {
            AuditAttempt::Observed { key, .. } => key,
            AuditAttempt::Install { request, .. } => request.plan_digest.as_str(),
            AuditAttempt::Revoke {
                idempotency_key, ..
            } => idempotency_key,
        }
    }

    pub fn pending(&self) -> bool {
        match &self.attempt {
            AuditAttempt::Observed { .. } => false,
            AuditAttempt::Install { outcome, .. } => outcome.is_none(),
            AuditAttempt::Revoke { outcome, .. } => outcome
                .as_ref()
                .is_none_or(|outcome| outcome.status != AppletRevokeSagaStatus::Complete),
        }
    }

    pub fn same_installation(&self, other: &Self) -> bool {
        self.authority == other.authority
            && self.applet_id == other.applet_id
            && self.service_id == other.service_id
            && self.effective_scope == other.effective_scope
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match &self.attempt {
            AuditAttempt::Observed { .. } => anyhow::bail!(
                "observed selectors are read-only and cannot enter the outbound vault"
            ),
            AuditAttempt::Install { request, outcome } => {
                let basis = &request.authoring_request_basis;
                anyhow::ensure!(
                    self.authority
                        == *basis
                            .install_actor_id
                            .as_account_id()
                            .ok_or_else(|| anyhow::anyhow!("install Actor is not an Account"))?
                        && self.applet_id == basis.applet_id
                        && self.service_id == basis.service_id
                        && self.effective_scope == basis.effective_scope,
                    "Applet install audit coordinates differ"
                );
                if let Some(outcome) = outcome {
                    outcome.validate_for_request(request)?;
                }
            }
            AuditAttempt::Revoke {
                idempotency_key,
                plan,
                request,
                outcome,
            } => {
                anyhow::ensure!(
                    !idempotency_key.is_empty()
                        && idempotency_key.len() <= 128
                        && self.applet_id == plan.applet_id
                        && self.service_id == plan.service_id
                        && self.effective_scope == plan.effective_scope
                        && self.service_id == request.service_id
                        && self.effective_scope == request.effective_scope
                        && plan.reason_code == request.reason_code
                        && plan.revoke_mode == request.revoke_mode
                        && request.revoke_plan_digest.as_str()
                            == arkret_sdk::canonical::canonical_sha256(plan)?,
                    "Applet revoke audit coordinates differ"
                );
                for submission in request
                    .capability_revoke_events
                    .iter()
                    .chain(&request.membership_state_events)
                {
                    anyhow::ensure!(
                        submission.event.actor_id.as_account_id() == Some(&self.authority)
                            && &submission.event.realm_id == self.effective_scope.realm_id(),
                        "Applet revoke producer differs"
                    );
                }
                if let Some(outcome) = outcome {
                    outcome.validate_for_plan(plan, request)?;
                }
            }
        }
        Ok(())
    }
}

impl InksonOutboundStore {
    pub(crate) async fn applet_audits(
        &self,
        authority: &AccountId,
    ) -> garth::Result<Vec<AuditRecord>> {
        if self.account_id().is_some_and(|owner| owner != authority) {
            return Err(garth::Error::Storage(
                "Applet audit belongs to another Account vault".into(),
            ));
        }
        self.mutate_state(|state| {
            if state
                .applet_audits
                .iter()
                .any(|record| &record.authority != authority)
            {
                return Err(garth::Error::Storage(
                    "Applet audit belongs to another Account vault".into(),
                ));
            }
            Ok(state.applet_audits.clone())
        })
        .await
    }

    /// Persist before dispatch. A retry always recovers the original request,
    /// including its producer signatures, selected plan and idempotency key.
    pub(crate) async fn freeze_applet_audit(
        &self,
        candidate: AuditRecord,
    ) -> garth::Result<AuditRecord> {
        if self
            .account_id()
            .is_some_and(|owner| owner != &candidate.authority)
        {
            return Err(garth::Error::Storage(
                "Applet audit belongs to another Account vault".into(),
            ));
        }
        candidate
            .validate()
            .map_err(|error| garth::Error::Storage(error.to_string()))?;
        self.mutate_state(|state| {
            if let Some(original) = state.applet_audits.iter().find(|record| {
                record.same_installation(&candidate)
                    && record.pending()
                    && std::mem::discriminant(&record.attempt)
                        == std::mem::discriminant(&candidate.attempt)
            }) {
                return Ok(original.clone());
            }
            if let Some(original) = state
                .applet_audits
                .iter()
                .find(|record| record.key() == candidate.key())
            {
                if !original.same_installation(&candidate) {
                    return Err(garth::Error::Storage(
                        "Applet attempt identity collision".into(),
                    ));
                }
                return Ok(original.clone());
            }
            state.applet_audits.push(candidate.clone());
            Ok(candidate)
        })
        .await
    }

    pub(crate) async fn retain_applet_audit(
        &self,
        next: AuditRecord,
    ) -> garth::Result<AuditRecord> {
        if self
            .account_id()
            .is_some_and(|owner| owner != &next.authority)
        {
            return Err(garth::Error::Storage(
                "Applet audit belongs to another Account vault".into(),
            ));
        }
        next.validate()
            .map_err(|error| garth::Error::Storage(error.to_string()))?;
        self.mutate_state(|state| {
            let saved = state
                .applet_audits
                .iter_mut()
                .find(|record| record.key() == next.key())
                .ok_or_else(|| {
                    garth::Error::Storage("Applet attempt original is unavailable".into())
                })?;
            let mut original = next.clone();
            match &mut original.attempt {
                AuditAttempt::Observed { .. } => {
                    unreachable!("validated outbound records cannot be observations")
                }
                AuditAttempt::Install { outcome, .. } => *outcome = None,
                AuditAttempt::Revoke { outcome, .. } => *outcome = None,
            }
            let mut previous = saved.clone();
            match &mut previous.attempt {
                AuditAttempt::Observed { .. } => {
                    unreachable!("validated outbound records cannot be observations")
                }
                AuditAttempt::Install { outcome, .. } => *outcome = None,
                AuditAttempt::Revoke { outcome, .. } => *outcome = None,
            }
            if serde_json::to_value(&previous)
                .map_err(|error| garth::Error::Storage(error.to_string()))?
                != serde_json::to_value(&original)
                    .map_err(|error| garth::Error::Storage(error.to_string()))?
            {
                return Err(garth::Error::Storage(
                    "Applet attempt original changed".into(),
                ));
            }
            if !saved.pending() {
                return Ok(saved.clone());
            }
            if let (
                AuditAttempt::Revoke {
                    outcome: Some(old), ..
                },
                AuditAttempt::Revoke {
                    outcome: Some(new), ..
                },
            ) = (&saved.attempt, &next.attempt)
            {
                if old.operation_id != new.operation_id
                    || old
                        .revoked_refs
                        .iter()
                        .any(|reference| !new.revoked_refs.contains(reference))
                {
                    return Err(garth::Error::Storage(
                        "Applet revoke receipt regressed".into(),
                    ));
                }
            }
            *saved = next.clone();
            Ok(next)
        })
        .await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn revoke(seed: u8) -> AuditRecord {
        let scope = ScopeRef::realm(arkret_sdk::RealmId::from_event_id(
            &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [seed; 32]),
        ));
        let service: DidCoreId = "ak:did_core:web:applet.example".parse().unwrap();
        let applet = "ak:applet:01904100-0000-7000-8000-000000000011"
            .parse()
            .unwrap();
        let plan = AppletRevokePlan {
            applet_id: applet,
            service_id: service.clone(),
            effective_scope: scope.clone(),
            registration_epoch: format!("sha256:{}", "1".repeat(64)).parse().unwrap(),
            reason_code: arkret_sdk::ReasonCode::PolicyRevoked,
            revoke_mode: arkret_sdk::AppletRevokeMode::RevokeRuntimeOnly,
            capability_revocations: Vec::new(),
            membership_removals: Vec::new(),
            widget_token_refs: Vec::new(),
        };
        AuditRecord {
            authority: AccountId::new(
                "ak:did_core:web:admin.example".parse().unwrap(),
                "ak:did_core:web:station.example".parse().unwrap(),
            ),
            applet_id: plan.applet_id.clone(),
            service_id: service.clone(),
            effective_scope: scope.clone(),
            attempt: AuditAttempt::Revoke {
                idempotency_key: arkret_wire::new_prefixed_uuid7("").to_string(),
                request: Box::new(AppletRevokeRequestBody {
                    revoke_plan_digest: arkret_sdk::canonical::canonical_sha256(&plan)
                        .unwrap()
                        .parse()
                        .unwrap(),
                    service_id: service,
                    effective_scope: scope,
                    reason_code: plan.reason_code.clone(),
                    revoke_mode: plan.revoke_mode,
                    capability_revoke_events: Vec::new(),
                    membership_state_events: Vec::new(),
                }),
                plan,
                outcome: None,
            },
        }
    }

    #[tokio::test]
    async fn cold_resume_preserves_bytes_and_scope_and_account_partition() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("outbound.json");
        let store = InksonOutboundStore::for_test_path(path.clone());
        let first = store.freeze_applet_audit(revoke(71)).await.unwrap();
        let original = serde_json::to_vec(&first).unwrap();
        drop(store);
        let store = InksonOutboundStore::for_test_path(path);
        assert_eq!(
            serde_json::to_vec(&store.freeze_applet_audit(revoke(71)).await.unwrap()).unwrap(),
            original
        );
        store.freeze_applet_audit(revoke(72)).await.unwrap();
        let mut other = revoke(71);
        other.service_id = "ak:did_core:web:other-applet.example".parse().unwrap();
        if let AuditAttempt::Revoke { plan, request, .. } = &mut other.attempt {
            plan.service_id = other.service_id.clone();
            request.service_id = other.service_id.clone();
            request.revoke_plan_digest = arkret_sdk::canonical::canonical_sha256(plan)
                .unwrap()
                .parse()
                .unwrap();
        }
        store.freeze_applet_audit(other).await.unwrap();
        assert_eq!(
            store.applet_audits(&first.authority).await.unwrap().len(),
            3
        );
        let mut wrong = first.authority.clone();
        wrong.station_id = "ak:did_core:web:other-station.example".parse().unwrap();
        assert!(store.applet_audits(&wrong).await.is_err());
    }

    #[tokio::test]
    async fn partial_receipts_remain_recoverable_and_completion_cannot_regress() {
        let directory = tempfile::tempdir().unwrap();
        let store = InksonOutboundStore::for_test_path(directory.path().join("outbound.json"));
        let mut record = store.freeze_applet_audit(revoke(71)).await.unwrap();
        let AuditAttempt::Revoke {
            request, outcome, ..
        } = &mut record.attempt
        else {
            unreachable!()
        };
        *outcome = Some(AppletRevokeResponseBody {
            operation_id: arkret_wire::ProtocolOperationId::new(arkret_wire::new_prefixed_uuid7(
                "ak:operation:",
            ))
            .unwrap(),
            revoke_plan_digest: request.revoke_plan_digest.clone(),
            status: AppletRevokeSagaStatus::PartiallyCompleted,
            steps: vec![arkret_models_integration::AppletRevokeStep::LocalEffect(
                arkret_models_integration::AppletRevokeLocalEffectStep {
                    effect_kind:
                        arkret_models_integration::AppletRevokeLocalEffectKind::LocalAppletFence,
                    effect_ref: record.applet_id.to_string().try_into().unwrap(),
                    status: arkret_models_integration::AppletRevokeLocalEffectStatus::Pending,
                    reason_code: None,
                },
            )],
            revoked_refs: Vec::new(),
            rejections: Vec::new(),
        });
        let partial = store.retain_applet_audit(record.clone()).await.unwrap();
        assert!(partial.pending());
        if let AuditAttempt::Revoke {
            outcome: Some(outcome),
            ..
        } = &mut record.attempt
        {
            outcome.status = AppletRevokeSagaStatus::Complete;
            if let arkret_models_integration::AppletRevokeStep::LocalEffect(step) =
                &mut outcome.steps[0]
            {
                step.status = arkret_models_integration::AppletRevokeLocalEffectStatus::Accepted;
                outcome.revoked_refs.push(
                    arkret_models_integration::AppletRevokeEffectRef::TypedResource(
                        step.effect_ref.clone(),
                    ),
                );
            }
        }
        assert!(!store.retain_applet_audit(record).await.unwrap().pending());
        assert!(!store.retain_applet_audit(partial).await.unwrap().pending());
    }
}
