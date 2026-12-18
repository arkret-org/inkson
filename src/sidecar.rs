//! Ephemeral hosted-view state for an Agent Sidecar.
//!
//! This state deliberately stays in memory. It carries UI context from the
//! ensure action into the source Strand shell without inventing a wire type or
//! persisting message plaintext outside the existing composer lifecycle.

mod audience;
pub(crate) use audience::{VerifiedAudience, same_audience};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivateRestriction {
    Paused,
    Deactivated,
    RuntimeKeyMissing,
    ReadRestricted,
    DeliveryRestricted,
    Unverified,
}

/// A pending, explicitly confirmed recipient change on the owner's Station.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersonalSidecarEnrollment {
    pub owner: arkret_sdk::AccountId,
    pub needs_confirmation: bool,
    /// Display-only observations. These cannot add or remove readers.
    pub restrictions: Vec<(arkret_sdk::AccountId, PrivateRestriction)>,
    pub effective_endpoints: Vec<arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint>,
    pub original:
        Vec<arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload>,
    pub audience:
        arkret_models_collaboration::events_payloads::sidecar::SidecarAudienceConfirmPayload,
    pub permissions:
        Vec<arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload>,
    pub sidecar: arkret_sdk::RealmId,
    pub project: String,
    pub strand: String,
    pub agents: Vec<arkret_sdk::AccountId>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HostedSidecarState {
    pub trace_id: String,
    pub controller_account_id: arkret_sdk::AccountId,
    pub addressed_agent_ids: Vec<String>,
    pub addressed_agent_label: String,
    pub source_realm_id: String,
    pub source_strand_id: String,
    pub sidecar_id: arkret_sdk::RealmId,
    pub access_readiness: arkret_sdk::SidecarAccessReadiness,
    pub mls_context: Option<arkret_sdk::SidecarMlsContext>,
    /// True only after this device has restored a snapshot keyed by the
    /// native `(sidecar_id, mls_group_id)` scope. A server `ready`
    /// projection alone must never authorize a store this device cannot open.
    pub native_mls_ready: bool,
    pub plaintext_ready: bool,
    pub effective_endpoints: Vec<arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint>,
    pub reviewed_audience_revision: Option<u64>,
    pub reviewed_audience:
        Option<arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage>,
    pub migrated_draft: String,
    pub opened_at: arkret_canonical::Timestamp,
}

impl HostedSidecarState {
    pub fn matches_route(&self, realm_id: &str, strand_id: &str) -> bool {
        self.source_realm_id == realm_id && self.source_strand_id == strand_id
    }

    pub fn membership_ready(&self) -> bool {
        self.access_readiness == arkret_sdk::SidecarAccessReadiness::Ready
            && ((self.plaintext_ready && self.mls_context.is_none())
                || (self
                    .mls_context
                    .as_ref()
                    .is_some_and(|context| context.current_controller_device_ready)
                    && self.native_mls_ready))
    }

    pub fn mls_scope_sidecar_id(&self) -> arkret_sdk::Result<arkret_sdk::RealmId> {
        self.mls_context
            .as_ref()
            .ok_or_else(|| arkret_sdk::Error::Protocol("Sidecar MLS is not active".into()))?;
        Ok(self.sidecar_id.clone())
    }

    pub fn diagnostic_summary(
        &self,
        encryption_state: &str,
        message_submit_state: &str,
        notification_fanout_state: &str,
        agent_receipt_state: &str,
        last_updated: &str,
    ) -> String {
        format!(
            "Trace ID: {}\nEnsure: complete\nPrivate access: {}\nEncryption: {}\nMessage submit: {}\nNotification fanout: {}\nAgent receipt: {}\nLast updated: {}",
            self.trace_id,
            if self.membership_ready() {
                "complete".to_owned()
            } else {
                "reconciling".to_owned()
            },
            encryption_state,
            message_submit_state,
            notification_fanout_state,
            agent_receipt_state,
            last_updated,
        )
    }
}

pub(crate) fn validate_sidecar_view(view: &arkret_sdk::SidecarView) -> arkret_sdk::Result<()> {
    Ok(view.validate()?)
}

impl PersonalSidecarEnrollment {
    pub fn from_view(
        view: &arkret_sdk::SidecarView,
        agents: Vec<arkret_sdk::AccountId>,
        strand: String,
        store: &crate::state::LocalStateStore,
    ) -> anyhow::Result<Option<Self>> {
        let selection = Self::review(view, agents, strand, store)?;
        Ok(selection.needs_confirmation.then_some(selection))
    }

    pub(crate) fn review(
        view: &arkret_sdk::SidecarView,
        agents: Vec<arkret_sdk::AccountId>,
        strand: String,
        store: &crate::state::LocalStateStore,
    ) -> anyhow::Result<Self> {
        use arkret_models_collaboration::events_payloads::sidecar::{
            SidecarAudienceConfirmPayload, SidecarPermissionSetPayload,
        };
        view.validate()?;
        let target = &view.participant_authority;
        let audience = SidecarAudienceConfirmPayload {
            epoch: view
                .mls_context
                .as_ref()
                .filter(|_| target.mode == arkret_sdk::SidecarAudienceMode::Solo)
                .map(|c| c.epoch),
            expected_audience_revision: view.audience_state.audience_revision,
            participant_authority: target.clone(),
            encryption_mode: view.sidecar.encryption_mode,
            genesis_event_ref: view
                .mls_context
                .as_ref()
                .map(|c| c.genesis_event_ref.clone()),
        };
        let mut confirmed = false;
        let mut permissions = Vec::new();
        let (_, histories) = store.verified_sidecar_inputs(view.sidecar.id.as_str())?;
        let history = histories
            .get(view.sidecar.id.as_str())
            .ok_or_else(|| anyhow::anyhow!("Private history is pending"))?;
        if let Some(latest) = history
            .iter()
            .rev()
            .find(|row| row.event.kind == arkret_sdk::EventKind::SidecarAudienceConfirm)
        {
            let prior: SidecarAudienceConfirmPayload =
                serde_json::from_value(serde_json::to_value(&latest.event.payload)?)?;
            prior.validate()?;
            confirmed = latest.event.actor_id.as_account_id()
                == Some(&view.sidecar.controller_account_id)
                && latest.event.executed_by.is_none()
                && latest.event.applet_id.is_none()
                && prior.participant_authority.realm_id == target.realm_id
                && prior.participant_authority.controller_account_id
                    == target.controller_account_id
                && prior.participant_authority.source_realm_id == target.source_realm_id
                && prior.encryption_mode == audience.encryption_mode
                && prior.genesis_event_ref == audience.genesis_event_ref
                && prior.participant_authority.controller_join_event_ref
                    == target.controller_join_event_ref
                && target
                    .agents()
                    .iter()
                    .all(|agent| prior.participant_authority.agents().contains(agent));
        }
        for agent in &agents {
            let recipient = target
                .agents()
                .iter()
                .find(|a| &a.agent_account_id == agent)
                .ok_or_else(|| anyhow::anyhow!("Selected Agent does not have project access"))?;
            let mut grant = SidecarPermissionSetPayload {
                agent_account_id: agent.clone(),
                agent_join_event_id: recipient.agent_join_event_ref.clone(),
                controller_join_event_id: target
                    .controller_join_event_ref
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("Project membership required"))?,
                admission_generation: recipient.admission_generation,
                expected_commit_id: None,
                reply_allowed: false,
                call_initiate_allowed: false,
                allowed_call_media:
                    arkret_models_collaboration::call_invitation::CallInvitationMedia {
                        audio: false,
                        video: false,
                        screen: false,
                    },
                recording_allowed: false,
                transcription_allowed: false,
            };
            for row in history
                .iter()
                .rev()
                .filter(|row| row.event.kind == arkret_sdk::EventKind::SidecarPermissionSet)
            {
                let prior: SidecarPermissionSetPayload =
                    serde_json::from_value(serde_json::to_value(&row.event.payload)?)?;
                prior.validate()?;
                if row.event.actor_id.as_account_id() == Some(&view.sidecar.controller_account_id)
                    && row.event.executed_by.is_none()
                    && row.event.applet_id.is_none()
                    && prior.agent_account_id == *agent
                    && prior.admission_generation == grant.admission_generation
                    && prior.agent_join_event_id == grant.agent_join_event_id
                    && prior.controller_join_event_id == grant.controller_join_event_id
                {
                    grant = prior;
                    grant.expected_commit_id = Some(row.commit.commit_id.clone());
                    break;
                }
            }
            permissions.push(grant);
        }
        Ok(Self {
            needs_confirmation: !confirmed || view.audience_state.confirmation_pending,
            restrictions: Vec::new(),
            effective_endpoints: view.effective_endpoints.clone(),
            original: permissions.clone(),
            owner: view.sidecar.controller_account_id.clone(),
            audience,
            permissions,
            sidecar: view.sidecar.id.clone(),
            project: view.sidecar.source_realm_id.to_string(),
            strand,
            agents,
        })
    }
}

pub(crate) fn is_plaintext(view: &arkret_sdk::SidecarView) -> bool {
    view.sidecar.encryption_mode == arkret_sdk::SidecarEncryptionMode::PlaintextAllowed
        && view.mls_context.is_none()
}

/// A cold start never enables plaintext by absence of local MLS keys.
/// Require the complete independent stream, its signed protection mode and
/// a matching audience in addition to the current endpoint's admission.
pub(crate) fn host_ready(
    store: &crate::state::LocalStateStore,
    view: &arkret_sdk::SidecarView,
) -> bool {
    if !store
        .live_sidecar_audience(view.sidecar.id.as_str())
        .is_some_and(|state| same_audience(state, &view.audience_state))
        || view.access_readiness != arkret_sdk::SidecarAccessReadiness::Ready
        || view.sidecar.state != arkret_sdk::SidecarState::Active
        || store.active_authority().as_ref() != Some(&view.sidecar.controller_account_id)
        || !matches!(
            PersonalSidecarEnrollment::from_view(view, Vec::new(), String::new(), store),
            Ok(None)
        )
    {
        return false;
    }
    if !is_plaintext(view) {
        return view
            .mls_context
            .as_ref()
            .is_some_and(|c| c.current_controller_device_ready)
            && native_mls_ready_for_view(store, view);
    }
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: view.sidecar.id.clone(),
    };
    let Ok((snapshot, _)) = store.verified_sidecar_inputs(view.sidecar.id.as_str()) else {
        return false;
    };
    let mut definition = false;
    for arkret_sdk::CurrentState::Value {
        selector, value, ..
    } in &snapshot.current_state_entries
    {
        match selector {
            arkret_sdk::CurrentSelector::Sidecar {
                realm_id: sidecar_id,
            } if *sidecar_id == view.sidecar.id => {
                definition = serde_json::from_value::<arkret_sdk::Sidecar>(value.clone())
                    .is_ok_and(|accepted| accepted == view.sidecar);
            }
            arkret_sdk::CurrentSelector::MlsGroup { scope_ref } if *scope_ref == scope => {
                return false;
            }
            _ => {}
        }
    }
    definition && store.mls_checkpoint_for_scope(&scope).is_none()
}

pub(crate) fn native_mls_ready_for_view(
    store: &crate::state::LocalStateStore,
    view: &arkret_sdk::SidecarView,
) -> bool {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: view.sidecar.id.clone(),
    };
    view.mls_context.as_ref().is_some_and(|context| {
        let group = context.mls_group_id.as_str();
        let current = store
            .verified_sidecar_inputs(view.sidecar.id.as_str())
            .ok()
            .and_then(|(snapshot, _)| {
                crate::current_projection::current_mls_group(
                    &snapshot.current_state_entries,
                    &scope,
                )
            });
        store
            .mls_checkpoint_for_scope_and_group(&scope, group)
            .is_some_and(|checkpoint| {
                checkpoint.epoch == context.epoch
                    && current.is_some_and(|current| {
                        current.epoch == checkpoint.epoch
                            && checkpoint.group_state_event_id.as_ref()
                                == Some(&current.current_mls_commit_event_ref)
                    })
            })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SidecarViewStateMergeDecision {
    UseCurrent,
    UseCandidate,
}

fn sidecar_view_state_account_data_key_for_context(
    account_data_namespace_key: &[u8],
    controller_account_id: &arkret_sdk::AccountId,
    realm_id: &arkret_sdk::RealmId,
    strand_id: &arkret_sdk::StrandId,
) -> arkret_sdk::Result<String> {
    let controller_account_key =
        arkret_sdk::derive_account_data_key(account_data_namespace_key, controller_account_id)?;
    Ok(format!(
        "{}:{controller_account_key}:{realm_id}:{strand_id}",
        arkret_sdk::AccountDataKey::SIDECAR_VIEW_STATE_V1
    ))
}

fn sidecar_view_state_account_data_key(
    account_data_namespace_key: &[u8],
    view_state: &arkret_sdk::SidecarViewState,
) -> arkret_sdk::Result<String> {
    view_state.validate_shape()?;
    sidecar_view_state_account_data_key_for_context(
        account_data_namespace_key,
        &view_state.controller_account_id,
        &view_state.context_ref.realm_id,
        &view_state.context_ref.strand_id,
    )
}

fn validate_sidecar_view_state_account_data_key(
    account_data_namespace_key: &[u8],
    account_data_key: &str,
    view_state: &arkret_sdk::SidecarViewState,
) -> arkret_sdk::Result<()> {
    let expected = sidecar_view_state_account_data_key(account_data_namespace_key, view_state)?;
    if account_data_key != expected {
        return Err(arkret_sdk::WireError::Protocol(
            "Sidecar view-state Account Data key does not match its controller/context".to_owned(),
        )
        .into());
    }
    Ok(())
}

fn compare_sidecar_view_state_stamp(
    left: &arkret_sdk::SidecarViewState,
    right: &arkret_sdk::SidecarViewState,
) -> arkret_sdk::Result<std::cmp::Ordering> {
    Ok(
        arkret_sdk::compare_hlc(left.updated_hlc.as_str(), right.updated_hlc.as_str())?.then_with(
            || {
                left.origin_device_id
                    .as_str()
                    .as_bytes()
                    .cmp(right.origin_device_id.as_str().as_bytes())
            },
        ),
    )
}

fn sidecar_view_state_merge_decision(
    current_plaintext: Option<&serde_json::Value>,
    account_data_namespace_key: &[u8],
    account_data_key: &str,
    candidate: &arkret_sdk::SidecarViewState,
) -> anyhow::Result<SidecarViewStateMergeDecision> {
    validate_sidecar_view_state_account_data_key(
        account_data_namespace_key,
        account_data_key,
        candidate,
    )?;
    let Some(current_plaintext) = current_plaintext else {
        return Ok(SidecarViewStateMergeDecision::UseCandidate);
    };
    let current =
        serde_json::from_value::<arkret_sdk::SidecarViewState>(current_plaintext.clone())?;
    validate_sidecar_view_state_account_data_key(
        account_data_namespace_key,
        account_data_key,
        &current,
    )?;
    if current.realm_id != candidate.realm_id {
        anyhow::bail!("Sidecar view-state reuses one context key for different Sidecar ids");
    }
    if current.updated_hlc == candidate.updated_hlc
        && current.origin_device_id == candidate.origin_device_id
    {
        if current == *candidate {
            return Ok(SidecarViewStateMergeDecision::UseCurrent);
        }
        anyhow::bail!("Sidecar view-state conflicting payload reuses one LWW stamp");
    }
    Ok(
        if compare_sidecar_view_state_stamp(candidate, &current)?.is_gt() {
            SidecarViewStateMergeDecision::UseCandidate
        } else {
            SidecarViewStateMergeDecision::UseCurrent
        },
    )
}

fn apply_sidecar_view_state_checked(
    store: &mut crate::state::LocalStateStore,
    account_data_namespace_key: &[u8],
    view_state: &arkret_sdk::SidecarViewState,
) -> anyhow::Result<bool> {
    let current = store.sidecar_view_state(
        &view_state.controller_account_id,
        &view_state.context_ref.realm_id,
        &view_state.context_ref.strand_id,
    );
    let current_plaintext = current.as_ref().map(serde_json::to_value).transpose()?;
    match sidecar_view_state_merge_decision(
        current_plaintext.as_ref(),
        account_data_namespace_key,
        &sidecar_view_state_account_data_key(account_data_namespace_key, view_state)?,
        view_state,
    )? {
        SidecarViewStateMergeDecision::UseCurrent => Ok(false),
        SidecarViewStateMergeDecision::UseCandidate => {
            anyhow::ensure!(
                store.apply_sidecar_view_state(view_state.clone()),
                "Sidecar view-state checked merge did not replace the current fold"
            );
            Ok(true)
        }
    }
}

fn cache_sidecar_view_state_with_namespace(
    store: &mut crate::state::LocalStateStore,
    authority: &arkret_sdk::AccountId,
    namespace_key: &[u8],
    view_state: &arkret_sdk::SidecarViewState,
) -> anyhow::Result<bool> {
    if &view_state.controller_account_id != authority {
        anyhow::bail!("Sidecar view-state controller does not match the account holder");
    }
    let key = sidecar_view_state_account_data_key(namespace_key, view_state)?;
    if let Some(persisted) = store
        .load_plain_local_data(&key)
        .and_then(|raw| serde_json::from_str::<arkret_sdk::SidecarViewState>(&raw).ok())
    {
        let persisted_plaintext = serde_json::to_value(&persisted)?;
        if sidecar_view_state_merge_decision(
            Some(&persisted_plaintext),
            namespace_key,
            &key,
            view_state,
        )? == SidecarViewStateMergeDecision::UseCurrent
        {
            apply_sidecar_view_state_checked(store, namespace_key, &persisted)?;
        }
    }
    let should_replace = apply_sidecar_view_state_checked(store, namespace_key, view_state)?;
    if should_replace {
        store.save_plain_local_data(key, serde_json::to_string(view_state)?);
    }
    Ok(should_replace)
}

pub fn ingest_sidecar_view_state_account_data(
    store: &mut crate::state::LocalStateStore,
    authority: &arkret_sdk::AccountId,
    account_data_key: &str,
    entry: &impl serde::Serialize,
) -> anyhow::Result<bool> {
    if !account_data_key.starts_with(&format!(
        "{}:",
        arkret_sdk::AccountDataKey::SIDECAR_VIEW_STATE_V1
    )) {
        return Ok(false);
    }
    let view_state: arkret_sdk::SidecarViewState = serde_json::from_value(
        crate::account_data::decrypt_account_data_entry(authority, account_data_key, entry)?,
    )?;
    let namespace_key = crate::account_data::account_data_namespace_key(authority)?;
    validate_sidecar_view_state_account_data_key(&namespace_key, account_data_key, &view_state)?;
    if &view_state.controller_account_id != authority {
        anyhow::bail!("Sidecar view-state controller does not match the account holder");
    }
    cache_sidecar_view_state_with_namespace(store, authority, &namespace_key, &view_state)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Controller-private view state and Sidecar exchange binding. Exchange
// projections remain unavailable until a verified Sidecar Commit/current
// input replaces the retired local Event scan (decision 0071).
// ---------------------------------------------------------------------------

/// Incremental controller-private Sidecar projection registry.
///
/// View states are encrypted Account Data and fold by their own LWW stamp.
/// Exchange projection insertion is reserved for a verified Sidecar stream
/// consumer; the ordinary read surface below does not expose this fold yet.
#[derive(Clone, Debug, Default)]
pub struct SidecarProjectionFold {
    view_states: std::collections::BTreeMap<(String, String, String), arkret_sdk::SidecarViewState>,
}

impl SidecarProjectionFold {
    /// Last-writer-wins on `(updated_hlc, origin_device_id)`. Returns whether
    /// the candidate replaced the stored value.
    pub fn apply_view_state(&mut self, value: arkret_sdk::SidecarViewState) -> bool {
        let key = (
            value.controller_account_id.to_string(),
            value.context_ref.realm_id.to_string(),
            value.context_ref.strand_id.to_string(),
        );
        let should_replace = self.view_states.get(&key).is_none_or(|current| {
            compare_sidecar_view_state_stamp(&value, current).is_ok_and(|order| order.is_gt())
        });
        if should_replace {
            self.view_states.insert(key, value);
        }
        should_replace
    }

    pub fn view_state(
        &self,
        controller_account_key: &str,
        realm_id: &arkret_sdk::RealmId,
        strand_id: &arkret_sdk::StrandId,
    ) -> Option<&arkret_sdk::SidecarViewState> {
        self.view_states.get(&(
            controller_account_key.to_owned(),
            realm_id.to_string(),
            strand_id.to_string(),
        ))
    }
}

/// Client-local fold-cache key prefix (deliberately NOT an `ak.*` account-data
/// type name).
const SIDECAR_EXCHANGE_FOLD_CACHE_PREFIX: &str = "sidecar_exchange_fold";
/// Client-local pre-submission intent records (`zh/models/sidecar.md` §7.2.4:
/// a rejected request has no durable exchange; retries of the same intent
/// MUST reuse the same `exchange_id`).
const SIDECAR_PENDING_SUBMISSION_PREFIX: &str = "org.arkret.inkson.sidecar_pending_submission.v1";
/// Older local records are still considered by the privacy gate so their
/// identifiers are not exposed through shared surfaces. No producer remains.
const SIDECAR_EXCHANGE_REQUEST_FACT_PREFIX: &str = "sidecar_exchange_request_fact";
/// Older local auto-close records are privacy-scanned but never submitted.
const SIDECAR_AUTO_CLOSE_INTENT_PREFIX: &str = "sidecar_exchange_auto_close_intent";
/// Older local locator records are privacy-scanned but never trusted as current.
const SIDECAR_CONTEXT_LOCATOR_PREFIX: &str = "sidecar_context_locator";
/// Install a typed exchange binding in encrypted message metadata.
pub(crate) fn set_sidecar_exchange_binding(
    metadata: &mut arkret_sdk::MessageMetadata,
    binding: &arkret_sdk::SidecarEventExchangeBinding,
) -> anyhow::Result<()> {
    binding.validate_shape()?;
    if metadata.sidecar_exchange_binding.is_some() {
        anyhow::bail!("Sidecar exchange metadata already carries a binding");
    }
    metadata.sidecar_exchange_binding = Some(binding.clone());
    Ok(())
}

/// Decode the canonical encrypted-metadata binding. Unknown/malformed shapes
/// fail closed to non-echo.
pub(crate) fn sidecar_exchange_binding(
    metadata: &arkret_sdk::MessageMetadata,
) -> Option<arkret_sdk::SidecarEventExchangeBinding> {
    let binding = metadata.sidecar_exchange_binding.clone()?;
    binding.validate_shape().ok()?;
    Some(binding)
}

/// No exchange projection is exposed until it is rebuilt from a verified
/// contiguous Sidecar Commit stream through its authenticated head.
/// Persisted old fold entries are not current authority.
pub fn cached_sidecar_exchange_projections(
    store: &crate::state::LocalStateStore,
    controller_account_id: &arkret_sdk::AccountId,
    source_realm_id: &str,
) -> anyhow::Result<Vec<arkret_sdk::SidecarExchangeProjection>> {
    crate::sidecar_fold::rebuild(store, controller_account_id, source_realm_id)
}

/// The opt-in test hook does not report an empty successful fold while
/// verified Sidecar Commit/current input is unavailable.
#[cfg(all(
    feature = "wasm-localstorage-secrets-test",
    any(target_arch = "wasm32", test)
))]
pub(crate) fn sidecar_fold_evidence_canonical_json(
    store: &crate::state::LocalStateStore,
    controller_account_id: &arkret_sdk::AccountId,
    source_realm_id: &str,
) -> anyhow::Result<String> {
    let projections =
        cached_sidecar_exchange_projections(store, controller_account_id, source_realm_id)?;
    let exchanges = projections
        .into_iter()
        .map(|projection| {
            Ok(serde_json::json!({
                "projection_digest": arkret_sdk::canonical::canonical_sha256(&projection)?,
                "projection": projection,
            }))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(arkret_sdk::canonical::canonical_json_string(
        &serde_json::json!({
            "schema": "inkson.test.sidecar_fold_evidence.v1",
            "controller_account_id": controller_account_id,
            "source_realm_id": source_realm_id,
            "exchanges": exchanges,
        }),
    )?)
}

/// Ordinary product surfaces that must never disclose Sidecar-private
/// identifiers or content. The hosted private overlay is deliberately absent:
/// callers rendering that controller-only surface do not pass through this
/// shared-disclosure gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SidecarDisclosureSurface {
    Search,
    #[cfg(test)]
    Unread,
    #[cfg(test)]
    Watch,
    #[cfg(test)]
    Notification,
    #[cfg(test)]
    PublicExport,
    #[cfg(test)]
    SharedPublish,
}

/// One controller-device-local privacy boundary shared by every ordinary
/// disclosure surface. It is derived only from accepted/recovered local
/// Sidecar facts and is never uploaded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SidecarPrivacyGate {
    private_identifiers: std::collections::BTreeSet<String>,
    verified_publish_targets: std::collections::BTreeSet<String>,
}

impl SidecarPrivacyGate {
    pub(crate) fn from_store(
        store: &crate::state::LocalStateStore,
        controller_principal_id: &str,
    ) -> Self {
        let mut private_identifiers = std::collections::BTreeSet::new();
        let mut verified_publish_targets = std::collections::BTreeSet::new();
        store.with_unoverlaid_account_fields(|state| {
        if let Some(local) = &state.device_authoring_authority
            && local.account_id.principal_id.as_str() == controller_principal_id
        {
            for (realm, snapshot) in &state.verified_sidecar_current {
                for row in &snapshot.current_state_entries {
                    if let arkret_sdk::CurrentState::Value {
                        selector:
                            arkret_sdk::CurrentSelector::Sidecar {
                                realm_id: sidecar_id,
                            },
                        value,
                        ..
                    } = row
                        && let Ok(sidecar) =
                            serde_json::from_value::<arkret_sdk::Sidecar>(value.clone())
                        && sidecar.controller_account_id == local.account_id
                    {
                        private_identifiers.insert(sidecar_id.to_string());
                        for rows in state.verified_sidecar_history.values() {
                            for row in rows {
                                if matches!(&row.commit().stream_ref, arkret_sdk::StreamRef::Realm { realm_id: id, .. } if id == sidecar_id)
                                {
                                    private_identifiers.insert(row.commit().event_ref.to_string());
                                }
                            }
                        }
                    }
                }
                if let Ok(projections) =
                    cached_sidecar_exchange_projections(store, &local.account_id, realm)
                {
                    for projection in projections {
                        private_identifiers.insert(projection.exchange_id.clone());
                        if !projection.user_facing_response_event_ids.is_empty()
                            && let Some(track) = projection.source_track_ref.as_ref()
                        {
                            verified_publish_targets.insert(track.strand_id.to_string());
                        }
                    }
                }
            }
        }
        });
        for key in store.plain_local_data_keys() {
            let belongs_to_controller = [
                SIDECAR_EXCHANGE_FOLD_CACHE_PREFIX,
                SIDECAR_PENDING_SUBMISSION_PREFIX,
                SIDECAR_EXCHANGE_REQUEST_FACT_PREFIX,
                SIDECAR_AUTO_CLOSE_INTENT_PREFIX,
                SIDECAR_CONTEXT_LOCATOR_PREFIX,
            ]
            .iter()
            .any(|prefix| key.starts_with(&format!("{prefix}:{controller_principal_id}:")));
            if !belongs_to_controller {
                continue;
            }
            let Some(raw) = store.load_plain_local_data(&key) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            collect_sidecar_private_identifiers(&value, &mut private_identifiers);
        }
        Self {
            private_identifiers,
            verified_publish_targets,
        }
    }

    pub(crate) fn allows_strand(
        &self,
        _surface: SidecarDisclosureSurface,
        strand_id: &str,
    ) -> bool {
        let _ = strand_id;
        true
    }

    pub(crate) fn allows_serialized<T: serde::Serialize>(
        &self,
        _surface: SidecarDisclosureSurface,
        value: &T,
    ) -> bool {
        serde_json::to_value(value)
            .ok()
            .is_some_and(|value| !self.value_discloses_private_identifier(&value))
    }

    #[cfg(test)]
    pub(crate) fn validate_shared_publish(
        &self,
        controller_confirmed: bool,
        target_strand_id: &str,
        allowlisted_body: &str,
    ) -> anyhow::Result<()> {
        if !controller_confirmed {
            anyhow::bail!("Sidecar publish requires explicit controller confirmation");
        }
        if !self.allows_strand(SidecarDisclosureSurface::SharedPublish, target_strand_id) {
            anyhow::bail!("Sidecar publish target must be a shared Strand");
        }
        if self
            .private_identifiers
            .iter()
            .any(|identifier| allowlisted_body.contains(identifier))
        {
            anyhow::bail!("Sidecar publish body contains a private Sidecar identifier");
        }
        if !self.verified_publish_targets.contains(target_strand_id) {
            anyhow::bail!("Sidecar publish requires verified Sidecar exchange current");
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn validate_public_export<T: serde::Serialize>(
        &self,
        value: &T,
    ) -> anyhow::Result<()> {
        if !self.allows_serialized(SidecarDisclosureSurface::PublicExport, value) {
            anyhow::bail!("public export contains a private Sidecar identifier");
        }
        Ok(())
    }

    fn value_discloses_private_identifier(&self, value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::String(value) => self
                .private_identifiers
                .iter()
                .any(|identifier| value.contains(identifier)),
            serde_json::Value::Array(values) => values
                .iter()
                .any(|value| self.value_discloses_private_identifier(value)),
            serde_json::Value::Object(object) => object.iter().any(|(key, value)| {
                is_sidecar_private_identifier_key(key)
                    || self.value_discloses_private_identifier(value)
            }),
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                false
            }
        }
    }
}

fn is_sidecar_private_identifier_key(key: &str) -> bool {
    matches!(
        key,
        "sidecar_id"
            | "exchange_id"
            | "request_binding"
            | "control_plaintext"
            | "private_history"
            | "private_event_id"
            | "internal_locator"
            | "scratchpad"
            | "tool_state"
            | "draft"
    )
}

fn collect_sidecar_private_identifiers(
    value: &serde_json::Value,
    private_identifiers: &mut std::collections::BTreeSet<String>,
) {
    match value {
        serde_json::Value::Array(values) => {
            for value in values {
                collect_sidecar_private_identifiers(value, private_identifiers);
            }
        }
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                if is_sidecar_private_identifier_key(key)
                    && let Some(identifier) = value.as_str()
                    && !identifier.trim().is_empty()
                {
                    private_identifiers.insert(identifier.to_owned());
                }
                collect_sidecar_private_identifiers(value, private_identifiers);
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

/// Local authorization at the explicit send action. Replay compares this
/// complete cut to a fresh, bound view without rebuilding the signed Event.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PrivateSendAccess {
    // A queued operation cannot survive an intervening removal and re-add
    // even if the final roster and protection look identical.
    #[serde(default)]
    audience_revision: Option<u64>,
    authority: arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage,
    protection: arkret_sdk::SidecarEncryptionMode,
    genesis: Option<arkret_sdk::EventId>,
    endpoints: Vec<arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint>,
}
impl PrivateSendAccess {
    pub(crate) fn capture(view: &arkret_sdk::SidecarView) -> Self {
        Self {
            audience_revision: Some(view.audience_state.audience_revision),
            authority: view.participant_authority.clone(),
            protection: view.sidecar.encryption_mode,
            genesis: view
                .mls_context
                .as_ref()
                .map(|group| group.genesis_event_ref.clone()),
            endpoints: view.effective_endpoints.clone(),
        }
    }
    pub(crate) fn matches(&self, view: &arkret_sdk::SidecarView) -> bool {
        self.audience_revision == Some(view.audience_state.audience_revision)
            && !view.audience_state.confirmation_pending
            && self.authority == view.participant_authority
            && self.protection == view.sidecar.encryption_mode
            && self.genesis.as_ref()
                == view
                    .mls_context
                    .as_ref()
                    .map(|group| &group.genesis_event_ref)
            && self.endpoints.len() == view.effective_endpoints.len()
            && view
                .effective_endpoints
                .iter()
                .all(|endpoint| self.endpoints.contains(endpoint))
    }
}
/// Client-local pre-submission state for one source-routed request intent.
/// Never a wire object: a rejected/failed submit keeps this record so a
/// future verified retry can reuse the same `exchange_id`. It is not a
/// committed exchange or a local current projection.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingSidecarSubmission {
    pub access: Option<PrivateSendAccess>,
    pub controller_account_id: arkret_sdk::AccountId,
    pub sidecar_id: arkret_sdk::RealmId,
    pub source_strand_id: String,
    pub exchange_id: String,
    pub request_context: arkret_sdk::SidecarExchangeRequestContext,
    /// Message id of the latest submit attempt (used to recognise the
    /// accepted request Event in the synced timeline after a crash).
    pub message_id: String,
    pub local_operation_id: String,
}

/// In-flight submission registry (F-7): one live submit per
/// `(controller, private Strand, intent)` so a double-click cannot author two
/// request Events under the same `exchange_id` (controller equivocation).
/// Process-local on purpose — a crash releases it, and the durable pending
/// record still guarantees exchange-id reuse on the next attempt.
static SIDECAR_SUBMISSIONS_IN_FLIGHT: std::sync::OnceLock<
    std::sync::Mutex<std::collections::BTreeSet<String>>,
> = std::sync::OnceLock::new();

fn sidecar_submissions_in_flight() -> &'static std::sync::Mutex<std::collections::BTreeSet<String>>
{
    SIDECAR_SUBMISSIONS_IN_FLIGHT.get_or_init(|| std::sync::Mutex::new(Default::default()))
}

/// RAII in-flight marker returned by [`try_begin_sidecar_submission`].
pub(crate) struct SidecarSubmissionGuard {
    key: String,
}

impl Drop for SidecarSubmissionGuard {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = sidecar_submissions_in_flight().lock() {
            in_flight.remove(&self.key);
        }
    }
}

/// Reserve the submission slot for one intent. Returns `None` while an
/// earlier submit of the SAME intent is still in flight.
pub(crate) fn try_begin_sidecar_submission(
    controller_principal_id: &str,
    source_strand_id: &str,
    intent_digest: &str,
) -> Option<SidecarSubmissionGuard> {
    let key = format!("{controller_principal_id}\u{1f}{source_strand_id}\u{1f}{intent_digest}");
    let mut in_flight = sidecar_submissions_in_flight().lock().ok()?;
    in_flight
        .insert(key.clone())
        .then(|| SidecarSubmissionGuard { key })
}

/// Deterministic identity of one composer intent. Retrying the same body to
/// the same source Strand with the same addressed set reuses the stored
/// pending record — and therefore the same `exchange_id`.
pub(crate) fn sidecar_submission_intent_digest(
    source_strand_id: &str,
    body: &str,
    addressed_agent_ids: &[String],
) -> String {
    let mut transcript = String::new();
    transcript.push_str(source_strand_id);
    transcript.push('\u{1f}');
    transcript.push_str(body);
    for agent_id in addressed_agent_ids {
        transcript.push('\u{1f}');
        transcript.push_str(agent_id);
    }
    crate::canonical::sha256_hex(transcript.as_bytes())
}

fn pending_sidecar_submission_key(
    controller_principal_id: &str,
    source_strand_id: &str,
    intent_digest: &str,
) -> String {
    format!(
        "{SIDECAR_PENDING_SUBMISSION_PREFIX}:{controller_principal_id}:{source_strand_id}:{intent_digest}"
    )
}

pub(crate) fn load_pending_sidecar_submission(
    store: &crate::state::LocalStateStore,
    controller_principal_id: &str,
    source_strand_id: &str,
    intent_digest: &str,
) -> Option<PendingSidecarSubmission> {
    let key =
        pending_sidecar_submission_key(controller_principal_id, source_strand_id, intent_digest);
    let raw = store.load_plain_local_data(&key)?;
    serde_json::from_str::<PendingSidecarSubmission>(&raw)
        .ok()
        .filter(|pending| {
            pending.controller_account_id.principal_id.as_str() == controller_principal_id
        })
}

pub(crate) fn save_pending_sidecar_submission(
    store: &mut crate::state::LocalStateStore,
    intent_digest: &str,
    pending: &PendingSidecarSubmission,
) -> anyhow::Result<()> {
    let key = pending_sidecar_submission_key(
        pending.controller_account_id.principal_id.as_str(),
        &pending.source_strand_id,
        intent_digest,
    );
    store.save_plain_local_data(key, serde_json::to_string(pending)?);
    Ok(())
}

pub(crate) fn remove_pending_sidecar_submission(
    store: &mut crate::state::LocalStateStore,
    controller_principal_id: &str,
    source_strand_id: &str,
    intent_digest: &str,
) {
    let key =
        pending_sidecar_submission_key(controller_principal_id, source_strand_id, intent_digest);
    store.remove_plain_local_data(&key);
}

/// Every stored pending submission of this controller, with its storage key.
pub(crate) fn pending_sidecar_submissions(
    store: &crate::state::LocalStateStore,
    controller_principal_id: &str,
) -> Vec<(String, PendingSidecarSubmission)> {
    let prefix = format!("{SIDECAR_PENDING_SUBMISSION_PREFIX}:{controller_principal_id}:");
    store
        .plain_local_data_keys()
        .into_iter()
        .filter(|key| key.starts_with(&prefix))
        .filter_map(|key| {
            let raw = store.load_plain_local_data(&key)?;
            let pending = serde_json::from_str::<PendingSidecarSubmission>(&raw).ok()?;
            (pending.controller_account_id.principal_id.as_str() == controller_principal_id)
                .then_some((key, pending))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXCHANGE_ACCOUNT: &str = "ak:did_core:web:alice.example";
    const EXCHANGE_AGENT: &str = "did:web:agents.example:assistant";

    fn controller_account() -> arkret_sdk::AccountId {
        crate::test_support::authority("did:web:alice.example")
    }

    fn account_data_namespace_key() -> [u8; 32] {
        [7; 32]
    }

    fn session(pending: bool) -> HostedSidecarState {
        HostedSidecarState {
            trace_id: "019f0000-0000-7000-8000-000000000001".to_owned(),
            controller_account_id: controller_account(),
            addressed_agent_ids: vec!["ak:did_core:web:agents.example:assistant".to_owned()],
            addressed_agent_label: "Assistant".to_owned(),

            source_realm_id: "ak:realm:AUqzNZlfuL-7z087TbZhKOdYyKUNPAa2o_neyoFRh3o2".to_owned(),
            source_strand_id: "ak:strand:AUvEs_-d1tc81yDszBZAVWapgIr3Gs6ofbmtZSLQNejL".to_owned(),
            sidecar_id: arkret_sdk::RealmId::new(
                "ak:realm:Abbk-ALq9nZszIh8qJC26XasNIx9TYjU5-BzXWyqwDVx".to_owned(),
            )
            .unwrap(),
            access_readiness: if !pending {
                arkret_sdk::SidecarAccessReadiness::Ready
            } else {
                arkret_sdk::SidecarAccessReadiness::KeyMaterialPending
            },

            mls_context: Some(arkret_sdk::SidecarMlsContext {
                participant_authority_digest: arkret_sdk::Hash::new(format!(
                    "sha256:{}",
                    "1".repeat(64)
                ))
                .unwrap(),
                mls_group_id: arkret_sdk::ScopeRef::Realm {
                    realm_id: arkret_sdk::RealmId::new(
                        "ak:realm:Abbk-ALq9nZszIh8qJC26XasNIx9TYjU5-BzXWyqwDVx".to_owned(),
                    )
                    .unwrap(),
                }
                .canonical_mls_group_id()
                .unwrap(),
                epoch: 0,
                genesis_event_ref: arkret_sdk::EventId::from_digest(
                    arkret_sdk::DigestSuite::Sha256,
                    [55; 32],
                ),
                current_controller_device_ready: false,
            }),
            native_mls_ready: true,
            plaintext_ready: false,
            reviewed_audience_revision: None,
            reviewed_audience: None,
            effective_endpoints: vec![],
            migrated_draft: String::new(),
            opened_at: arkret_canonical::Timestamp::now(),
        }
    }

    fn view_state(
        session: &HostedSidecarState,
        pinned: bool,
        hlc: &str,
        device: &str,
    ) -> arkret_sdk::SidecarViewState {
        arkret_sdk::SidecarViewState {
            schema: arkret_sdk::SchemaId::SIDECAR_VIEW_STATE_V1.to_owned(),
            controller_account_id: controller_account(),
            realm_id: session.sidecar_id.clone(),
            context_ref: arkret_sdk::SidecarStrandContextRef {
                realm_id: arkret_sdk::RealmId::new(session.source_realm_id.clone()).unwrap(),
                strand_id: arkret_sdk::StrandId::new(session.source_strand_id.clone()).unwrap(),
            },
            pinned: Some(pinned),
            collapsed: None,
            updated_hlc: arkret_sdk::Hlc::new(hlc).unwrap(),
            origin_device_id: arkret_sdk::DeviceId::new(device).unwrap(),
        }
    }

    fn merge_decision(
        current: &arkret_sdk::SidecarViewState,
        candidate: &arkret_sdk::SidecarViewState,
    ) -> anyhow::Result<SidecarViewStateMergeDecision> {
        sidecar_view_state_merge_decision(
            Some(&serde_json::to_value(current).unwrap()),
            &account_data_namespace_key(),
            &sidecar_view_state_account_data_key(&account_data_namespace_key(), candidate).unwrap(),
            candidate,
        )
    }

    #[test]
    fn pending_reconciliation_is_not_ready() {
        let session = session(true);
        assert!(!session.membership_ready());
        assert_eq!(
            session.access_readiness,
            arkret_sdk::SidecarAccessReadiness::KeyMaterialPending
        );
        assert!(
            session
                .diagnostic_summary(
                    "Reconciling access",
                    "not started",
                    "not started",
                    "not reported",
                    "12:00:00",
                )
                .contains("reconciling")
        );
    }

    #[test]
    fn sidecar_readiness_and_mls_scope_require_the_current_device() {
        let mut session = session(false);
        assert!(!session.membership_ready());
        session
            .mls_context
            .as_mut()
            .unwrap()
            .current_controller_device_ready = true;
        assert!(session.membership_ready());

        let sidecar_id = session.mls_scope_sidecar_id().unwrap();
        assert_eq!(sidecar_id, session.sidecar_id);
    }

    #[test]
    fn private_plaintext_request_authors_a_signed_scoped_message() {
        use arkret_test_kit::signed_event::SignedEventFixtureBuilder;
        let binding = request_binding();
        let track = binding
            .request_context
            .as_ref()
            .unwrap()
            .source_track_ref
            .as_ref()
            .unwrap();
        let mut metadata = arkret_sdk::MessageMetadata::default();
        set_sidecar_exchange_binding(&mut metadata, &binding).unwrap();
        let content = arkret_sdk::ContentBlock::markdown_text("Summarize the open questions");
        let intent = crate::views::chat::model::chat_message_authoring_intent(
            track.strand_id.as_str(),
            arkret_sdk::MessageAuthoringContent::Plaintext {
                content,
                metadata: Some(metadata),
            },
            None,
        )
        .unwrap();
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: session(false).sidecar_id,
        };
        let signer = arkret_test_kit::keys::seeded_signer(
            arkret_sdk::Did::new("did:web:alice.example").unwrap(),
            arkret_sdk::DidUrl::new(
                "did:web:alice.example#ak:device:0196419b-0000-7000-8000-000000000001",
            )
            .unwrap(),
        );
        let actor = arkret_sdk::ActorId::account(controller_account());
        let op = crate::operation::TypedOperationBuilder::new_for_actor::<
            arkret_sdk::event_spec::MessageCreate,
        >(
            scope.clone(),
            actor.clone(),
            intent.payload_for_scope(&scope),
        )
        .target_ref(track.strand_id.as_str())
        .build_sdk_event("inkson")
        .unwrap();
        let event = SignedEventFixtureBuilder::new(
            "ak.message.create",
            scope.clone(),
            actor,
            serde_json::json!(op.intent().payload()),
        )
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        assert_eq!(event.scope_ref, scope);
        let payload: arkret_sdk::MessageCreatePayload =
            serde_json::from_value(serde_json::json!(event.payload)).unwrap();
        assert_eq!(
            (payload.strand_id, payload.track_name),
            (track.strand_id.clone(), "discussion".to_owned())
        );
        assert_eq!(
            payload.metadata.unwrap().sidecar_exchange_binding,
            Some(binding)
        );
    }

    pub(super) fn request_binding() -> arkret_sdk::SidecarEventExchangeBinding {
        arkret_sdk::SidecarEventExchangeBinding {
            schema: arkret_sdk::SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1.to_owned(),
            exchange_id: "exchange-01964137000000000008".to_owned(),
            role: arkret_sdk::SidecarExchangeRole::Request,
            request_event_id: None,
            completes_exchange: None,
            coordinator_assignment_event_id: None,
            request_context: Some(arkret_sdk::SidecarExchangeRequestContext {
                source_track_ref: Some(arkret_sdk::SidecarSourceTrackRef {
                    realm_id: arkret_sdk::RealmId::new(
                        "ak:realm:AUqzNZlfuL-7z087TbZhKOdYyKUNPAa2o_neyoFRh3o2".to_owned(),
                    )
                    .unwrap(),
                    strand_id: arkret_sdk::StrandId::new(
                        "ak:strand:AUvEs_-d1tc81yDszBZAVWapgIr3Gs6ofbmtZSLQNejL".to_owned(),
                    )
                    .unwrap(),
                    track_name: "discussion".to_owned(),
                }),
                source_hlc: arkret_sdk::Hlc::new("019641370000-0000-00000001").unwrap(),
                client_order_key: "01964137-0000-7000-8000-000000000008".to_owned(),
                addressed_agent_ids: vec![
                    crate::mls_api_helpers::principal_core_id("did:web:agents.example:assistant")
                        .unwrap(),
                ],
                coordinator_agent_id: None,
                source_event_id: None,
            }),
        }
    }

    #[test]
    fn exchange_binding_survives_the_canonical_metadata_member() {
        let binding = request_binding();
        let mut metadata = arkret_sdk::MessageMetadata::default();
        set_sidecar_exchange_binding(&mut metadata, &binding).unwrap();

        assert_eq!(sidecar_exchange_binding(&metadata), Some(binding));
        assert!(metadata.fields.is_empty());
        assert!(metadata.sidecar_exchange_binding.is_some());
    }

    #[test]
    fn route_match_requires_realm_and_source_strand() {
        let session = session(false);
        assert!(session.matches_route(&session.source_realm_id, &session.source_strand_id));
        assert!(!session.matches_route(
            &session.source_realm_id,
            "ak:strand:AVeCvdcuh1hDJWwYlZJb_1yRzWQwN1-pXxgZYTyd7BGT"
        ));
    }

    #[test]
    fn sidecar_view_state_cache_is_lww_and_context_scoped() {
        let account = controller_account();
        let path = std::env::temp_dir().join(format!(
            "inkson-sidecar-view-state-{}.json",
            crate::operation::uuid_v7()
        ));
        let mut store = crate::state::LocalStateStore::with_path(path);
        let session = session(false);
        let newer = view_state(
            &session,
            true,
            "01970e589d21-0002-a13f9c2e",
            "ak:device:01964137-0000-7000-8000-000000000001",
        );
        let older = view_state(
            &session,
            false,
            "01970e589d21-0001-a13f9c2e",
            "ak:device:01964137-0000-7000-8000-000000000002",
        );

        assert_eq!(
            merge_decision(&newer, &older).unwrap(),
            SidecarViewStateMergeDecision::UseCurrent
        );
        assert_eq!(
            merge_decision(&older, &newer).unwrap(),
            SidecarViewStateMergeDecision::UseCandidate
        );

        assert!(
            cache_sidecar_view_state_with_namespace(
                &mut store,
                &account,
                &account_data_namespace_key(),
                &newer,
            )
            .unwrap()
        );
        assert!(
            !cache_sidecar_view_state_with_namespace(
                &mut store,
                &account,
                &account_data_namespace_key(),
                &older,
            )
            .unwrap()
        );
        assert_eq!(
            store.sidecar_view_state(
                &newer.controller_account_id,
                &newer.context_ref.realm_id,
                &newer.context_ref.strand_id,
            ),
            Some(newer)
        );
    }

    #[test]
    fn sidecar_view_state_lww_uses_device_tie_break_and_is_idempotent() {
        let session = session(false);
        let state = |device| view_state(&session, false, "01970e589d21-0001-a13f9c2e", device);
        let lower = state("ak:device:01964137-0000-7000-8000-000000000001");
        let higher = state("ak:device:01964137-0000-7000-8000-000000000002");

        assert_eq!(
            merge_decision(&lower, &higher).unwrap(),
            SidecarViewStateMergeDecision::UseCandidate
        );
        assert_eq!(
            merge_decision(&higher, &lower).unwrap(),
            SidecarViewStateMergeDecision::UseCurrent
        );
        assert_eq!(
            merge_decision(&lower, &lower).unwrap(),
            SidecarViewStateMergeDecision::UseCurrent
        );

        let mut divergent = lower.clone();
        divergent.pinned = Some(true);
        assert!(merge_decision(&lower, &divergent).is_err());

        let mut wrong_sidecar = higher;
        wrong_sidecar.realm_id = arkret_sdk::RealmId::new(
            "ak:realm:AWk_ywNSTc6WhrGkRSaK84HThnFXKBAy3vQ_RLJZ4kCY".to_owned(),
        )
        .unwrap();
        assert!(merge_decision(&lower, &wrong_sidecar).is_err());

        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::state::LocalStateStore::with_path(dir.path().join("state.json"));
        assert!(
            cache_sidecar_view_state_with_namespace(
                &mut store,
                &controller_account(),
                &account_data_namespace_key(),
                &lower,
            )
            .unwrap()
        );
        assert!(
            cache_sidecar_view_state_with_namespace(
                &mut store,
                &controller_account(),
                &account_data_namespace_key(),
                &divergent,
            )
            .is_err()
        );
        assert!(
            cache_sidecar_view_state_with_namespace(
                &mut store,
                &controller_account(),
                &account_data_namespace_key(),
                &wrong_sidecar,
            )
            .is_err()
        );
        assert_eq!(
            store.sidecar_view_state(
                &lower.controller_account_id,
                &lower.context_ref.realm_id,
                &lower.context_ref.strand_id,
            ),
            Some(lower)
        );
    }

    #[test]
    fn sidecar_view_state_merge_rejects_malformed_remote_plaintext() {
        let session = session(false);
        let candidate = view_state(
            &session,
            false,
            "01970e589d21-0001-a13f9c2e",
            "ak:device:01964137-0000-7000-8000-000000000001",
        );

        assert!(
            sidecar_view_state_merge_decision(
                Some(&serde_json::json!({"updated_hlc": "not-a-complete-view-state"})),
                &account_data_namespace_key(),
                &sidecar_view_state_account_data_key(&account_data_namespace_key(), &candidate)
                    .unwrap(),
                &candidate,
            )
            .is_err()
        );
    }

    /// The evidence surface must answer for exactly one controller and one
    /// source Realm, must carry a digest that is stable across two independently
    /// built stores holding the same projection, and must not leak a projection
    /// belonging to a different Realm.
    fn exchange_test_store(label: &str) -> crate::state::LocalStateStore {
        let path = std::env::temp_dir().join(format!(
            "inkson-sidecar-{label}-{}.json",
            crate::operation::uuid_v7()
        ));
        crate::state::LocalStateStore::with_path(path)
    }

    fn exchange_request_context(
        session: &HostedSidecarState,
    ) -> arkret_sdk::SidecarExchangeRequestContext {
        arkret_sdk::SidecarExchangeRequestContext {
            source_track_ref: Some(arkret_sdk::SidecarSourceTrackRef {
                realm_id: arkret_sdk::RealmId::new(session.source_realm_id.clone()).unwrap(),
                strand_id: arkret_sdk::StrandId::new(session.source_strand_id.clone()).unwrap(),
                track_name: "discussion".to_owned(),
            }),
            source_hlc: arkret_sdk::Hlc::new("01970e589d21-0001-a13f9c2e").unwrap(),
            client_order_key: "device-1-1".to_owned(),
            addressed_agent_ids: vec![
                crate::mls_api_helpers::principal_core_id(EXCHANGE_AGENT).unwrap(),
            ],
            coordinator_agent_id: None,
            source_event_id: None,
        }
    }

    fn exchange_pending_submission(session: &HostedSidecarState) -> PendingSidecarSubmission {
        PendingSidecarSubmission {
            access: None,
            controller_account_id: controller_account(),
            sidecar_id: session.sidecar_id.clone(),
            source_strand_id: session.source_strand_id.clone(),
            exchange_id: "exchange-01964137000000000008".to_owned(),
            request_context: exchange_request_context(session),
            message_id: "msg:019f0000-0000-7000-8000-0000000000aa".to_owned(),
            local_operation_id: "op:019f0000-0000-7000-8000-0000000000ab".to_owned(),
        }
    }

    #[test]
    fn pending_sidecar_submission_is_client_local_and_reused_for_retry() {
        let mut store = exchange_test_store("pending");
        let session = session(false);
        let pending = exchange_pending_submission(&session);
        let intent = sidecar_submission_intent_digest(
            &session.source_strand_id,
            "hello @assistant",
            &[EXCHANGE_AGENT.to_owned()],
        );
        save_pending_sidecar_submission(&mut store, &intent, &pending).unwrap();

        // The record is a client-local plain_local_data entry, never an
        // account-data type, and never enters the fold cache.
        assert!(
            store
                .plain_local_data_keys()
                .iter()
                .any(|key| { key.starts_with("org.arkret.inkson.sidecar_pending_submission.v1:") })
        );
        assert!(
            cached_sidecar_exchange_projections(
                &store,
                &controller_account(),
                session.source_realm_id.as_str()
            )
            .is_err()
        );

        // A retry of the same intent resolves the SAME exchange_id.
        let reloaded = load_pending_sidecar_submission(
            &store,
            EXCHANGE_ACCOUNT,
            &session.source_strand_id,
            &intent,
        )
        .unwrap();
        assert_eq!(reloaded.exchange_id, pending.exchange_id);
        assert_eq!(reloaded.request_context, pending.request_context);

        // A different intent (different body) does NOT reuse the record.
        let other_intent = sidecar_submission_intent_digest(
            &session.source_strand_id,
            "different body",
            &[EXCHANGE_AGENT.to_owned()],
        );
        assert!(
            load_pending_sidecar_submission(
                &store,
                EXCHANGE_ACCOUNT,
                &session.source_strand_id,
                &other_intent,
            )
            .is_none()
        );

        remove_pending_sidecar_submission(
            &mut store,
            EXCHANGE_ACCOUNT,
            &session.source_strand_id,
            &intent,
        );
        assert!(pending_sidecar_submissions(&store, EXCHANGE_ACCOUNT).is_empty());
    }

    #[test]
    fn legacy_exchange_cache_never_becomes_current_projection() {
        let mut store = exchange_test_store("legacy-cache");
        let session = session(false);
        store.save_plain_local_data(
            format!(
                "{SIDECAR_EXCHANGE_FOLD_CACHE_PREFIX}:{EXCHANGE_ACCOUNT}:{}:legacy",
                session.sidecar_id
            ),
            serde_json::json!({"status": "complete", "sidecar_id": session.sidecar_id}).to_string(),
        );
        assert!(
            cached_sidecar_exchange_projections(
                &store,
                &controller_account(),
                &session.source_realm_id,
            )
            .is_err()
        );
    }

    #[cfg(feature = "wasm-localstorage-secrets-test")]
    #[test]
    fn fold_evidence_rejects_unverified_history() {
        let store = exchange_test_store("unverified-fold");
        let session = session(false);
        assert!(
            sidecar_fold_evidence_canonical_json(
                &store,
                &controller_account(),
                &session.source_realm_id,
            )
            .is_err()
        );
    }

    #[test]
    fn sidecar_submission_guard_blocks_concurrent_same_intent() {
        let strand = "ak:strand:AZTCRuIIAbIOwW3znwmstLFWrufZL_NdCOg0IKmx_ZxU";
        let intent = "guard-test-intent-digest";
        let first = try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, intent);
        assert!(first.is_some());
        assert!(
            try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, intent).is_none(),
            "the same intent cannot start a second concurrent submit"
        );
        assert!(
            try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, "other-intent").is_some(),
            "different intents are independent"
        );
        drop(first);
        assert!(
            try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, intent).is_some(),
            "dropping the guard releases the slot"
        );
    }

    #[test]
    fn one_privacy_gate_blocks_private_sidecar_data_on_every_shared_surface() {
        let mut store = exchange_test_store("privacy-gate");
        let session = session(false);
        let pending = exchange_pending_submission(&session);
        save_pending_sidecar_submission(&mut store, "privacy-gate", &pending).unwrap();
        let gate = SidecarPrivacyGate::from_store(&store, EXCHANGE_ACCOUNT);

        for surface in [
            SidecarDisclosureSurface::Search,
            SidecarDisclosureSurface::Unread,
            SidecarDisclosureSurface::Watch,
            SidecarDisclosureSurface::Notification,
            SidecarDisclosureSurface::PublicExport,
            SidecarDisclosureSurface::SharedPublish,
        ] {
            assert!(
                gate.allows_strand(surface, &session.source_strand_id),
                "{surface:?} must keep the attached shared source Strand"
            );
        }

        assert!(
            gate.validate_public_export(&serde_json::json!({
                "body": "ordinary looking preview",
                "internal_locator": "ak:realm:ARtoYyyaAqwT8z7xX2YLO-x_zdkPXEy8ygoDx-tu-5fm",
            }))
            .is_err()
        );
        assert!(!gate.allows_serialized(
            SidecarDisclosureSurface::Notification,
            &serde_json::json!({
                "body": format!("internal locator {}", session.sidecar_id),
            }),
        ));
        assert!(gate.allows_serialized(
            SidecarDisclosureSurface::PublicExport,
            &serde_json::json!({
                "body": "controller-approved shared summary",
                "strand_id": session.source_strand_id,
            }),
        ));
    }

    #[test]
    fn explicit_publish_requires_verified_exchange_current() {
        let mut store = exchange_test_store("explicit-publish");
        let session = session(false);
        let pending = exchange_pending_submission(&session);
        save_pending_sidecar_submission(&mut store, "explicit-publish", &pending).unwrap();
        let gate = SidecarPrivacyGate::from_store(&store, EXCHANGE_ACCOUNT);

        let unconfirmed =
            gate.validate_shared_publish(false, &session.source_strand_id, "approved summary");
        assert!(unconfirmed.is_err());

        let leaked_identifier = gate.validate_shared_publish(
            true,
            &session.source_strand_id,
            &format!("internal {}", session.sidecar_id),
        );
        assert!(leaked_identifier.is_err());

        let blocked = gate.validate_shared_publish(
            true,
            &session.source_strand_id,
            "controller-approved shared summary",
        );
        assert!(blocked.is_err());
    }
}
