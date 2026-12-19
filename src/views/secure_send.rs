//! Shared E2EE "Send Secure" pipeline.
//!
//! This module owns the MLS core + operation construction + message
//! submission used by the Chat discussion view to send an
//! encrypted `ak.message.create`. It was extracted from the verified Chat
//! "Send Secure" flow so encryption and durable ratchet persistence stay in
//! one path.
//!
//! Boundary: this module performs everything that MUST be identical across the
//! message-write path —
//!   1. MLS encrypt of the canonical Content Block bytes (`run_local_mls_encrypt` →
//!      `mls::runtime::encrypt_message_with_device_snapshot`),
//!   2. spec-canonical `ak.schema.encrypted_envelope.v1` wrap bound to the accepted group-state
//!      ref,
//!   3. `ak.message.create` payload build (with reply-to + message id),
//!   4. durable sender-ratchet persistence before submission.
//!
//! UI-shaped concerns stay in the caller: the optimistic bubble, draft
//! recovery, author-owned sidecar persistence, and status
//! text. The caller drives these off the typed [`SecureSendBuild`] /
//! [`SecureSendOutcome`] returned here.

use std::cell::RefCell;
use std::rc::Rc;

use glory::{Bond, Scope, Vary};

use crate::presentation::InksonContext;
use crate::state::AccountCommitState;

pub(crate) type LocalMlsEncryptResult = crate::mls::runtime::DeviceSnapshotEncryption;

/// Ephemeral dependencies of the UI's read-only readiness probe.
#[derive(Clone, PartialEq)]
struct SendReadinessKey {
    scope: Option<arkret_sdk::ScopeRef>,
    device: arkret_sdk::DeviceId,
    authority: Option<arkret_sdk::AccountId>,
    generation: u64,
    commit_state: AccountCommitState,
    reset_required: bool,
    detail_invalidated: bool,
    persistence_healthy: bool,
    private_root_available: bool,
    creator_revision: u64,
    ui_generation: u64,
    scope_current: Option<crate::current_projection::ScopeMlsCurrent>,
    scope_current_source: Option<(arkret_sdk::StreamRef, arkret_sdk::CurrentRevision)>,
    checkpoint: Option<(
        u64,
        Option<arkret_sdk::EventId>,
        arkret_canonical::Timestamp,
    )>,
}

fn scope_current_evidence(
    view: Option<&crate::current_projection::RealmCurrentView>,
    scope: &arkret_sdk::ScopeRef,
) -> (
    crate::current_projection::ScopeMlsCurrent,
    Option<(arkret_sdk::StreamRef, arkret_sdk::CurrentRevision)>,
) {
    let current = view
        .map(|view| view.scope_mls_current(scope))
        .unwrap_or(crate::current_projection::ScopeMlsCurrent::Unknown);
    let source = view
        .and_then(|view| {
            scope.realm_id().and_then(|realm| {
                view.entries_for(realm.as_str())
                    .map(|entries| (realm, entries))
            })
        })
        .and_then(|(realm, entries)| {
            let stream = arkret_sdk::StreamRef::Realm {
                realm_id: realm.clone(),
            };
            entries.iter().find_map(|entry| match entry {
                arkret_sdk::CurrentState::Value {
                    selector: arkret_sdk::CurrentSelector::MlsGroup { scope_ref },
                    revision,
                    ..
                } if scope_ref == scope => Some((stream.clone(), revision.clone())),
                _ => None,
            })
        });
    (current, source)
}

#[derive(Clone)]
pub(crate) struct ScopeSendProbe {
    pub gate: Option<crate::mls::send_gate::MlsSendGate>,
    pub checking: bool,
    pub blocked_reason: Option<String>,
}

impl ScopeSendProbe {
    /// Background revalidation must not swallow a user's activation. This is
    /// only permission to begin an intent: authoring independently resolves and
    /// checks the fresh durable scope before encryption or submission.
    pub(crate) fn accepts_submission_intent(&self) -> bool {
        self.gate.is_some() || self.checking
    }
}

/// Observe the exact durable scope cut. No ready result crosses an account,
/// device, private-root, current-source, creator-commit, or UI-generation change.
pub(crate) fn scope_send_probe(
    ui_scope: &Scope,
    context: Rc<InksonContext>,
    target: Vary<Option<arkret_sdk::ScopeRef>>,
    device: Vary<arkret_sdk::DeviceId>,
) -> Bond<ScopeSendProbe> {
    let creator_revision = ui_scope.cage(0_u64);
    let weak = ui_scope.downgrade();
    if let Err(error) = ui_scope.spawn(async move {
        let mut changes = crate::outbound_store::subscribe_creator_committed_changes();
        loop {
            let revision = *changes.borrow_and_update();
            if weak.upgrade().is_none() {
                break;
            }
            if creator_revision.get_untracked() != revision {
                let _ = creator_revision.try_revise(|value| *value = revision);
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
    }) {
        ui_scope.report_error(error);
    }
    let committed_account_revision = ui_scope.cage(0_u64);
    let weak_committed = ui_scope.downgrade();
    if let Err(error) = ui_scope.spawn(async move {
        let mut changes = crate::state::subscribe_committed_account_changes();
        loop {
            let revision = *changes.borrow_and_update();
            if weak_committed.upgrade().is_none() {
                break;
            }
            if committed_account_revision.get_untracked() != revision {
                let _ = committed_account_revision.try_revise(|value| *value = revision);
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
    }) {
        ui_scope.report_error(error);
    }
    let key_context = context.clone();
    let key = ui_scope.bond(move || {
        let _ = key_context.state_revision.get();
        let _ = committed_account_revision.get();
        let scope = target.get();
        let device = device.get();
        key_context.state_store.read(|state| {
            let authority = state.active_authority();
            let private_root_available = authority.as_ref().is_some_and(|authority| {
                let secure = crate::secure_key_store::default_secure_key_store("inkson");
                crate::mls::runtime::load_device_checkpoint_secret(
                    secure.as_ref(),
                    authority,
                    &device,
                )
                .is_ok()
            });
            let checkpoint = scope
                .as_ref()
                .and_then(|scope| state.durable_mls_checkpoint_for_scope(scope).ok().flatten())
                .map(|snapshot| {
                    (
                        snapshot.epoch,
                        snapshot.group_state_event_id,
                        snapshot.recorded_at,
                    )
                });
            let detail_invalidated = scope
                .as_ref()
                .and_then(arkret_sdk::ScopeRef::realm_id)
                .is_some_and(|realm_id| state.realm_detail_invalidated(realm_id.as_str()));
            // The verified view can finish at the same account generation. Its
            // exact scope value/source must wake an Unknown probe and fence any
            // in-flight result from the previous MLS epoch or current revision.
            let view = state.current_product_view();
            let evidence = scope.as_ref().map(|scope| {
                if let arkret_sdk::ScopeRef::Realm {
                    realm_id: sidecar_id,
                } = scope
                    && let Ok((snapshot, _)) = state.verified_sidecar_inputs(sidecar_id.as_str())
                {
                    use crate::current_projection::{ScopeMlsCurrent, current_mls_group};
                    let current = current_mls_group(&snapshot.current_state_entries, scope)
                        .map(ScopeMlsCurrent::Activated)
                        .unwrap_or(ScopeMlsCurrent::NotActivated);
                    let stream = arkret_sdk::StreamRef::Realm {
                        realm_id: sidecar_id.clone(),
                    };
                    let source =
                        snapshot
                            .current_state_entries
                            .iter()
                            .find_map(|entry| match entry {
                                arkret_sdk::CurrentState::Value {
                                    selector: arkret_sdk::CurrentSelector::MlsGroup { scope_ref },
                                    revision,
                                    ..
                                } if scope_ref == scope => Some((stream.clone(), revision.clone())),
                                _ => None,
                            });
                    return (current, source);
                }
                scope_current_evidence(view.as_ref(), scope)
            });
            let captured = SendReadinessKey {
                scope,
                device,
                authority,
                generation: state.current_generation(),
                commit_state: state.account_commit_state(),
                reset_required: state.current_reset_required(),
                detail_invalidated,
                persistence_healthy: state.persist_error().is_none(),
                private_root_available,
                creator_revision: creator_revision.get(),
                ui_generation: key_context.session_generation.get(),
                scope_current: evidence.as_ref().map(|(current, _)| current.clone()),
                scope_current_source: evidence.and_then(|(_, source)| source),
                checkpoint,
            };
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            {
                let view = state.current_product_view();
                let view_matches_scope = captured
                    .scope
                    .as_ref()
                    .and_then(|scope| scope.realm_id())
                    .is_some_and(|realm| {
                        view.as_ref()
                            .is_some_and(|view| view.realm_id == realm.as_str())
                    });
                let current_cut_ready =
                    view_matches_scope && view.as_ref().is_some_and(|view| view.complete_cut);
                let required_ready =
                    view_matches_scope && view.as_ref().is_some_and(|view| view.ready());
                let realm_genesis_present = view_matches_scope
                    && view.as_ref().is_some_and(|view| {
                        view.entries.iter().any(|entry| {
                            matches!(
                                entry,
                                arkret_sdk::CurrentState::Value {
                                    selector: arkret_sdk::CurrentSelector::RealmGenesis,
                                    ..
                                }
                            )
                        })
                    });
                let scope_current_known = captured.scope.as_ref().is_some_and(|scope| {
                    state
                        .installed_scope_mls_current(scope)
                        .activated()
                        .is_some()
                });
                tracing::warn!(
                    captured_generation = captured.generation,
                    scope_present = captured.scope.is_some(),
                    authority_present = captured.authority.is_some(),
                    detail_invalidated = captured.detail_invalidated,
                    reset_required = captured.reset_required,
                    persistence_healthy = captured.persistence_healthy,
                    private_root_available = captured.private_root_available,
                    checkpoint_present = captured.checkpoint.is_some(),
                    creator_revision = captured.creator_revision,
                    current_cut_ready,
                    view_matches_scope,
                    realm_genesis_present,
                    required_ready,
                    scope_current_known,
                    "MLS send readiness dependencies observed"
                );
            }
            captured
        })
    });
    let result = ui_scope.cage(
        None::<(
            SendReadinessKey,
            Result<crate::mls::send_gate::MlsSendGate, String>,
        )>,
    );
    let active = Rc::new(RefCell::new(None::<glory::core::TaskToken>));
    let last_key = Rc::new(RefCell::new(None::<SendReadinessKey>));
    let owner = ui_scope.downgrade();
    ui_scope.effect(move || {
        let captured = key.get();
        if last_key.borrow().as_ref() == Some(&captured) {
            return;
        }
        *last_key.borrow_mut() = Some(captured.clone());
        if let Some(task) = active.borrow_mut().take() {
            task.cancel();
        }
        let Some(scope) = owner.upgrade() else { return };
        let context = context.clone();
        let state_store = context.state_store.handle();
        let generation = context.session_generation.get_untracked();
        let account = context.active_account.get_untracked();
        let failed = captured.clone();
        match scope.spawn(async move {
            let gate = if let Some(scope) = captured.scope.as_ref().filter(|_| {
                !captured.reset_required
                    && !captured.detail_invalidated
                    && captured.persistence_healthy
                    && captured.commit_state == AccountCommitState::Ready
            }) {
                let store = state_store.clone();
                let input = crate::mls::send_gate::MlsSendGateInput::capture(&store, scope);
                let outcome = crate::mls::send_gate::resolve_restorable_mls_send_gate(
                    &input,
                    scope,
                    &captured.device,
                )
                .await;
                if context.session_matches(generation, &account)
                    && key.try_get().is_ok_and(|key| key == captured)
                    && let Err(error) = &outcome
                    && let Some(blocked) =
                        error.downcast_ref::<crate::mls::send_gate::MlsSendGateBlocked>()
                    && blocked == &crate::mls::send_gate::MlsSendGateBlocked::EpochUpdateRequired
                    && matches!(scope, arkret_sdk::ScopeRef::Realm { .. })
                    && store.read(|state| state.active_authority() == captured.authority)
                    && store.read(|state| {
                        scope.realm_id().is_some_and(|realm| {
                            state.mls_coverage_stale_reason(realm.as_str()).is_none()
                        })
                    })
                {
                    store.write(|state| {
                        crate::mls::coverage_liveness::note_send_gate_blocked_in_store(
                            state, scope, blocked,
                        );
                    });
                }
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                if let Err(error) = &outcome {
                    tracing::warn!(%error, "MLS send readiness probe failed");
                }
                outcome.map_err(|error| error.to_string())
            } else {
                Err(if captured.reset_required {
                    "Waiting for a fresh account baseline".to_owned()
                } else if captured.detail_invalidated {
                    "Waiting for the Realm current state to refresh".to_owned()
                } else if !captured.persistence_healthy {
                    "Local state could not be saved".to_owned()
                } else if captured.commit_state == AccountCommitState::Unavailable {
                    "Durable account checkpoint is unavailable".to_owned()
                } else if captured.commit_state == AccountCommitState::Pending {
                    "Waiting for durable account checkpoint commit".to_owned()
                } else {
                    "No content scope is selected".to_owned()
                })
            };
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            {
                let current = key.get_untracked();
                tracing::warn!(
                    captured_generation = captured.generation,
                    current_generation = current.generation,
                    current_detail_invalidated = current.detail_invalidated,
                    current_reset_required = current.reset_required,
                    current_persistence_healthy = current.persistence_healthy,
                    key_still_current = current == captured,
                    gate_ready = gate.is_ok(),
                    encrypted =
                        matches!(&gate, Ok(crate::mls::send_gate::MlsSendGate::Encrypted(_))),
                    probe_attempted = captured.scope.is_some()
                        && !captured.reset_required
                        && !captured.detail_invalidated
                        && captured.persistence_healthy,
                    "MLS send readiness probe completed"
                );
            }
            if context.session_matches(generation, &account)
                && key.try_get().is_ok_and(|key| key == captured)
            {
                let _ = result.try_revise(|result| *result = Some((captured, gate)));
            }
        }) {
            Ok(task) => *active.borrow_mut() = Some(task),
            Err(error) => {
                let _ =
                    result.try_revise(|result| *result = Some((failed, Err(error.to_string()))));
            }
        }
    });
    ui_scope.bond(move || {
        let current_key = key.get();
        result.with(|result| {
            let completed = result
                .as_ref()
                .filter(|(captured, _)| captured == &current_key);
            let committed_in_flight = current_key.commit_state == AccountCommitState::Pending;
            ScopeSendProbe {
                gate: completed.and_then(|(_, gate)| gate.as_ref().ok().cloned()),
                blocked_reason: if committed_in_flight
                    && current_key.scope.is_some()
                    && !current_key.reset_required
                    && !current_key.detail_invalidated
                    && current_key.persistence_healthy
                {
                    None
                } else {
                    completed.and_then(|(_, gate)| gate.as_ref().err().cloned())
                },
                checking: (completed.is_none() || committed_in_flight)
                    && current_key.commit_state != AccountCommitState::Unavailable
                    && current_key.scope.is_some()
                    && !current_key.reset_required
                    && !current_key.detail_invalidated
                    && current_key.persistence_healthy,
            }
        })
    })
}

/// Encrypt `plaintext_bytes` under the Realm MLS group and return the
/// structured MLS payload + the canonical AAD it was bound to. Epoch
/// transitions are reconciled separately; a content send only consumes an
/// already accepted group-state reference.
///
/// Runs on wasm: the underlying `mls::runtime::encrypt_message_with_device_snapshot`
/// uses the same wasm-enabled OpenMLS path as kanban strand-content encryption.
///
/// On any failure (missing Welcome/snapshot, restore fails, encrypt fails),
/// preserve the typed runtime error so the caller can surface the actual
/// fail-closed reason instead of a generic "could not produce" message.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_local_mls_encrypt(
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    plaintext_bytes: &[u8],
    metadata_plaintext_bytes: Option<&[u8]>,
    expected_sender_domain: Option<&str>,

    sidecar_id: Option<&arkret_sdk::RealmId>,
    content_material: arkret_models_crypto::EventContentMaterial,
    metadata_material: Option<arkret_models_crypto::EventContentMaterial>,
) -> Result<LocalMlsEncryptResult, crate::mls::runtime::MlsRuntimeError> {
    let block =
        serde_json::from_slice::<arkret_sdk::ContentBlock>(plaintext_bytes).map_err(|error| {
            crate::mls::runtime::MlsRuntimeError::Serialize(format!(
                "message plaintext is not a ContentBlock: {error}"
            ))
        })?;
    block
        .validate_media_carrier(true)
        .map_err(|error| crate::mls::runtime::MlsRuntimeError::Serialize(error.to_string()))?;
    if let Some(metadata) = metadata_plaintext_bytes {
        serde_json::from_slice::<arkret_sdk::MessageMetadata>(metadata).map_err(|error| {
            crate::mls::runtime::MlsRuntimeError::Serialize(format!(
                "message metadata plaintext is not MessageMetadata: {error}"
            ))
        })?;
    }
    run_local_mls_encrypt_for_event(
        state_store,
        realm_id,
        authority,
        device_id,
        arkret_sdk::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        arkret_sdk::EventKind::MessageCreate.as_str(),
        plaintext_bytes,
        metadata_plaintext_bytes.map(|_| arkret_sdk::MESSAGE_METADATA_MLS_CONTENT_TYPE),
        metadata_plaintext_bytes,
        expected_sender_domain,
        sidecar_id,
        content_material,
        metadata_material,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_local_mls_encrypt_for_event(
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    content_type: &str,
    event_kind: &str,
    plaintext_bytes: &[u8],
    metadata_content_type: Option<&str>,
    metadata_plaintext_bytes: Option<&[u8]>,
    expected_sender_domain: Option<&str>,

    sidecar_id: Option<&arkret_sdk::RealmId>,
    content_material: arkret_models_crypto::EventContentMaterial,
    metadata_material: Option<arkret_models_crypto::EventContentMaterial>,
) -> Result<LocalMlsEncryptResult, crate::mls::runtime::MlsRuntimeError> {
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let effective_scope = if let Some(sidecar_id) = sidecar_id {
        arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        }
    } else {
        arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id.to_owned()).map_err(|error| {
                crate::mls::runtime::MlsRuntimeError::Serialize(format!(
                    "invalid Realm id for encrypted content: {error:?}"
                ))
            })?,
        }
    };
    let snapshot = state_store
        .read(|store| store.mls_checkpoint_for_scope(&effective_scope))
        .ok_or(crate::mls::runtime::MlsRuntimeError::MissingWelcome)?;
    let group_state_ref = state_store
        .read(|store| {
            store.mls_group_state_ref_for_scope(
                &effective_scope,
                &snapshot.group_id,
                snapshot.epoch,
            )
        })
        .map_err(|_| crate::mls::runtime::MlsRuntimeError::EncryptionTransitionPending)?;
    state_store.write(|store| {
        crate::mls::runtime::encrypt_message_with_device_snapshot(
            store,
            secure_store.as_ref(),
            realm_id,
            authority,
            device_id,
            content_type,
            event_kind,
            group_state_ref,
            plaintext_bytes,
            metadata_content_type,
            metadata_plaintext_bytes,
            expected_sender_domain,
            sidecar_id,
            content_material,
            metadata_material,
        )
    })
}

/// Builds the encrypted write against an already accepted epoch reference.
pub(crate) type SecureMessagePlan = Box<
    dyn FnOnce(Option<&arkret_sdk::EventId>) -> Result<arkret_sdk::MessageAuthoringContent, String>
        + Send,
>;

/// A control Event this client authors and signs for itself.
pub(crate) type SecureControlPlan = Box<
    dyn FnOnce(Option<&arkret_sdk::EventId>) -> Result<crate::operation::LocalOperation, String>
        + Send,
>;

/// One ordinary message, ready to be completed by the account's own Station.
pub(crate) struct SecureMessageAuthoring {
    pub sealed_metadata: Option<arkret_sdk::MessageMetadata>,
    pub created_at: arkret_canonical::Timestamp,
    pub strand_id: String,
    pub blob_refs: Vec<String>,
    pub reply_to: Option<String>,
    pub plan: SecureMessagePlan,
}

/// What the accepted MLS epoch is being used to write.
///
/// An ordinary message and a Sidecar control Event share encryption under an
/// accepted epoch, and nothing else: a message is completed by
/// the Station and only signed here, while a control Event is authored here.
/// Keeping both in one enum is what stops the message path from quietly growing
/// a second, locally authored way to send.
pub(crate) enum SecureWritePlan {
    Message(Box<SecureMessageAuthoring>),
    Control(SecureControlPlan),
}

pub(crate) struct SecureSendBuild {
    /// Freezes the encrypted write against the accepted epoch reference.
    pub message_plan: SecureWritePlan,
    /// Holder-local identity of the message this send will author.
    ///
    /// Allocated here so the optimistic bubble and its author-owned plaintext
    /// sidecar can be keyed before the Event — which waits on the commit's
    /// accepted id — exists.
    pub message_local_operation_id: crate::operation::LocalOperationId,
    /// Exact executable MLS scope used for snapshot/ref persistence.
    pub effective_scope: arkret_sdk::ScopeRef,
}

/// Build the full encrypted send (MLS encrypt →
/// `ak.schema.encrypted_envelope.v1` wrap → `ak.message.create` payload) for a
/// discussion message.
///
/// Honest fail-closed: returns `Err(msg)` whenever the MLS group cannot be
/// loaded / encrypted / committed for this Realm. The caller MUST surface the
/// message and abort — never fall back to a plaintext or fake send.
///
/// `metadata_plaintext_bytes` — optional `encrypted_metadata` plaintext (the
/// canonical `MessageMetadata` JSON, e.g. carrying
/// `message_metadata.sidecar_exchange_binding`). It is MLS-encrypted under the
/// same group/epoch and the same AAD/visibility as the content and mounted on
/// the message payload's `encrypted_metadata` field; it never enters plaintext
/// `metadata`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_secure_send(
    api: &crate::transport::TransportClient,
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    _actor: &str,
    device_id: &arkret_sdk::DeviceId,
    strand_id: &str,
    local_message_id: &str,
    reply_to: Option<&str>,
    plaintext_bytes: &[u8],
    metadata_plaintext_bytes: Option<&[u8]>,

    sidecar_id: Option<arkret_sdk::RealmId>,
) -> Result<SecureSendBuild, String> {
    if state_store
        .read(|store| store.realm_projection_has_retired_minimal_metadata_marker(realm_id))
    {
        return Err("retired minimal-metadata Realm marker cannot authorize MLS send".to_owned());
    }
    let effective_scope = if let Some(sidecar_id) = sidecar_id.as_ref() {
        arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        }
    } else {
        arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())
                .map_err(|error| format!("invalid MLS Realm id: {error}"))?,
        }
    };
    crate::mls::creator_bootstrap::ensure_local_mls_transition_ready(
        &state_store.clone(),
        &effective_scope,
    )?;
    let attachment_refs = serde_json::from_slice::<arkret_sdk::ContentBlock>(plaintext_bytes)
        .map_err(|e| format!("private ContentBlock: {e}"))?
        .referenced_blobs()
        .map_err(|e| format!("private attachment references: {e}"))?;
    let created_at = crate::clock::now_utc_millis();
    let sealed_metadata: Option<arkret_sdk::MessageMetadata> = metadata_plaintext_bytes
        .map(serde_json::from_slice)
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut plaintext_message = crate::views::chat::model::chat_message_authoring_intent(
        strand_id,
        arkret_sdk::MessageAuthoringContent::Plaintext {
            content: serde_json::from_slice(plaintext_bytes).map_err(|e| e.to_string())?,
            metadata: sealed_metadata.clone().map(|mut metadata| {
                metadata.sidecar_exchange_binding = None;
                metadata.sidecar_exchange_ref = None;
                metadata
            }),
        },
        reply_to,
    )
    .map_err(|e| e.to_string())?;
    if let Some(metadata) = &sealed_metadata {
        plaintext_message.sidecar_exchange_binding = metadata.sidecar_exchange_binding.clone();
        plaintext_message.sidecar_exchange_ref = metadata.sidecar_exchange_ref.clone();
    }
    let submitter = api
        .event_submitter()
        .map_err(|e| e.to_string())?
        .with_authority(authority.clone())
        .with_state_store(state_store.clone());
    let mut timing = crate::event_submit::SendTiming::start();
    let frozen = submitter
        .prepare_message_encryption_intent(effective_scope.clone(), &plaintext_message, created_at)
        .await
        .map_err(|e| e.to_string())?;
    timing.mark("prepare encryption intent");
    let material = crate::mls::content_roots::prepare_material(
        api,
        state_store,
        &frozen,
        "/payload/encrypted_content",
        arkret_sdk::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        plaintext_bytes,
    )
    .await
    .map_err(|e| e.to_string())?;
    let metadata_material = if let Some(bytes) = metadata_plaintext_bytes {
        Some(
            crate::mls::content_roots::prepare_material(
                api,
                state_store,
                &frozen,
                "/payload/encrypted_metadata",
                arkret_sdk::MESSAGE_METADATA_MLS_CONTENT_TYPE,
                bytes,
            )
            .await
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    timing.mark("prepare content roots");
    let encryption = run_local_mls_encrypt(
        state_store,
        realm_id,
        authority,
        device_id,
        plaintext_bytes,
        metadata_plaintext_bytes,
        None,
        sidecar_id.as_ref(),
        material,
        metadata_material,
    )
    .map_err(|error| error.user_message())?;
    timing.mark("MLS encryption");

    let encrypted_payload = encryption.content;
    let encrypted_metadata_message = encryption.metadata;
    if metadata_plaintext_bytes.is_some() && encrypted_metadata_message.is_none() {
        return Err("Send Secure could not produce the MLS encrypted metadata".to_owned());
    }
    if encryption.member_ids.is_empty() {
        return Err("Send Secure could not resolve MLS group members".to_owned());
    }

    let base_group_state_ref = state_store
        .read(|store| {
            store.mls_group_state_ref_for_scope(
                &effective_scope,
                encrypted_payload.group_id.as_str(),
                encrypted_payload.epoch,
            )
        })?
        .to_string();
    let plan_scope = effective_scope.clone();
    // The caller's optimistic row is already keyed by `local_message_id`; the
    // queue slot has to answer to that same key, or the row it belongs to can
    // never be found again.
    let message_local_operation_id =
        crate::operation::LocalOperationId::from_holder_key(local_message_id);
    let plan_local_operation_id = message_local_operation_id.clone();
    let message_plan: SecureMessagePlan = Box::new(move |_accepted_commit| {
        // Wrap the MLS payload in the spec-canonical
        // `ak.schema.encrypted_envelope.v1` wire shape, binding
        // key_ref.group_state_ref to the Event that established this epoch.
        let group_state_ref = arkret_sdk::EventId::new(base_group_state_ref)
            .map_err(|error| format!("invalid MLS group-state Event id: {error}"))?;
        if encrypted_payload.pre_encryption_header.group_state_ref != group_state_ref {
            return Err(
                "MLS encrypted payload group-state reference changed after sealing".to_owned(),
            );
        }
        // Keep the exact sealed outer bytes and endpoint for local authoring.
        // Native producer qualification is independently checked before signing.
        let encryption_context = arkret_sdk::MessageEncryptionContext {
            scheme: encrypted_payload.pre_encryption_header.scheme.clone(),
            effective_scope: plan_scope,
            sender_domain: encrypted_payload
                .pre_encryption_header
                .sender_domain
                .clone(),
            producer: encrypted_payload
                .pre_encryption_header
                .material
                .content_context
                .producer
                .clone(),
            outer_event_digest: arkret_sdk::Hash::new(
                arkret_sdk::canonical::canonical_sha256(
                    &encrypted_payload.pre_encryption_header.material.outer_event,
                )
                .map_err(|error| format!("frozen message outer digest: {error}"))?,
            )
            .map_err(|error| format!("frozen message outer digest: {error}"))?,
        };
        let encrypted_content =
            arkret_sdk::mls::encrypted_envelope_from_payload(&encrypted_payload)
                .map_err(|err| format!("MLS encrypted envelope build failed: {err}"))?;
        let encrypted_metadata = encrypted_metadata_message
            .as_ref()
            .map(|metadata_payload| {
                // Same canonical wrap + AAD visibility + group-state binding as
                // the `encrypted_content` envelope.
                arkret_sdk::mls::encrypted_envelope_from_payload(metadata_payload)
                    .map_err(|err| format!("MLS encrypted metadata envelope build failed: {err}"))
            })
            .transpose()?;
        let _ = &plan_local_operation_id;
        Ok(arkret_sdk::MessageAuthoringContent::Mls {
            encrypted_content,
            encrypted_metadata,
            encryption_context,
        })
    });

    Ok(SecureSendBuild {
        message_plan: SecureWritePlan::Message(Box::new(SecureMessageAuthoring {
            sealed_metadata,
            created_at,
            strand_id: strand_id.to_owned(),
            blob_refs: attachment_refs,
            reply_to: reply_to
                .filter(|value| !value.trim().is_empty())
                .map(ToOwned::to_owned),
            plan: message_plan,
        })),
        message_local_operation_id,
        effective_scope,
    })
}

/// Build the controller-authored durable close Event for a verified Sidecar
/// completion request. The control plaintext is MLS encrypted under the
/// native Sidecar MLS group and the outer Event carries `after` refs for every
/// basis head. A successful submit is still only an accepted control Event;
/// callers must wait for history refold before presenting the exchange as
/// closed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_sidecar_exchange_control_send(
    api: &crate::transport::TransportClient,
    state_store: &crate::runtime::input::StateStoreHandle,
    realm_id: &str,
    authority: &arkret_sdk::AccountId,
    _actor: &str,
    device_id: &arkret_sdk::DeviceId,
    source_strand_id: &str,
    sidecar_id: arkret_sdk::RealmId,
    control: &arkret_sdk::SidecarExchangeControl,
) -> Result<SecureSendBuild, String> {
    control
        .validate_shape()
        .map_err(|error| format!("Sidecar exchange control validation failed: {error}"))?;
    let plaintext = serde_json::to_vec(control)
        .map_err(|error| format!("Sidecar exchange control encode failed: {error}"))?;
    let effective_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: sidecar_id.clone(),
    };
    let draft =
        arkret_sdk::EventContentDraft::<arkret_sdk::event_spec::SidecarExchangeControl>::new(
            effective_scope.clone(),
            arkret_sdk::ActorId::account(authority.clone()),
            crate::clock::now_utc_millis(),
        )
        .map_err(|e| e.to_string())?
        .with_semantic_refs(
            control
                .basis_event_ids
                .iter()
                .map(|id| arkret_sdk::SemanticRef::new(id.to_string(), "after"))
                .collect(),
        );
    let audience = state_store
        .read(|s| s.live_sidecar_audience(sidecar_id.as_str()).cloned())
        .ok_or_else(|| "Private audience is not current".to_owned())?;
    let input = crate::mls::send_gate::MlsSendGateInput::capture(state_store, &effective_scope);
    if matches!(
        crate::mls::send_gate::resolve_mls_send_gate(&input, &effective_scope)
            .await
            .map_err(|e| e.to_string())?,
        crate::mls::send_gate::MlsSendGate::Plaintext
    ) {
        let view = api
            .sdk_http_client()
            .map_err(|e| e.to_string())?
            .sidecar_get(&sidecar_id)
            .await
            .map_err(|e| e.to_string())?;
        view.validate().map_err(|e| e.to_string())?;
        if view.sidecar.id != sidecar_id
            || &view.sidecar.controller_account_id != authority
            || !crate::sidecar::is_plaintext(&view)
            || !crate::sidecar::same_audience(&audience, &view.audience_state)
            || !state_store.read(|store| crate::sidecar::host_ready(store, &view))
        {
            return Err("Sidecar audience is no longer current".into());
        }
        let payload = arkret_sdk::SidecarExchangeControlPayload {
            strand_id: arkret_sdk::StrandId::new(source_strand_id.to_owned())
                .map_err(|e| e.to_string())?,
            participant_authority_digest: Some(view.audience_state.participant_authority_digest),
            audience_revision: Some(view.audience_state.audience_revision),
            encrypted_payload: None,
            plaintext_control: Some(control.clone()),
        };
        payload.validate().map_err(|e| e.to_string())?;
        let id = crate::operation::LocalOperationId::new();
        let local = id.clone();
        let plan: SecureControlPlan = Box::new(move |_| {
            draft
                .install_payload(payload)
                .map(|intent| {
                    crate::operation::LocalOperation::new(intent).with_local_operation_id(local)
                })
                .map_err(|e| e.to_string())
        });
        return Ok(SecureSendBuild {
            effective_scope,
            message_local_operation_id: id,
            message_plan: SecureWritePlan::Control(plan),
        });
    }
    let prepared = api
        .event_submitter()
        .map_err(|e| e.to_string())?
        .with_authority(authority.clone())
        .with_state_store(state_store.clone())
        .prepare_content_intent(draft.intent())
        .await
        .map_err(|e| e.to_string())?;
    let draft = draft
        .with_prepared_outer(prepared)
        .map_err(|e| e.to_string())?;
    let material = crate::mls::content_roots::prepare_material(
        api,
        state_store,
        draft.intent(),
        "/payload/encrypted_payload",
        "application/vnd.arkret.sidecar-exchange-control+json",
        &plaintext,
    )
    .await
    .map_err(|e| e.to_string())?;
    let encryption = run_local_mls_encrypt_for_event(
        state_store,
        realm_id,
        authority,
        device_id,
        "application/vnd.arkret.sidecar-exchange-control+json",
        arkret_sdk::EventKind::SidecarExchangeControl.as_str(),
        &plaintext,
        None,
        None,
        None,
        Some(&sidecar_id),
        material,
        None,
    )
    .map_err(|error| error.user_message())?;
    let encrypted_payload = encryption.content;
    if encryption.metadata.is_some() || encryption.member_ids.is_empty() {
        return Err("Sidecar close produced an invalid MLS author result".to_owned());
    }
    let base_group_state_ref = state_store
        .read(|store| {
            store.mls_group_state_ref_for_scope(
                &effective_scope,
                encrypted_payload.group_id.as_str(),
                encrypted_payload.epoch,
            )
        })?
        .to_string();
    let source_strand_id = arkret_sdk::StrandId::new(source_strand_id.to_owned())
        .map_err(|error| format!("Sidecar close source Strand invalid: {error}"))?;
    let message_local_operation_id = crate::operation::LocalOperationId::new();
    let plan_local_operation_id = message_local_operation_id.clone();
    let message_plan: SecureControlPlan = Box::new(move |_accepted_commit| {
        let group_state_ref = arkret_sdk::EventId::new(base_group_state_ref)
            .map_err(|error| format!("invalid MLS group-state Event id: {error}"))?;
        if encrypted_payload.pre_encryption_header.group_state_ref != group_state_ref {
            return Err(
                "Sidecar close encrypted payload group-state reference changed after sealing"
                    .to_owned(),
            );
        }
        let encrypted_payload = arkret_sdk::mls::encrypted_envelope_from_payload(
            &encrypted_payload,
        )
        .map_err(|error| format!("Sidecar close encrypted envelope build failed: {error}"))?;
        let payload = arkret_sdk::SidecarExchangeControlPayload {
            strand_id: source_strand_id,
            participant_authority_digest: None,
            audience_revision: None,
            encrypted_payload: Some(encrypted_payload),
            plaintext_control: None,
        };
        draft
            .install_payload(payload)
            .map(|intent| {
                crate::operation::LocalOperation::new(intent)
                    .with_local_operation_id(plan_local_operation_id)
            })
            .map_err(|error| format!("Sidecar close SDK Event conversion failed: {error}"))
    });
    Ok(SecureSendBuild {
        message_plan: SecureWritePlan::Control(message_plan),
        message_local_operation_id,
        effective_scope,
    })
}

/// The result of submitting a [`SecureSendBuild`]: either the server-accepted
/// message event id or
/// a categorised failure the caller renders into its own UI.
pub(crate) enum SecureSendOutcome {
    /// The local signed submission and its current durable queue status.
    Sent {
        event_id: String,
        status: garth::SendQueueStatus,
    },
    /// The `ak.message.create` submission failed (commit, if any, accepted).
    MessageFailed { message: String },
    /// The typed authoring engine refused or could not complete the message.
    ///
    /// This is a classified answer, not a message: the caller renders the exact
    /// reason and knows from [`garth::MessageAuthoringFailure::recovery`]
    /// whether anything is still in flight.
    MessageAuthoringFailed {
        failure: Box<garth::MessageAuthoringFailure>,
    },
}

/// Submit a built secure send after the same-epoch sender ratchet is durable.
///
/// The caller owns all UI reconciliation: it inspects [`SecureSendOutcome`] to
/// clear/fail the optimistic bubble, persist the author sidecar, restore the
/// draft, and emit any audit receipt.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn submit_secure_send(
    context: Rc<InksonContext>,
    api: &crate::transport::TransportClient,
    state_store: &crate::runtime::input::StateStoreHandle,
    build: SecureSendBuild,
    realm_id: &str,
) -> SecureSendOutcome {
    let Ok(generation) = context.session_generation.try_get() else {
        return SecureSendOutcome::MessageFailed {
            message: "This application window is closed.".into(),
        };
    };
    let account = context.active_account.get_untracked();
    if account.is_none() {
        return SecureSendOutcome::MessageFailed {
            message: "Sign in again before sending.".into(),
        };
    }
    let SecureSendBuild {
        message_plan,
        message_local_operation_id,
        effective_scope,
    } = build;
    let sidecar_scope = matches!(
        &effective_scope,
        arkret_sdk::ScopeRef::Realm { realm_id }
            if state_store.read(|s| s.verified_sidecar_inputs(realm_id.as_str()).is_ok())
    );

    // `run_local_mls_encrypt` also advances the same-epoch send ratchet when
    // no commit is required. Freeze either path into the account-state writer
    // and await its IndexedDB barrier before the server can accept ciphertext
    // that a reload of this device would no longer be able to account for.
    let mut timing = crate::event_submit::SendTiming::start();
    let durable_state = match state_store.read(|store| store.begin_durable_flush()) {
        Ok(barrier) => barrier,
        Err(error) => {
            return SecureSendOutcome::MessageFailed {
                message: format!("begin durable MLS send-state persist: {error}"),
            };
        }
    };
    if let Err(error) = durable_state.wait().await {
        return SecureSendOutcome::MessageFailed {
            message: format!("durably persist MLS send state: {error}"),
        };
    }

    timing.mark("persist MLS ratchet");
    if !context.session_matches(generation, &account) {
        return SecureSendOutcome::MessageFailed {
            message: "Account or device changed. Open this conversation again.".into(),
        };
    }
    let control_event = match message_plan {
        SecureWritePlan::Message(authoring) => {
            let content = match (authoring.plan)(None) {
                Ok(content) => content,
                Err(message) => return SecureSendOutcome::MessageFailed { message },
            };
            return match crate::views::chat::model::send_ordinary_chat_message_with_blob_refs(
                api,
                state_store.clone(),
                realm_id,
                effective_scope,
                &authoring.strand_id,
                content,
                authoring.reply_to.as_deref(),
                message_local_operation_id.to_string(),
                authoring.blob_refs,
                authoring.sealed_metadata,
                authoring.created_at,
            )
            .await
            {
                Ok(resp) => SecureSendOutcome::Sent {
                    event_id: resp.event_id,
                    status: resp.status,
                },
                Err(failure) => {
                    // §2.4.1 `epoch_update_required`: record the receiver's
                    // coverage refusal so the per-Realm MLS effect advances the
                    // epoch instead of leaving the scope silently unsendable.
                    if !sidecar_scope
                        && matches!(
                            failure,
                            garth::MessageAuthoringFailure::EpochCommitPending { .. }
                        )
                    {
                        crate::mls::coverage_liveness::note_e2ee_epoch_update_required(
                            &state_store.clone(),
                            realm_id,
                            failure.detail(),
                        );
                    }
                    SecureSendOutcome::MessageAuthoringFailed {
                        failure: Box::new(failure),
                    }
                }
            };
        }
        SecureWritePlan::Control(plan) => match plan(None) {
            Ok(control_event) => control_event,
            Err(message) => return SecureSendOutcome::MessageFailed { message },
        },
    };
    match match api.event_submitter() {
        Ok(sub) => sub.submit_sdk_event(&control_event).await,
        Err(err) => Err(err),
    } {
        Ok(resp) => SecureSendOutcome::Sent {
            event_id: resp.event_id,
            status: resp.status,
        },
        // §2.4.1 `epoch_update_required`: record the receiver's coverage
        // refusal so the per-Realm MLS effect advances the epoch instead of
        // leaving the scope silently unsendable.
        Err(err)
            if !sidecar_scope
                && crate::mls::coverage_liveness::note_e2ee_submit_refusal(
                    &state_store.clone(),
                    realm_id,
                    &err,
                ) =>
        {
            SecureSendOutcome::MessageFailed {
                message: "Sending is paused until an MLS Commit covers the latest membership or \
                          key-access change; advancing the epoch"
                    .to_owned(),
            }
        }
        // Decision 0100 `epoch_mismatch`: a covering Commit already exists, so
        // nothing is repaired here. The frozen Event is never replayed; the
        // next attempt encrypts a new body once the current group is installed.
        Err(err)
            if crate::api_error::mls_send_refusal(&err)
                == Some(garth::MlsSendRefusal::EpochMismatch) =>
        {
            SecureSendOutcome::MessageFailed {
                message: "The MLS group moved to a newer epoch; refresh the group and send again \
                          to encrypt for the current epoch"
                    .to_owned(),
            }
        }
        Err(err) => SecureSendOutcome::MessageFailed {
            message: format!("Message send failed: {err}"),
        },
    }
}

#[cfg(test)]
mod readiness_current_tests {
    use arkret_sdk::{CurrentRevision, CurrentSelector, CurrentState};

    use super::*;
    use crate::current_projection::RealmCurrentView;

    fn scope() -> arkret_sdk::ScopeRef {
        arkret_sdk::ScopeRef::Realm {
            realm_id: "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6"
                .parse()
                .unwrap(),
        }
    }

    fn key(view: Option<&RealmCurrentView>) -> SendReadinessKey {
        let scope = scope();
        let (current, source) = scope_current_evidence(view, &scope);
        SendReadinessKey {
            scope: Some(scope),
            device: "ak:device:01964137-0000-7000-8000-0000000000a1"
                .parse()
                .unwrap(),
            authority: None,
            generation: 7,
            commit_state: AccountCommitState::Ready,
            reset_required: false,
            detail_invalidated: false,
            persistence_healthy: true,
            private_root_available: false,
            creator_revision: 0,
            ui_generation: 0,
            checkpoint: None,
            scope_current: Some(current),
            scope_current_source: source,
        }
    }

    fn row(epoch: u64, position: u64) -> CurrentState {
        let scope = scope();
        CurrentState::Value {
            selector: CurrentSelector::MlsGroup {
                scope_ref: scope.clone(),
            },
            revision: CurrentRevision {
                commit_id: arkret_sdk::StreamCommitId::from_digest([position as u8; 32]),
                stream_position: position,
            },
            value: serde_json::json!({
                "effective_scope": scope,
                "genesis_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "current_mls_commit_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", "epoch": (epoch).to_string(),
                "current_key_access_revision": "2", "covered_key_access_revision": "2",
                "public_tree_ref": "ak:blob:sha256:431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460"
            }),
        }
    }

    #[test]
    fn verified_scope_current_wakes_unknown_probe_and_fences_same_generation_results() {
        let realm = scope().effective_scope_key().unwrap().to_string();
        let partial = RealmCurrentView::new(&realm, vec![], false).unwrap();
        let plaintext = RealmCurrentView::new(&realm, vec![], true).unwrap();
        let encrypted = RealmCurrentView::new(&realm, vec![row(4, 9)], true).unwrap();
        let next_epoch = RealmCurrentView::new(&realm, vec![row(5, 10)], true).unwrap();
        let next_source = RealmCurrentView::new(&realm, vec![row(4, 10)], true).unwrap();
        let unknown = key(Some(&partial));
        assert!(unknown == key(None));
        assert!(unknown != key(Some(&plaintext)));
        assert!(key(Some(&plaintext)) != key(Some(&encrypted)));
        assert!(key(Some(&encrypted)) != key(Some(&next_epoch)));
        assert!(key(Some(&encrypted)) != key(Some(&next_source)));
        // These transitions happen without an account-generation change. The
        // production async fence must reject every earlier captured key.
        assert_eq!(unknown.generation, key(Some(&next_source)).generation);
        let other = RealmCurrentView::new(
            "ak:realm:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM",
            vec![],
            true,
        )
        .unwrap();
        assert!(
            key(Some(&other)) == unknown,
            "another Realm cannot unblock this scope"
        );
    }
}
