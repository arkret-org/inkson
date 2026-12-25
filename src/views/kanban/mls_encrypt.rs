use arkret_wire::event_kind_str;
use serde_json::{Value, json};

use super::model::*;
use super::{
    card_detail_update_patch, collect_encryptable_private_patch_values,
    kanban_plaintext_block_reason, replace_private_patch_values,
};
use crate::state::LocalStateStore;
use crate::transport::auth::with_authed_api;
use crate::views::helpers::short_protocol_id;

/// Marker retained in the private helper result so plaintext and encrypted
/// call sites share one shape. Content writes never author MLS transitions;
/// they consume the Station-accepted epoch or pause for reconciliation.
#[derive(Default, Debug)]
pub(super) struct EncryptedWriteMlsEvents;

/// An encrypted patch whose envelopes still need the epoch's group-state
/// reference.
///
/// The reference is the `event_id` of the already accepted Event that
/// established the epoch. Application content never substitutes a draft ref.
#[derive(Debug)]
pub(super) struct EncryptedPatchPlan {
    frozen: Option<arkret_sdk::EventIntent>,
    patch: Value,
    paths: Vec<String>,
    payloads: Vec<Value>,
    group_id: Option<arkret_sdk::MlsGroupId>,
    epoch: u64,
    accepted_group_state_ref: Option<String>,
}

impl EncryptedPatchPlan {
    /// A plaintext write: nothing to seal.
    fn plaintext(patch: Value) -> Self {
        Self {
            frozen: None,
            patch,
            paths: Vec::new(),
            payloads: Vec::new(),
            group_id: None,
            epoch: 0,
            accepted_group_state_ref: Some(String::new()),
        }
    }

    pub(super) fn is_plaintext(&self) -> bool {
        self.payloads.is_empty()
    }

    /// The reference this plan needs, given the Events this write authored.
    pub(super) fn resolve_group_state_ref(
        &self,
        commit: Option<&arkret_sdk::EventId>,
        genesis: Option<&arkret_sdk::EventId>,
    ) -> Result<String, String> {
        if let Some(accepted) = self.accepted_group_state_ref.as_ref() {
            return Ok(accepted.clone());
        }
        let _ = (commit, genesis);
        Err("encrypted write has no accepted group-state reference for its epoch".to_owned())
    }

    /// Seal every envelope against the accepted epoch reference.
    pub(super) fn seal(
        self,
        commit: Option<&arkret_sdk::EventId>,
        genesis: Option<&arkret_sdk::EventId>,
    ) -> Result<Value, String> {
        if self.is_plaintext() {
            return Ok(self.patch);
        }
        let group_state_ref = self.resolve_group_state_ref(commit, genesis)?;
        let group_state_ref = arkret_sdk::EventId::new(group_state_ref)
            .map_err(|error| format!("invalid patch group-state Event id: {error}"))?;
        let mut sealed = Vec::with_capacity(self.payloads.len());
        for value in &self.payloads {
            let payload = serde_json::from_value::<arkret_sdk::EncryptedPayload>(value.clone())
                .map_err(|error| format!("invalid encrypted patch payload: {error}"))?;
            if self.group_id.as_ref() != Some(&payload.group_id) || payload.epoch != self.epoch {
                return Err(
                    "encrypted patch values do not share one MLS group and epoch".to_owned(),
                );
            }
            if payload.pre_encryption_header.group_state_ref != group_state_ref {
                return Err(
                    "encrypted patch group-state reference changed after sealing".to_owned(),
                );
            }
            let envelope = arkret_sdk::mls::encrypted_envelope_from_payload(&payload)
                .map_err(|error| format!("build encrypted Strand patch envelope: {error}"))?;
            sealed.push(
                serde_json::to_value(envelope).map_err(|error| {
                    format!("serialize encrypted Strand patch envelope: {error}")
                })?,
            );
        }
        let mut patch = self.patch;
        replace_private_patch_values(&mut patch, &self.paths, sealed)?;
        Ok(patch)
    }
}

#[derive(Clone, Debug)]
pub(super) struct SidecarTrackWriteContext {
    pub sidecar_id: Option<arkret_sdk::RealmId>,
    pub ready: bool,
}

fn active_scope_matches_write_identity(
    scope: &crate::secure_key_store::ActiveDeviceSeedScope,
    actor_id: &str,
    device_id: &str,
) -> bool {
    crate::mls_api_helpers::principal_core_id(actor_id).is_ok_and(|actor_core| {
        scope.authority.principal_id == actor_core && scope.device_id.as_str() == device_id
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn encrypt_private_card_detail_patch_values_for_effective_scope(
    api: &crate::transport::TransportClient,
    patch: Value,
    realm_id: &str,
    strand_id: &str,
    actor_id: &str,
    device_id: &str,
    state_store: SharedStateStore,
    sidecar: Option<&SidecarTrackWriteContext>,
    expected_commit_id: Option<arkret_sdk::StreamCommitId>,
    expected_synthesis_commit_id: Option<arkret_sdk::StreamCommitId>,
) -> Result<(EncryptedPatchPlan, EncryptedWriteMlsEvents), String> {
    let account_scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| "active account authority is unavailable".to_owned())?;
    if !active_scope_matches_write_identity(&account_scope, actor_id, device_id) {
        return Err("encrypted write identity does not match the active account".to_owned());
    }
    if !collect_encryptable_private_patch_values(&patch)?.is_empty() {
        let realm_id_typed = arkret_sdk::RealmId::new(realm_id.to_owned())
            .map_err(|error| format!("invalid card Realm id: {error}"))?;
        let effective_scope = match sidecar {
            Some(context) => arkret_sdk::ScopeRef::Realm {
                realm_id: context
                    .sidecar_id
                    .clone()
                    .filter(|_| context.ready)
                    .ok_or_else(|| "Private Sidecar MLS access is not ready".to_owned())?,
            },
            None => arkret_sdk::ScopeRef::Realm {
                realm_id: realm_id_typed,
            },
        };
        // Do not hold the account state lock while reading the committed current
        // and restoring this device's private group. A concurrent accepted cut may
        // invalidate the UI probe before the click; authoring rechecks it here.
        let store_handle = state_store.handle();
        let gate_input =
            crate::mls::send_gate::MlsSendGateInput::capture(&store_handle, &effective_scope);
        let gate = crate::mls::send_gate::resolve_restorable_mls_send_gate(
            &gate_input,
            &effective_scope,
            &account_scope.device_id,
        )
        .await
        .map_err(|error| error.to_string())?;
        if !matches!(gate, crate::mls::send_gate::MlsSendGate::Encrypted(_)) {
            return Err(
                "the scope has no accepted MLS group for encrypted card content".to_owned(),
            );
        }
    }
    let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
    let scope = match sidecar.and_then(|s| s.sidecar_id.as_ref()) {
        Some(id) => arkret_sdk::ScopeRef::Realm {
            realm_id: id.clone(),
        },
        None => arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id).map_err(|e| e.to_string())?,
        },
    };
    let operation = build_card_detail_update_operation(
        realm_id,
        actor_id,
        strand_id,
        patch.clone(),
        expected_commit_id.clone(),
        expected_synthesis_commit_id.clone(),
    )
    .map_err(|e| e.to_string())?
    .with_effective_scope(scope)
    .map_err(|e| e.to_string())?;
    let handle = state_store.handle();
    let frozen = api
        .event_submitter()
        .map_err(|e| e.to_string())?
        .with_authority(account_scope.authority.clone())
        .with_state_store(handle.clone())
        .prepare_content_intent(operation.intent())
        .await
        .map_err(|e| e.to_string())?;
    let mut materials = Vec::new();
    for (path, bytes) in collect_encryptable_private_patch_values(&patch)? {
        let path = format!(
            "/payload/patch/{}/value",
            kanban_encrypted_patch_path(&path)
        );
        materials.push(
            crate::mls::content_roots::prepare_material(
                api,
                &handle,
                &frozen,
                &path,
                KANBAN_STRAND_PATCH_VALUE_CONTENT_TYPE,
                &bytes,
            )
            .await
            .map_err(|e| e.to_string())?,
        );
    }
    let (mut plan, events) = state_store.write(|store| {
        encrypt_private_card_detail_patch_values_with_store_for_effective_scope(
            patch,
            realm_id,
            strand_id,
            actor_id,
            device_id,
            store,
            secure_store.as_ref(),
            sidecar,
            &materials,
        )
    })?;
    plan.frozen = Some(frozen);
    Ok((plan, events))
}

#[cfg(test)]
pub(super) async fn encrypt_private_card_detail_patch_values_with_store(
    patch: Value,
    realm_id: &str,
    strand_id: &str,
    actor_id: &str,
    device_id: &str,
    state_store: &mut LocalStateStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
) -> Result<(EncryptedPatchPlan, EncryptedWriteMlsEvents), String> {
    let scope = crate::test_support::content::scope(realm_id, None);
    let reference = state_store
        .mls_checkpoint_for_scope(&scope)
        .and_then(|s| s.group_state_event_id)
        .unwrap_or_else(|| {
            arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [1; 32])
        });
    let account = crate::test_support::authority(actor_id);
    let device = crate::test_support::device_id(device_id);
    let materials = collect_encryptable_private_patch_values(&patch)?
        .iter()
        .map(|_| {
            crate::test_support::content::checkpoint_material(
                state_store,
                secure_store,
                &account,
                &device,
                &scope,
                event_kind_str::STRAND_UPDATE,
                &reference,
            )
        })
        .collect::<Vec<_>>();
    encrypt_private_card_detail_patch_values_with_store_for_effective_scope(
        patch,
        realm_id,
        strand_id,
        actor_id,
        device_id,
        state_store,
        secure_store,
        None,
        &materials,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encrypt_private_card_detail_patch_values_with_store_for_effective_scope(
    patch: Value,
    realm_id: &str,
    strand_id: &str,
    actor_id: &str,
    device_id: &str,
    state_store: &mut LocalStateStore,
    secure_store: &dyn crate::secure_key_store::SecureKeyStore,
    sidecar: Option<&SidecarTrackWriteContext>,
    materials: &[arkret_models_crypto::EventContentMaterial],
) -> Result<(EncryptedPatchPlan, EncryptedWriteMlsEvents), String> {
    let account_scope = crate::secure_key_store::active_device_seed_scope()
        .ok_or_else(|| "active account authority is unavailable".to_owned())?;
    if !active_scope_matches_write_identity(&account_scope, actor_id, device_id) {
        return Err("encrypted write identity does not match the active account".to_owned());
    }
    let authority = &account_scope.authority;
    let account_device_id = &account_scope.device_id;
    if let Some(sidecar) = sidecar
        && (!sidecar.ready || sidecar.sidecar_id.is_none())
    {
        return Err("Private Sidecar MLS access is not ready".to_owned());
    }
    let values = collect_encryptable_private_patch_values(&patch)?;
    if values.is_empty() {
        return Ok((
            EncryptedPatchPlan::plaintext(patch),
            EncryptedWriteMlsEvents,
        ));
    }
    let plaintext_values = values
        .iter()
        .map(|(_, bytes)| bytes.clone())
        .collect::<Vec<_>>();
    let sidecar_id = sidecar.and_then(|context| context.sidecar_id.as_ref());
    let effective_scope = match sidecar_id {
        Some(sidecar_id) => arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        },
        None => arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(realm_id.to_owned())
                .map_err(|error| format!("invalid Realm id: {error}"))?,
        },
    };
    let snapshot = state_store
        .mls_checkpoint_for_scope(&effective_scope)
        .ok_or_else(|| "checkpoint-proven MLS group state is pending".to_owned())?;
    let accepted_group_state_ref = state_store
        .mls_group_state_ref_for_scope(&effective_scope, &snapshot.group_id, snapshot.epoch)
        .map_err(|_| {
            "MLS group-state Event must be accepted before encrypting a Strand update".to_owned()
        })?;
    let (_member_ids, encrypted_values) =
        crate::mls::runtime::encrypt_values_with_device_snapshot_for_effective_scope(
            state_store,
            secure_store,
            realm_id,
            authority,
            account_device_id,
            KANBAN_STRAND_PATCH_VALUE_CONTENT_TYPE,
            &plaintext_values,
            event_kind_str::STRAND_UPDATE,
            accepted_group_state_ref.clone(),
            sidecar_id,
            materials,
        )
        .map_err(|err| err.user_message())?;
    let first_payload = encrypted_values
        .first()
        .cloned()
        .ok_or_else(|| "MLS encryption returned no encrypted patch values".to_owned())
        .and_then(|value| {
            serde_json::from_value::<arkret_sdk::EncryptedPayload>(value)
                .map_err(|error| format!("invalid encrypted patch payload: {error}"))
        })?;
    let accepted_group_state_ref = Some(accepted_group_state_ref.to_string());
    // X5.1 — encryption succeeded. Persist the author's own plaintext into
    // the local-only sidecar so a later re-projection (refresh / board
    // switch / live poll) can render the author's own content, which can
    // never be recovered by decrypting the author's own MLS ciphertext.
    // The stored value is the JSON-serialized patch *value* (the same
    // `plaintext_values` bytes that were just encrypted) as a UTF-8 string;
    // the read path parses it back with `serde_json::from_str` and feeds it
    // to `strand_body_display_text`, keeping write+read symmetric. This is
    // local-only and NEVER enters the op / `append_raw_operation` payload.
    //
    // Key the sidecar by the path the ENCRYPTED value lands on
    // (`content` -> `encrypted_content`), because that is the path the reader
    // resolves the envelope at; writer and reader must agree on one token.
    for (path, plaintext_bytes) in &values {
        if let Ok(plaintext_str) = std::str::from_utf8(plaintext_bytes) {
            state_store.save_private_plaintext(
                realm_id,
                strand_id,
                kanban_encrypted_patch_path(path),
                plaintext_str,
            );
        }
    }
    let paths = values.into_iter().map(|(path, _)| path).collect::<Vec<_>>();
    Ok((
        EncryptedPatchPlan {
            frozen: None,
            patch,
            paths,
            payloads: encrypted_values,
            group_id: Some(first_payload.group_id.clone()),
            epoch: first_payload.epoch,
            accepted_group_state_ref,
        },
        EncryptedWriteMlsEvents,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dispatch_card_detail_update(
    app: Rc<InksonContext>,
    base_url: String,
    token: Cage<String>,
    realm_id: String,
    actor_id: String,
    device_id: String,
    current: KanbanCard,
    draft: CardDetailDraft,
    // R4: three-state security signal (see `kanban_plaintext_block_reason`).
    scope_security_encrypted: Option<bool>,
    sidecar_track_write: Option<SidecarTrackWriteContext>,
    synthesis_entry_id: Option<String>,
    synthesis_revision_body: Option<String>,
    _selected_card: Cage<Option<KanbanCard>>,
    state_store: SharedStateStore,
    board_status: BoardStatus,
) -> bool {
    let mut current = current;
    if arkret_sdk::StrandId::new(current.id.clone()).is_err() {
        let canonical_id = {
            let snapshot = state_store.read(|store| store.load());
            event_derived_target_aliases(&snapshot.raw_operations)
                .get(&current.id)
                .cloned()
        };
        let Some(canonical_id) = canonical_id else {
            board_status.revise(|value| {
                let next =
                    "card creation is still awaiting its canonical Strand identity".to_owned();
                *value = next;
            });
            return false;
        };
        current.id = canonical_id;
    }
    if current.state != CardState::Synced {
        board_status.revise(|value| {
            let next = "card has a pending local write; wait for acceptance before editing again"
                .to_owned();
            *value = next;
        });
        return false;
    }
    let patch = match card_detail_update_patch(&current, &draft) {
        Ok(patch) => patch,
        Err(msg) => {
            board_status.revise(|value| {
                let next = msg;
                *value = next;
            });
            return false;
        }
    };
    let api_token = token.get();
    let Some(_current_revision) = current.authoring_basis.clone() else {
        board_status.revise(|value| {
            let next =
                "The complete current card value is not available for editing yet.".to_owned();
            *value = next;
        });
        return false;
    };
    let sidecar_effective_scope = sidecar_track_write
        .as_ref()
        .and_then(|context| context.sidecar_id.as_ref())
        .map(|sidecar_id| arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        });
    let source_scope = match sidecar_effective_scope.clone() {
        Some(scope) => scope,
        None => match arkret_sdk::RealmId::new(realm_id.clone()) {
            Ok(realm_id) => arkret_sdk::ScopeRef::Realm { realm_id },
            Err(error) => {
                board_status.revise(|value| {
                    let next = format!("invalid card Realm id: {error}");
                    *value = next;
                });
                return false;
            }
        },
    };
    // R4 fail-closed: when the Realm security state is unknown (`None`),
    // treat the scope as encrypted so we take the encrypt path rather than
    // emitting a plaintext patch. The plaintext-block guard below still
    // fails closed on the unknown state for any private content.
    let effective_security_encrypted = current
        .security_encrypted
        .unwrap_or_else(|| scope_security_encrypted.unwrap_or(true));
    let (patch_plan, _mls_events) = if effective_security_encrypted {
        let private_values = match collect_encryptable_private_patch_values(&patch) {
            Ok(values) => values,
            Err(error) => {
                board_status.revise(|value| {
                    let next = error;
                    *value = next;
                });
                return false;
            }
        };
        if !private_values.is_empty() && matches!(&source_scope, arkret_sdk::ScopeRef::Realm { .. })
        {
            let device = match arkret_sdk::DeviceId::new(device_id.clone()) {
                Ok(device) => device,
                Err(error) => {
                    board_status.revise(|value| {
                        let next = format!("invalid card device: {error}");
                        *value = next;
                    });
                    return false;
                }
            };
            let store = state_store.handle();
            let input = crate::mls::send_gate::MlsSendGateInput::capture(&store, &source_scope);
            if let Err(error) = crate::mls::send_gate::resolve_restorable_mls_send_gate(
                &input,
                &source_scope,
                &device,
            )
            .await
            {
                let pending_baseline = matches!(
                    error.downcast_ref::<crate::mls::send_gate::MlsSendGateBlocked>(),
                    Some(crate::mls::send_gate::MlsSendGateBlocked::DetailBaselinePending)
                );
                board_status.revise(|value| {
                    let next = if pending_baseline {
                        format!("encryption_transition_pending: {error}")
                    } else {
                        format!("encrypted card write is not ready: {error}")
                    };
                    *value = next;
                });
                return false;
            }
        }
        let api = match crate::transport::auth::authed_api_ready(&base_url, api_token.clone()).await
        {
            Ok(api) => api,
            Err(error) => {
                board_status
                    .revise(|value| *value = format!("cannot prepare card encryption: {error}"));
                return false;
            }
        };
        let current_strand_commit = current
            .authoring_basis
            .as_ref()
            .map(|revision| revision.commit_id.clone())
            .or_else(|| {
                state_store.read(|store| {
                    super::drag_drop_controller::current_strand_commit_id_in_store(
                        store,
                        &realm_id,
                        &current.id,
                    )
                })
            });
        match encrypt_private_card_detail_patch_values_for_effective_scope(
            &api,
            patch,
            &realm_id,
            &current.id,
            &actor_id,
            &device_id,
            state_store.clone(),
            sidecar_track_write.as_ref(),
            current_strand_commit,
            current
                .synthesis_basis
                .as_ref()
                .map(|revision| revision.commit_id.clone()),
        )
        .await
        {
            Ok(result) => result,
            Err(msg) => {
                board_status.revise(|value| {
                    let next = msg;
                    *value = next;
                });
                return false;
            }
        }
    } else {
        (
            EncryptedPatchPlan::plaintext(patch),
            EncryptedWriteMlsEvents,
        )
    };
    // R4: feed the guard the three-state security signal. An explicit
    // per-card `security_encrypted` flag (`Some`) wins; otherwise fall back to
    // the scope three-state so an unknown projection fails closed.
    let guard_security_state = current
        .security_encrypted
        .map(Some)
        .unwrap_or(scope_security_encrypted);

    // Publish the full overlay before the editor closes, rather than waiting
    // for the detached submit task's first poll to populate its content.
    let mut frozen_content = patch_plan.frozen.clone();
    let sealed_patch = match patch_plan.seal(None, None) {
        Ok(patch) => patch,
        Err(error) => {
            board_status.revise(|value| {
                let next = format!("cannot seal card update: {error}");
                *value = next;
            });
            return false;
        }
    };

    // Seal metadata at the shared producer boundary before recording the
    // optimistic operation. In particular, a calendar location must remain
    // plaintext inside this one authenticated metadata envelope, rather than
    // acquiring an inner ciphertext with no independently retained sender.
    let sealed_patch = if sealed_patch.as_object().is_some_and(|patch| {
        patch.keys().any(|path| {
            path == "metadata" || path.starts_with("metadata.") || path == "schema_refs"
        })
    }) {
        let prepared = async {
            let expected_commit_id = current
                .authoring_basis
                .as_ref()
                .map(|revision| revision.commit_id.clone())
                .or_else(|| {
                    state_store.read(|store| {
                        super::drag_drop_controller::current_strand_commit_id_in_store(
                            store,
                            &realm_id,
                            &current.id,
                        )
                    })
                });
            let operation = build_card_detail_update_operation(
                &realm_id,
                &actor_id,
                &current.id,
                sealed_patch,
                expected_commit_id,
                current
                    .synthesis_basis
                    .as_ref()
                    .map(|revision| revision.commit_id.clone()),
            )?
            .with_effective_scope(source_scope.clone())?;
            let operation = if let Some(frozen) = &frozen_content {
                crate::operation::LocalOperation::new(
                    frozen
                        .clone()
                        .with_typed_payload::<arkret_wire::event_spec::StrandUpdate>(
                            operation.typed_payload::<arkret_wire::event_spec::StrandUpdate>()?,
                        )?,
                )
            } else {
                operation
            };
            let authority = state_store
                .read(|store| store.active_authority())
                .ok_or_else(|| anyhow::anyhow!("active account authority is unavailable"))?;
            let store = state_store.handle();
            let intent = with_authed_api(&base_url, api_token.clone(), |api| async move {
                api.event_submitter()?
                    .with_state_store(store)
                    .with_authority(authority)
                    .prepare_metadata(operation.into_intent())
                    .await
            })
            .await
            .map_err(|error| anyhow::Error::msg(error.display()))?;
            if let Some(reason) = kanban_plaintext_block_reason(
                guard_security_state,
                &crate::operation::LocalOperation::new(intent.clone()),
            ) {
                anyhow::bail!(reason);
            }
            let payload = intent.typed_payload::<arkret_wire::event_spec::StrandUpdate>()?;
            Ok::<_, anyhow::Error>((serde_json::to_value(payload.patch)?, intent))
        }
        .await;
        match prepared {
            Ok((patch, intent)) => {
                frozen_content = Some(intent);
                patch
            }
            Err(error) => {
                board_status.revise(|value| {
                    *value = format!("cannot seal card metadata: {error:#}");
                });
                return false;
            }
        }
    } else {
        sealed_patch
    };

    // Do not mutate the detail signal before acceptance. The durable queued
    // record drives the board overlay; terminal failures are excluded there,
    // so a rejected Event cannot leave UI state that never existed remotely.

    // The holder-local identity of this write. It is allocated before the Event
    // exists, which is exactly why the optimistic row can be keyed by it: the
    // Event id is only known after the epoch's Event has been authored.
    let local_operation_id = crate::operation::LocalOperationId::new();
    if state_store
        .read(|store| card_has_pending_update(&store.load().raw_operations, &realm_id, &current.id))
    {
        board_status.revise(|status| {
            *status = "This card has an unconfirmed update; keep the draft while its exact submission settles.".to_owned();
        });
        return false;
    }
    let authoring = crate::operation::ActiveWrite::start(local_operation_id.clone());
    let operation_id = local_operation_id.to_string();
    let synthesis_entry_id = synthesis_revision_body
        .as_ref()
        .map(|_| synthesis_entry_id.unwrap_or_else(|| operation_id.clone()));
    let local_synthesis_revision_body = synthesis_revision_body
        .clone()
        .filter(|_| !effective_security_encrypted);
    let kind = event_kind_str::STRAND_UPDATE.to_owned();
    state_store.write(|store| {
        store.enqueue_local_projection_command(
            operation_id.clone(),
            Some(realm_id.clone()),
            json!({
                "kind": kind,
                "operation_id": operation_id.clone(),
                "actor_id": actor_id.clone(),
                "created_at": arkret_sdk::canonical::format_timestamp_canonical(
                    crate::clock::now_utc_millis(),
                ),
                "write_state": "queued",
                "synthesis_entry_id": synthesis_entry_id,
                "synthesis_revision_body": local_synthesis_revision_body,
                "encrypted_payload_local": effective_security_encrypted,
                "body": {
                    "strand_id": current.id,
                    "patch": sealed_patch,
                },
            }),
        )
    });
    state_store.write(|store| store.project_pending_local_commands());
    board_status
        .0
        .revise(|notice| *notice = BoardNotice::Operation(operation_id.clone()));
    // X11.2 — first-write trigger. Read the context-provided
    // `needs_mls_backup` handle HERE (inside the Glory scope), so the
    // encrypted-write success arm can flip the backup prompt on directly,
    // bypassing the fragile boot detection effect. Best-effort: `None` when
    // no provider is mounted (unit tests / non-app callers).
    let backup_trigger_signal = crate::components::try_needs_mls_backup_state();
    let base_for_backup_trigger = base_url.clone();
    let actor_for_backup_trigger = actor_id.clone();
    let backup_account_scope = if effective_security_encrypted {
        match crate::secure_key_store::active_device_seed_scope() {
            Some(scope) if active_scope_matches_write_identity(&scope, &actor_id, &device_id) => {
                Some(scope)
            }
            Some(_) => {
                board_status.revise(|value| {
                    let next = "active account authority does not match card author".to_owned();
                    *value = next;
                });
                return false;
            }
            None => {
                board_status.revise(|value| {
                    let next = "active account authority is unavailable".to_owned();
                    *value = next;
                });
                return false;
            }
        }
    } else {
        None
    };
    let sidecar_effective_scope = sidecar_effective_scope.clone();
    let update_realm_id = realm_id.clone();
    let update_actor_id = actor_id.clone();
    let update_strand_id = current.id.clone();
    let expected_commit_id = current
        .authoring_basis
        .as_ref()
        .map(|revision| revision.commit_id.clone())
        .or_else(|| {
            state_store.read(|store| {
                super::drag_drop_controller::current_strand_commit_id_in_store(
                    store,
                    &realm_id,
                    &current.id,
                )
            })
        });
    let expected_synthesis_commit_id = current
        .synthesis_basis
        .as_ref()
        .map(|revision| revision.commit_id.clone());
    let submit_authority = match app
        .active_account
        .get()
        .as_ref()
        .map(|account| account.authority.clone())
    {
        Some(authority) => authority,
        None => {
            board_status.revise(|value| {
                let next = "active account authority is unavailable".to_owned();
                *value = next;
            });
            return false;
        }
    };
    // Callers own this future at the root. Wait for the actual receipt before
    // closing the editor so a stale basis or uncertain delivery retains the
    // user's draft and its original synthesis revision.
    let submit_state_store = state_store.handle();
    async move {
        let _authoring = authoring;
        let submit_event = match build_card_detail_update_operation(
            &update_realm_id,
            &update_actor_id,
            &update_strand_id,
            sealed_patch,
            expected_commit_id.clone(),
            expected_synthesis_commit_id.clone(),
        ) {
            Ok(op) => {
                let op = if let Some(frozen) = frozen_content {
                    frozen
                        .with_typed_payload::<arkret_wire::event_spec::StrandUpdate>(
                            match op.typed_payload::<arkret_wire::event_spec::StrandUpdate>() {
                                Ok(payload) => payload,
                                Err(error) => {
                                    tracing::warn!(%error,"card payload installation failed");
                                    return false;
                                }
                            },
                        )
                        .map(crate::operation::LocalOperation::new)
                } else {
                    Ok(op)
                };
                let op = match op {
                    Ok(op) => op,
                    Err(error) => {
                        tracing::warn!(%error,"frozen card payload installation failed");
                        return false;
                    }
                };
                let op = op.with_local_operation_id(local_operation_id);
                match sidecar_effective_scope.as_ref() {
                    Some(effective_scope) if effective_scope == &source_scope => {
                        op.with_effective_scope(effective_scope.clone())
                    }
                    Some(_) => Err(anyhow::anyhow!(
                        "the draft source belongs to a different effective scope"
                    )),
                    None => op.with_effective_scope(source_scope.clone()),
                }
            }
            Err(error) => Err(error),
        };
        let submit_event = match submit_event {
            Ok(op) => op,
            Err(error) => {
                let error = format!("cannot update card: {error:#}");
                submit_state_store.write(|store| {
                    store.update_raw_operation_write_state(
                        &operation_id,
                        "failed",
                        None,
                        Some(error.clone()),
                    );
                });
                tracing::warn!(%error, "cannot author encrypted card update");
                board_status.revise(|status| *status = error);
                return false;
            }
        };
        if let Some(reason) = kanban_plaintext_block_reason(guard_security_state, &submit_event) {
            submit_state_store.write(|store| {
                store.update_raw_operation_write_state(
                    &operation_id,
                    "failed",
                    None,
                    Some(reason.clone()),
                );
            });
            tracing::warn!(%reason, "encrypted card update blocked");
            board_status.revise(|status| *status = reason);
            return false;
        }
        // The optimistic row was enqueued before the patch could be sealed, so
        // the body lands here, once it exists.
        submit_state_store.write(|store| {
            store.update_raw_operation_body(&operation_id, submit_event.payload_value());
        });
        let update_state_store = submit_state_store.clone();
        let update_authority = submit_authority.clone();
        match with_authed_api(&base_url, api_token.clone(), |api| async move {
            api.event_submitter()?
                .with_state_store(update_state_store)
                .with_authority(update_authority)
                .submit_sdk_event(&submit_event)
                .await
        })
        .await
        {
            Ok(resp) => {
                let committed = resp.is_committed();
                submit_state_store.write(|store| {
                    store.update_raw_operation_write_state(
                        &operation_id,
                        if resp.is_committed() {
                            "accepted"
                        } else {
                            "queued"
                        },
                        Some(resp.event_id.clone()),
                        None,
                    );
                });
                tracing::debug!(
                    kind = %kind,
                    event_id = %short_protocol_id(&resp.event_id),
                    "card update received by server"
                );
                board_status.revise(|status| {
                    *status = if committed {
                        String::new()
                    } else {
                        "Update queued; keep this draft until acceptance is confirmed.".to_owned()
                    };
                });
                if committed && effective_security_encrypted {
                    let Some(backup_account_scope) = backup_account_scope else {
                        tracing::warn!(
                            "active account authority is unavailable after encrypted write"
                        );
                        return committed;
                    };

                    // X11.2 — first-write trigger. After this encrypted write
                    // landed, auto-back up the account secret when possible.
                    // The helper dedupes its server probe per account/session, so
                    // ordinary writes do not list backups repeatedly.
                    if let Some(signal) = backup_trigger_signal {
                        crate::components::maybe_auto_backup_mls_after_encrypted_write(
                            app.clone(),
                            base_for_backup_trigger.clone(),
                            api_token.clone(),
                            backup_account_scope.authority.clone(),
                            actor_for_backup_trigger.clone(),
                            backup_account_scope.device_id.to_string(),
                            state_store.handle(),
                            signal,
                        )
                        .await;
                    }
                }
                committed
            }
            Err(err) if crate::event_submit::is_durably_queued_error(err.inner()) => {
                tracing::debug!(%operation_id, "encrypted card update remains durably queued");
                board_status.revise(|status| {
                    *status =
                        "Update queued; keep this draft until acceptance is confirmed.".to_owned();
                });
                false
            }
            Err(err) => {
                let error = err.display().to_string();
                submit_state_store.write(|store| {
                    store.update_raw_operation_write_state(
                        &operation_id,
                        "failed",
                        None,
                        Some(error.clone()),
                    );
                });
                // §2.4.1 `epoch_update_required`: arm the coverage repair so the
                // per-Realm MLS effect advances the epoch. Without this the
                // refusal is just another failed write and the scope never
                // recovers.
                let paused = submit_state_store.write(|store| {
                    crate::mls::coverage_liveness::note_e2ee_submit_refusal_in_store(
                        store,
                        &realm_id,
                        err.inner(),
                    )
                });
                if paused {
                    tracing::warn!(
                        kind = %kind,
                        "card update paused while MLS epoch advances to cover governance Seal"
                    );
                } else {
                    tracing::warn!(kind = %kind, %error, "card update failed");
                }
                board_status.revise(|status| *status = error);
                false
            }
        }
    }
    .await
}

pub(super) fn build_card_detail_update_operation(
    realm_id: &str,
    actor_id: &str,
    strand_id: &str,
    patch: Value,
    expected_commit_id: Option<arkret_sdk::StreamCommitId>,
    expected_synthesis_commit_id: Option<arkret_sdk::StreamCommitId>,
) -> anyhow::Result<crate::operation::LocalOperation> {
    let patch: arkret_sdk::Patch = serde_json::from_value(patch)?;
    let strand = arkret_sdk::StrandId::new(strand_id)?;
    let body_write = patch.iter().any(|(path, _)| {
        matches!(
            path.as_str(),
            "tracks.synthesis.content" | "tracks.synthesis.encrypted_content"
        )
    });
    let non_synthesis_write = patch.iter().any(|(path, _)| {
        !matches!(
            path.as_str(),
            "tracks.synthesis.content" | "tracks.synthesis.encrypted_content"
        )
    });
    let payload = if body_write && non_synthesis_write {
        let expected_commit_id = expected_commit_id.ok_or_else(|| {
            anyhow::anyhow!("Strand current revision is required for card update")
        })?;
        let payload = arkret_sdk::StrandPatchPayload {
            strand_id: strand,
            patch,
            expected_commit_id: Some(expected_commit_id),
            expected_synthesis_commit_id: Some(expected_synthesis_commit_id),
        };
        payload.validate()?;
        payload
    } else if body_write {
        arkret_sdk::StrandPatchPayload::for_synthesis(strand, patch, expected_synthesis_commit_id)?
    } else {
        let expected_commit_id = expected_commit_id.ok_or_else(|| {
            anyhow::anyhow!("Strand current revision is required for card update")
        })?;
        arkret_sdk::StrandPatchPayload::for_strand(strand, patch, expected_commit_id)?
    };
    crate::operation::TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandUpdate>(
        realm_id, actor_id, payload,
    )
    .target_ref(strand_id)
    .build_sdk_event("inkson")
}
