//! The MLS send gate of one effective scope.
//!
//! A Realm scope is plaintext until its own accepted
//! `ak.mls.genesis` and irreversibly standard RFC 9420 afterwards. The only
//! client-side evidence of that state is the Station's typed `mls_group`
//! current result, read from the durable current index at a complete verified
//! cut (encryption-and-audit §2.5.2 / §2.5.3). Nothing here infers activation
//! from Realm stream Events, an in-memory view or a local default: an
//! incomplete cut is "not ready", never "plaintext".

use crate::runtime::input::StateStoreHandle;
use crate::state::current_index::CurrentIndexLocation;
use crate::state::{CurrentIndex, LocalStateStore};

/// What the durable accepted current allows this device to send into a scope.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum MlsSendGate {
    /// The complete verified cut has no `mls_group` for the scope: it has no
    /// accepted Genesis, so application content is plaintext.
    Plaintext,
    /// The scope has an accepted Genesis, its key-access checkpoint is covered
    /// by the winning Commit, and this device's installed group sits exactly at
    /// that current state.
    Encrypted(arkret_wire::MlsGroupValue),
}

/// Why the gate cannot open for a new application body yet.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum MlsSendGateBlocked {
    /// No body has been encrypted or authored while this Realm detail waits
    /// for its complete baseline. The existing editor can retain and retry it.
    #[error("the Realm detail awaits a complete baseline")]
    DetailBaselinePending,
    /// The durable current of the Realm is not a complete verified cut, so
    /// the scope's MLS state is unknown. Never collapses into plaintext.
    #[error("MLS send gate is not ready: {0}")]
    NotReady(String),
    /// This device holds a local group for the scope but the Station has not
    /// accepted its Genesis yet; plaintext would contradict the activation
    /// already begun.
    #[error("MLS send gate is not ready: the scope's MLS Genesis is not accepted yet")]
    GenesisPending,
    /// The current key-access revision is not covered by a winning Commit
    /// (`epoch_update_required`); encrypted sends pause.
    #[error("epoch_update_required: the scope key-access revision is not yet covered")]
    EpochUpdateRequired,
    /// The scope is activated but this device has no installed group at the
    /// current epoch and group-state reference.
    #[error(
        "MLS send gate is not ready: the local group is not at the accepted epoch {current_epoch}"
    )]
    LocalGroupBehind { current_epoch: u64 },
    /// Plaintext into an activated scope.
    #[error("mls_activation_required: plaintext is not allowed after MLS activation")]
    ActivationRequired,
    /// Ciphertext into a scope with no accepted Genesis.
    #[error("the scope has no accepted MLS group, so it carries no ciphertext")]
    NotActivated,
    /// The body's frozen epoch or group-state reference is not the current one.
    #[error("epoch_mismatch: the frozen encryption context is no longer current")]
    EpochMismatch,
}

/// This device's installed group state for a scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalMlsGroup {
    pub epoch: u64,
    pub group_state_ref: Option<arkret_sdk::EventId>,
}

/// Everything the gate needs from the account store. The installed group is
/// captured synchronously; the committed current generation is read again
/// under the index lease, because a frame committed while the gate waits for
/// that lease moves it.
#[derive(Clone)]
pub(crate) struct MlsSendGateInput {
    store: StateStoreHandle,
    authority: Option<arkret_sdk::AccountId>,
    location: CurrentIndexLocation,
    local: Option<LocalMlsGroup>,
}

impl MlsSendGateInput {
    pub(crate) fn capture(store: &StateStoreHandle, scope: &arkret_sdk::ScopeRef) -> Self {
        store.read(|state: &LocalStateStore| {
            let local = state.mls_checkpoint_for_scope(scope).map(|checkpoint| {
                let group_state_ref = state
                    .mls_group_state_ref_for_scope(scope, &checkpoint.group_id, checkpoint.epoch)
                    .ok();
                LocalMlsGroup {
                    epoch: checkpoint.epoch,
                    group_state_ref,
                }
            });
            Self {
                store: store.clone(),
                authority: state.active_authority(),
                location: state.current_index_location(),
                local,
            }
        })
    }
}

/// Read the scope's accepted `mls_group` from the durable current index at a
/// complete verified cut. `Ok(None)` is that cut's answer; every missing
/// precondition is an error.
pub(crate) async fn read_durable_mls_current(
    input: &MlsSendGateInput,
    scope: &arkret_sdk::ScopeRef,
) -> anyhow::Result<Option<arkret_wire::MlsGroupValue>> {
    let authority = input
        .authority
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no active account current index"))?;
    let read = input
        .store
        .read(|store| store.capture_committed_account_read())?;
    if let arkret_sdk::ScopeRef::Realm {
        realm_id: sidecar_id,
    } = scope.authority_scope()
        && let Ok(snapshot) = read.sidecar_current(sidecar_id.as_str()).await
    {
        anyhow::ensure!(
            input.store.read(|store| read.matches(store)
                && store.active_authority().as_ref() == Some(authority)
                && !store.current_reset_required()
                && store.persist_error().is_none()
                && store.holds_complete_private_cut(&snapshot)),
            "Private send requires a complete durable current for the active account"
        );
        let (_, value) = snapshot.sidecar_history_definition()?;
        let definition: arkret_sdk::Sidecar = serde_json::from_value(value.clone())?;
        definition.validate_shape()?;
        anyhow::ensure!(
            definition.controller_account_id == *authority && &definition.id == sidecar_id,
            "Private current belongs to another controller"
        );
        let current =
            crate::current_projection::current_mls_group(&snapshot.current_state_entries, scope);
        if current.is_none() {
            anyhow::ensure!(matches!(scope,arkret_sdk::ScopeRef::Realm{..})
                && definition.encryption_mode==arkret_sdk::SidecarEncryptionMode::PlaintextAllowed
                && !snapshot.current_state_entries.iter().any(|row|matches!(row,arkret_sdk::CurrentState::Value{selector:arkret_sdk::CurrentSelector::MlsGroup{scope_ref},..} if scope_ref==scope)),
                "Private MLS group is unavailable");
        }
        return Ok(current);
    }
    let index = CurrentIndex::open_committed(authority, input.location.clone(), || {
        input.store.read(|state| {
            anyhow::ensure!(
                state.active_authority().as_ref() == Some(authority),
                "the active account changed before the send gate read its current"
            );
            anyhow::ensure!(
                !state.current_reset_required(),
                "the account current index awaits a fresh baseline"
            );
            Ok(state.current_generation())
        })
    })
    .await?;
    index.read_mls_group_ready(scope).await
}

/// Decide the gate from the durable read and this device's installed group.
pub(crate) fn decide_mls_send_gate(
    current: anyhow::Result<Option<arkret_wire::MlsGroupValue>>,
    local: Option<&LocalMlsGroup>,
) -> Result<MlsSendGate, MlsSendGateBlocked> {
    let current = current.map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
    let Some(current) = current else {
        return match local {
            Some(_) => Err(MlsSendGateBlocked::GenesisPending),
            None => Ok(MlsSendGate::Plaintext),
        };
    };
    if current.covered_key_access_revision < current.current_key_access_revision {
        return Err(MlsSendGateBlocked::EpochUpdateRequired);
    }
    match local {
        Some(local)
            if local.epoch == current.epoch
                && local.group_state_ref.as_ref()
                    == Some(&current.current_mls_commit_event_ref) =>
        {
            Ok(MlsSendGate::Encrypted(current))
        }
        _ => Err(MlsSendGateBlocked::LocalGroupBehind {
            current_epoch: current.epoch,
        }),
    }
}

/// A durable local MLS choice blocks plaintext before there is any epoch-zero
/// material. It is a local safety fence, never an activation claim about a peer.
pub(crate) async fn check_creator_plaintext_slot(
    store: &crate::outbound_store::InksonOutboundStore,
    scope: &arkret_sdk::ScopeRef,
) -> Result<(), MlsSendGateBlocked> {
    if store
        .has_creator_intent_for_scope(scope)
        .await
        .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?
    {
        return Err(MlsSendGateBlocked::GenesisPending);
    }
    Ok(())
}

async fn check_local_creator_plaintext_fence(
    input: &MlsSendGateInput,
    scope: &arkret_sdk::ScopeRef,
) -> Result<(), MlsSendGateBlocked> {
    let authority = input
        .authority
        .as_ref()
        .ok_or_else(|| MlsSendGateBlocked::NotReady("no active authoring vault".into()))?;
    let store = crate::outbound_store::InksonOutboundStore::open(
        authority,
        crate::outbound_store::OutboundLane::Standard,
    )
    .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
    check_creator_plaintext_slot(&store, scope).await
}

/// Resolve the gate of `scope` for a new application body.
pub(crate) async fn resolve_mls_send_gate(
    input: &MlsSendGateInput,
    scope: &arkret_sdk::ScopeRef,
) -> Result<MlsSendGate, MlsSendGateBlocked> {
    if input
        .store
        .read(|store| store.roster_history_frozen(scope, None))
    {
        return Err(MlsSendGateBlocked::NotReady(
            "MLS roster verification has suspended this group".into(),
        ));
    }
    if let arkret_sdk::ScopeRef::Realm { realm_id } = scope
        && input.store.read(|store| {
            store.is_known_sidecar(realm_id.as_str())
                && store.live_sidecar_audience(realm_id.as_str()).is_none()
        })
    {
        return Err(MlsSendGateBlocked::NotReady(
            "Private audience is no longer current".into(),
        ));
    }
    let gate = decide_mls_send_gate(
        read_durable_mls_current(input, scope).await,
        input.local.as_ref(),
    )?;
    if gate == MlsSendGate::Plaintext {
        check_local_creator_plaintext_fence(input, scope).await?;
    }
    if let MlsSendGate::Encrypted(current) = &gate {
        let authority = input
            .authority
            .as_ref()
            .ok_or_else(|| MlsSendGateBlocked::NotReady("no active authoring vault".into()))?;
        let vault = crate::outbound_store::InksonOutboundStore::open(
            authority,
            crate::outbound_store::OutboundLane::Standard,
        )
        .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
        let terminal = vault
            .check_creator_ready_slot(scope, &current.genesis_event_ref)
            .await
            .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
        let durable = crate::mls::read_durable_checkpoint(&input.store, scope)
            .await
            .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
        if durable.as_ref().is_none_or(|snapshot| {
            snapshot.epoch != current.epoch
                || snapshot.group_state_event_id.as_ref()
                    != Some(&current.current_mls_commit_event_ref)
        }) {
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            {
                let latest = MlsSendGateInput::capture(&input.store, scope);
                tracing::warn!(
                    scope = ?scope,
                    accepted_epoch = current.epoch,
                    accepted_ref = %current.current_mls_commit_event_ref,
                    captured_epoch = ?input.local.as_ref().map(|group| group.epoch),
                    captured_ref = ?input.local.as_ref().and_then(|group| group.group_state_ref.as_ref()),
                    durable_epoch = ?durable.as_ref().map(|snapshot| snapshot.epoch),
                    durable_ref = ?durable.as_ref().and_then(|snapshot| snapshot.group_state_event_id.as_ref()),
                    live_epoch = ?latest.local.as_ref().map(|group| group.epoch),
                    live_ref = ?latest.local.as_ref().and_then(|group| group.group_state_ref.as_ref()),
                    generation = input.store.read(|state| state.current_generation()),
                    persist_failed = input.store.read(|state| state.persist_error().is_some()),
                    "MLS send gate publication mismatch"
                );
            }
            return Err(MlsSendGateBlocked::NotReady(
                "private MLS publication is not durably committed".into(),
            ));
        }
        if let Some(record) = terminal {
            let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
            if record.ready_receipt().is_some() {
                crate::event_submit::original_creator_checkpoint_secret(
                    &record,
                    secure_store.as_ref(),
                    authority,
                )
                .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
            }
            let secret = crate::mls::runtime::load_device_checkpoint_secret(
                secure_store.as_ref(),
                authority,
                record.intent().creator_device_id(),
            )
            .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
            let snapshot = durable.as_ref().ok_or_else(|| {
                MlsSendGateBlocked::NotReady("winning private state is not installed".into())
            })?;
            let private_check = (|| -> anyhow::Result<()> {
                if record.ready_receipt().is_some() {
                    let restored = crate::event_submit::restored_creator_artifacts(
                        &record,
                        secure_store.as_ref(),
                        authority,
                    )?;
                    anyhow::ensure!(
                        record.artifacts() == Some(&restored),
                        "ready creator recovery unit differs from its durable artifacts"
                    );
                }
                let group =
                    crate::mls::persistence::restore_envelope(snapshot, &secret, current.epoch)?;
                if record.superseded_winner().is_some() {
                    validate_superseded_private_group(&record, &group, current)
                } else {
                    validate_ready_creator_private_group(&record, &group, current)
                }
            })();
            if let Err(error) = private_check {
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                tracing::warn!(error = %error, "creator private material verification failed");
                // A superseded original cannot be amended. Its separately
                // acquired winner cache remains blocked when inconsistent.
                if record.ready_receipt().is_some() {
                    use arkret_models_collaboration::mls_creator_bootstrap::{
                        MlsCreatorBootstrapInvariant, MlsCreatorBootstrapKnownGenesis,
                    };
                    let known = record.accepted_genesis().map(|accepted| {
                        MlsCreatorBootstrapKnownGenesis::Original {
                            acceptance: Box::new(accepted.clone()),
                        }
                    });
                    vault
                        .quarantine_creator(
                            record,
                            MlsCreatorBootstrapInvariant::PrivateMaterial,
                            error.to_string(),
                            known,
                        )
                        .await
                        .map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
                }
                return Err(MlsSendGateBlocked::NotReady(error.to_string()));
            }
        }
    }
    Ok(gate)
}

/// A ready creator must still restore the accepted original or a later
/// durable private state bound to the authenticated current public tree.
pub(crate) fn validate_ready_creator_private_group(
    record: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapRecord,
    group: &arkret_sdk::ArkretMlsGroup,
    current: &arkret_wire::MlsGroupValue,
) -> anyhow::Result<()> {
    let accepted = record
        .accepted_genesis()
        .ok_or_else(|| anyhow::anyhow!("creator has no accepted original"))?;
    let (info, tree) = group.public_group_state_bytes()?;
    let digest = arkret_models_kernel::mls_group_state_material::material_digest_from_ref(
        &current.public_tree_ref,
    )?
    .digest_suite()?;
    let reference = format!("ak:blob:{}", arkret_sdk::canonical::digest(digest, &tree));
    anyhow::ensure!(
        record.ready_receipt().is_some()
            && accepted.accepted().event.event_id == current.genesis_event_ref
            && group.scope() == record.intent().effective_scope()
            && group.scope() == &current.effective_scope
            && group.group_id() == *record.intent().mls_group_id()
            && group.epoch() == current.epoch
            && group.local_actor_id() == record.intent().owner_actor_id()
            && current.public_tree_ref.as_str() == reference,
        "creator private state differs from its accepted Genesis/current tree"
    );
    if group.epoch() == 0 {
        let unit = record
            .epoch_zero()
            .ok_or_else(|| anyhow::anyhow!("creator lost its original unit"))?;
        anyhow::ensure!(
            info == unit.group_info_bytes() && tree == unit.ratchet_tree_bytes(),
            "ready creator private state differs from its original recovery unit"
        );
    }
    Ok(())
}

/// A stopped loser stays stopped. Only separately acquired private state
/// matching the accepted winner/current public tree can admit this endpoint.
pub(crate) fn validate_superseded_private_group(
    record: &arkret_models_collaboration::mls_creator_bootstrap::MlsCreatorBootstrapRecord,
    group: &arkret_sdk::ArkretMlsGroup,
    current: &arkret_wire::MlsGroupValue,
) -> anyhow::Result<()> {
    let winner = record
        .superseded_winner()
        .ok_or_else(|| anyhow::anyhow!("creator has no terminal winner"))?;
    let (_, tree) = group.public_group_state_bytes()?;
    let reference = format!(
        "ak:blob:{}",
        arkret_sdk::canonical::digest(
            arkret_models_kernel::mls_group_state_material::material_digest_from_ref(
                &current.public_tree_ref
            )?
            .digest_suite()?,
            &tree
        )
    );
    anyhow::ensure!(
        winner.accepted().event.event_id == current.genesis_event_ref
            && group.scope() == record.intent().effective_scope()
            && group.scope() == &current.effective_scope
            && group.group_id() == winner.immutable_genesis_binding().mls_group_id()?
            && group.epoch() == current.epoch
            && group.local_actor_id() == record.intent().owner_actor_id()
            && current.public_tree_ref.as_str() == reference,
        "losing private state cannot match the accepted Genesis winner; use Welcome, migration or recovery"
    );
    Ok(())
}

/// Readiness also requires that this endpoint can restore its private group.
/// This probe neither creates secrets nor advances a sender ratchet.
pub(crate) async fn resolve_restorable_mls_send_gate(
    input: &MlsSendGateInput,
    scope: &arkret_sdk::ScopeRef,
    device: &arkret_sdk::DeviceId,
) -> anyhow::Result<MlsSendGate> {
    let gate = resolve_mls_send_gate(input, scope).await?;
    input.store.read(|state| {
        anyhow::ensure!(
            !state.current_reset_required() && state.active_authority() == input.authority,
            "the account current changed"
        );
        anyhow::ensure!(
            state.persist_error().is_none(),
            "local persistence has failed"
        );
        if scope
            .realm_id()
            .is_some_and(|id| state.realm_detail_invalidated(id.as_str()))
        {
            return Err(MlsSendGateBlocked::DetailBaselinePending.into());
        }
        Ok::<_, anyhow::Error>(())
    })?;
    if let MlsSendGate::Encrypted(current) = &gate {
        let authority = input
            .authority
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no active account"))?;
        let snapshot = crate::mls::read_durable_checkpoint(&input.store, scope)
            .await?
            .ok_or_else(|| anyhow::anyhow!("private MLS group is not installed"))?;
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let secret = crate::mls::runtime::load_device_checkpoint_secret(
            secure_store.as_ref(),
            authority,
            device,
        )?;
        let group = crate::mls::persistence::restore_envelope(&snapshot, &secret, current.epoch)?;
        anyhow::ensure!(
            group.scope() == scope && group.epoch() == current.epoch,
            "private MLS group does not match current"
        );
        anyhow::ensure!(
            group.local_actor_id() == &arkret_sdk::ActorId::account(authority.clone()),
            "private MLS actor does not match account"
        );
        anyhow::ensure!(
            group.local_endpoint_identity()
                == arkret_sdk::MlsEndpointIdentity::HumanDevice {
                    principal_id: authority.principal_id.clone(),
                    device_id: device.clone()
                },
            "private MLS endpoint does not match device"
        );
        group.local_content_sender_domain()?;
    }
    Ok(gate)
}

/// The encryption shape of one already built application body.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ApplicationBody {
    Plaintext,
    Encrypted(Vec<arkret_sdk::EncryptedEnvelope>),
}

/// Read SDK payload bindings from an intent or its immutable authored Event.
/// Keeping the envelope intact prevents pairing a kind with another payload.
pub(crate) trait ApplicationEvent: arkret_sdk::EventMetadataSendGateExt {
    fn kind(&self) -> &arkret_sdk::EventKind;
    fn typed_payload<K: arkret_sdk::EventSpec>(&self) -> anyhow::Result<K::Payload>;
}

impl ApplicationEvent for arkret_sdk::EventIntent {
    fn kind(&self) -> &arkret_sdk::EventKind {
        self.kind()
    }

    fn typed_payload<K: arkret_sdk::EventSpec>(&self) -> anyhow::Result<K::Payload> {
        let payload = self.typed_payload::<K>()?;
        K::validate_payload(&payload)?;
        Ok(payload)
    }
}

impl ApplicationEvent for arkret_sdk::Event {
    fn kind(&self) -> &arkret_sdk::EventKind {
        &self.kind
    }

    fn typed_payload<K: arkret_sdk::EventSpec>(&self) -> anyhow::Result<K::Payload> {
        Ok(arkret_sdk::EventPayloadExt::typed_payload::<K>(self)?)
    }
}

/// The same frozen audience must survive initial authoring and durable retries.
/// No current cut can be substituted into an already authored Event.
pub(crate) fn check_sidecar_event(
    input: &MlsSendGateInput,
    scope: &arkret_sdk::ScopeRef,
    event: &impl ApplicationEvent,
    body: &ApplicationBody,
) -> anyhow::Result<()> {
    use arkret_sdk::{EventKind, event_spec};
    let arkret_sdk::ScopeRef::Realm { realm_id } = scope else {
        return Ok(());
    };
    input.store.read(|store| {
        let id = realm_id.as_str();
        if !store.is_known_sidecar(id) {
            return Ok(());
        }
        let state = store
            .live_sidecar_audience(id)
            .ok_or_else(|| anyhow::anyhow!("Private audience is no longer current"))?;
        if matches!(body, ApplicationBody::Encrypted(_)) {
            return Ok(());
        }
        macro_rules! binding {
            ($kind:ty) => {{
                let payload = event.typed_payload::<$kind>()?;
                (
                    payload.participant_authority_digest,
                    payload.audience_revision,
                )
            }};
        }
        let (digest, revision) = match event.kind() {
            EventKind::MessageCreate => binding!(event_spec::MessageCreate),
            EventKind::MessageRevise => binding!(event_spec::MessageRevise),
            EventKind::StrandCreate => binding!(event_spec::StrandCreate),
            EventKind::StrandUpdate => binding!(event_spec::StrandUpdate),
            EventKind::SidecarExchangeControl => binding!(event_spec::SidecarExchangeControl),
            _ => anyhow::bail!("Unsupported private plaintext Event"),
        };
        anyhow::ensure!(
            state.encryption_mode == arkret_sdk::SidecarEncryptionMode::PlaintextAllowed
                && digest.as_ref() == Some(&state.participant_authority_digest)
                && revision == Some(state.audience_revision),
            "Private plaintext is bound to a different audience"
        );
        Ok(())
    })
}

impl ApplicationBody {
    /// The gated body of one SDK Event or intent, or `None` when its kind
    /// carries no application content the send gate governs.
    pub(crate) fn of_event(event: &impl ApplicationEvent) -> anyhow::Result<Option<Self>> {
        use arkret_sdk::event_spec;
        match event.kind() {
            arkret_sdk::EventKind::SpaceCreate
            | arkret_sdk::EventKind::StrandCreate
            | arkret_sdk::EventKind::SpaceUpdate
            | arkret_sdk::EventKind::StrandUpdate => {
                let metadata = event.event_metadata_send_gate()?.ok_or_else(|| {
                    anyhow::anyhow!("metadata Event has no SDK send-gate projection")
                })?;
                anyhow::ensure!(
                    !metadata.user_metadata_present || metadata.encrypted_metadata.is_empty(),
                    "metadata write mixes plaintext and ciphertext"
                );
                Ok(if !metadata.encrypted_metadata.is_empty() {
                    Some(Self::Encrypted(metadata.encrypted_metadata))
                } else if metadata.user_metadata_present {
                    Some(Self::Plaintext)
                } else {
                    None
                })
            }
            arkret_sdk::EventKind::SidecarExchangeControl => {
                let payload = event.typed_payload::<event_spec::SidecarExchangeControl>()?;
                payload.validate()?;
                Ok(Some(match payload.encrypted_payload {
                    Some(envelope) => Self::Encrypted(vec![envelope]),
                    None => Self::Plaintext,
                }))
            }
            arkret_sdk::EventKind::MessageCreate => {
                let payload = event.typed_payload::<event_spec::MessageCreate>()?;
                payload.to_value()?;
                Self::of_message(payload.encrypted_content, payload.encrypted_metadata).map(Some)
            }
            arkret_sdk::EventKind::MessageRevise => {
                let payload = event.typed_payload::<event_spec::MessageRevise>()?;
                Self::of_message(payload.encrypted_content, payload.encrypted_metadata).map(Some)
            }
            arkret_sdk::EventKind::ReactionAdd => {
                let payload = event.typed_payload::<event_spec::ReactionAdd>()?;
                Ok(payload
                    .encrypted_payload
                    .map(|envelope| Self::Encrypted(vec![envelope])))
            }
            arkret_sdk::EventKind::ReactionRemove => {
                let payload = event.typed_payload::<event_spec::ReactionRemove>()?;
                Ok(payload
                    .encrypted_payload
                    .map(|envelope| Self::Encrypted(vec![envelope])))
            }
            _ => Ok(None),
        }
    }

    fn of_message(
        content: Option<arkret_sdk::EncryptedEnvelope>,
        metadata: Option<arkret_sdk::EncryptedEnvelope>,
    ) -> anyhow::Result<Self> {
        Ok(match (content, metadata) {
            (Some(content), metadata) => {
                Self::Encrypted(std::iter::once(content).chain(metadata).collect())
            }
            (None, None) => Self::Plaintext,
            (None, Some(_)) => anyhow::bail!("encrypted_metadata requires encrypted_content"),
        })
    }
}

/// Check an already built body against the durable accepted current, the same
/// way the governing Station's send gate does (§2.5.2): plaintext requires a
/// complete cut without an accepted Genesis, ciphertext requires the current
/// group with a covered key-access revision and the exact current epoch and
/// group-state reference.
pub(crate) async fn check_application_body(
    input: &MlsSendGateInput,
    scope: &arkret_sdk::ScopeRef,
    body: ApplicationBody,
) -> Result<(), MlsSendGateBlocked> {
    let current = read_durable_mls_current(input, scope).await;
    if matches!(current, Ok(None)) && matches!(body, ApplicationBody::Plaintext) {
        check_local_creator_plaintext_fence(input, scope).await?;
    }
    check_application_body_against(current, input.local.as_ref(), body)
}

pub(crate) fn check_application_body_against(
    current: anyhow::Result<Option<arkret_wire::MlsGroupValue>>,
    local: Option<&LocalMlsGroup>,
    body: ApplicationBody,
) -> Result<(), MlsSendGateBlocked> {
    let current = current.map_err(|error| MlsSendGateBlocked::NotReady(error.to_string()))?;
    match (body, current) {
        (ApplicationBody::Plaintext, Some(_)) => Err(MlsSendGateBlocked::ActivationRequired),
        (ApplicationBody::Plaintext, None) => match local {
            Some(_) => Err(MlsSendGateBlocked::GenesisPending),
            None => Ok(()),
        },
        (ApplicationBody::Encrypted(_), None) => Err(MlsSendGateBlocked::NotActivated),
        (ApplicationBody::Encrypted(envelopes), Some(current)) => {
            if current.covered_key_access_revision < current.current_key_access_revision {
                return Err(MlsSendGateBlocked::EpochUpdateRequired);
            }
            let stale = envelopes.iter().any(|envelope| {
                envelope.encryption_context.epoch() != current.epoch
                    || envelope.encryption_context.group_state_ref()
                        != &current.current_mls_commit_event_ref
            });
            if stale {
                return Err(MlsSendGateBlocked::EpochMismatch);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
