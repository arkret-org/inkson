//! Realm founding-authority facts read from the Realm's own commit stream.
//!
//! The governance-authority protocol has no projected authority cell and no
//! producer-side authorization claim for a Realm owner: the owner authorizes
//! with its own actor identity and the current governance Station evaluates
//! that against the committed Realm projection. What remains here is the small
//! set of immutable facts the Realm genesis Event itself carries.

use super::*;

/// Authority facts pinned by a Realm's committed `ak.realm.create`.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum RealmCreateAuthority {
    Root {
        controller: arkret_sdk::ActorId,
    },
    /// A Direct Conversation grants its founder no ordinary Realm-owner
    /// authority; the founder only authors the bootstrap actions of
    /// `identity/contact-and-direct-conversation.md` 7.2.
    DirectConversation {
        founder: arkret_sdk::ActorId,
    },
}

pub(super) fn realm_create_authority_cache()
-> &'static Mutex<BTreeMap<String, RealmCreateAuthority>> {
    static CACHE: SyncOnceLock<Mutex<BTreeMap<String, RealmCreateAuthority>>> = SyncOnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn realm_create_authority_from_events(
    events: &[arkret_sdk::Event],
    realm_id: &str,
) -> Option<RealmCreateAuthority> {
    events.iter().find_map(|event| {
        if event.realm_id()?.as_str() != realm_id
            || event.kind != arkret_sdk::EventKind::RealmCreate
        {
            return None;
        }
        if event
            .payload
            .get("object")
            .and_then(|object| object.get("purpose"))
            .and_then(serde_json::Value::as_str)
            == Some("direct_conversation")
        {
            return Some(RealmCreateAuthority::DirectConversation {
                founder: event.actor_id.clone(),
            });
        }
        Some(RealmCreateAuthority::Root {
            controller: event.actor_id.clone(),
        })
    })
}

use arkret_models_collaboration::mls_creator_bootstrap::{
    MlsCreatorBootstrapDeviceAuthority, MlsCreatorBootstrapEpochZero, MlsCreatorBootstrapIntent,
    MlsCreatorBootstrapRecord,
};

pub(super) enum FoundingPrefix {
    Ordinary(arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission),
    Direct(
        arkret_wire::UuidV7,
        Box<[arkret_wire::EventAdmissionSubmission; 4]>,
    ),
}

impl EventSubmitter {
    pub(super) async fn prepare_creator_request(
        &self,
        scope: &arkret_wire::ScopeRef,
        device_id: &arkret_wire::DeviceId,
        founding: Option<FoundingPrefix>,
        prior: Option<&MlsCreatorBootstrapRecord>,
    ) -> anyhow::Result<(QueuedSubmission, MlsCreatorBootstrapRecord)> {
        let signer = crate::event_signer::active_signer()
            .ok_or_else(|| anyhow::anyhow!("creator requires an active device signer"))?;
        let owner = self.authority()?;
        let intent = MlsCreatorBootstrapIntent::new(
            arkret_wire::ActorId::account(owner.clone()),
            scope.clone(),
            device_id.clone(),
            arkret_wire::DidUrl::new(signer.verification_method().to_owned())
                .map_err(anyhow::Error::msg)?,
        )?;
        let observed_at = arkret_canonical::Timestamp::now();
        let epoch = crate::identity::device_directory::cache_epoch();
        let retained = self.state_store.as_ref()
            .and_then(|state| state.read(|store| {
                (store.active_authority().as_ref() == Some(owner)).then(|| {
                    store.with_unoverlaid_account_fields(|cached| cached.device_authoring_authority.clone())
                }).flatten()
            }))
            .filter(|row| crate::identity::device_directory::projection_observation_is_fresh(&row.device_projection, observed_at)
                && crate::identity::device_directory::local_signer_matches_device_projection(&signer, owner, device_id, &row.device_projection)
                && crate::identity::device_directory::restore_persisted_device_authoring_authority(epoch, owner, device_id, row));
        let device = if let Some(row) = retained {
            MlsCreatorBootstrapDeviceAuthority::from_verified_projection(
                &intent,
                row.device_projection,
                row.authoring_generation.generation_ref.parse()?,
                observed_at,
            )?
        } else {
            let keys =
                crate::transport::keys::query_keys(&self.http, owner, device_id.as_str()).await?;
            MlsCreatorBootstrapDeviceAuthority::from_self_keys_query(
                &intent,
                &keys,
                arkret_canonical::Timestamp::now(),
            )?
        };
        anyhow::ensure!(
            crate::identity::device_directory::local_signer_matches_device_projection(
                &signer,
                owner,
                device_id,
                device.projection()
            ),
            "creator key differs from device authority"
        );
        let authorization = self
            .mls_device_authorization(
                owner,
                device_id,
                Some(&device.projection().device_authorize_event_id),
            )
            .await?;
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let secret = crate::outbound_store::creator_protection::checkpoint_secret(
            secure_store.as_ref(),
            owner,
            device_id,
        )?;
        let (private, summary) = crate::mls::runtime::generate_creator_epoch_zero(
            scope,
            owner,
            device_id,
            &intent.binding()?,
            &secret,
            Some(&authorization),
        )
        .map_err(|e| anyhow::anyhow!(e.user_message()))?;
        let mut signed = match &founding {
            Some(FoundingPrefix::Direct(_, prefix)) => {
                crate::mls::runtime::freeze_genesis_with_authority(
                    &intent,
                    &summary,
                    Some(&prefix[0].event.event_id),
                )
            }
            _ => crate::mls::runtime::freeze_creator_genesis_core(&intent, &summary),
        }
        .map_err(|e| anyhow::anyhow!(e.user_message()))?;
        let draft = EventIntent::from_authored(signed.event());
        self.verify_actor_authority(&draft).await?;
        let proof_context = self.event_proof_context(signed.digest_suite()).await?;
        self.sign_authored_event(&draft, &mut signed, proof_context)?;
        let material = summary.public_material();
        let submission = match founding {
            Some(FoundingPrefix::Direct(idempotency_key, prefix)) => {
                use arkret_models_kernel::authority_commit::{
                    DirectConversationFoundingUnitKind, DirectConversationFoundingUnitSubmission,
                };
                let [create, founder, peer, main] = *prefix;
                let genesis = arkret_wire::EventAdmissionSubmission::with_genesis_material(
                    signed.event().clone(),
                    material,
                );
                QueuedSubmission::direct_conversation_founding(
                    DirectConversationFoundingUnitSubmission {
                        unit_kind: DirectConversationFoundingUnitKind::DirectConversationFounding,
                        idempotency_key,
                        events: [create, founder, peer, main, genesis],
                    },
                )?
            }
            Some(FoundingPrefix::Ordinary(mut unit)) => {
                unit.events.push(
                    arkret_wire::EventAdmissionSubmission::with_genesis_material(
                        signed.event().clone(),
                        material,
                    ),
                );
                QueuedSubmission::realm_bootstrap(unit)?
            }
            None => garth::event_authoring::genesis_submission(&signed, material)?,
        };
        let epoch_zero = MlsCreatorBootstrapEpochZero::new(
            &intent,
            &device,
            serde_json::to_vec(&private)?,
            summary.group_info_bytes,
            summary.ratchet_tree_bytes,
            signed,
        )?;
        let record = MlsCreatorBootstrapRecord::stage(
            intent,
            device,
            epoch_zero,
            submission.request.clone(),
            prior,
        )?;
        Ok((submission, record))
    }

    pub(super) async fn verify_creator_commits(
        &self,
        request: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        commits: &[arkret_wire::StreamCommit],
    ) -> anyhow::Result<()> {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody as Request;
        if let Request::DirectConversationFounding(unit) = request {
            crate::station_connection::STATION_HISTORY
                .verify_direct_founding(&self.http, self.authority()?, unit, commits)
                .await?;
            return Ok(());
        }
        if let Request::OrdinaryRealmBootstrap(unit) = request {
            crate::station_connection::STATION_HISTORY
                .verify_bootstrap(&self.http, self.authority()?, unit, commits, None)
                .await?;
            if let Some(state) = &self.state_store {
                let owner = self.authority()?;
                let view = founding_view(unit, commits)?;
                state.write(|store| -> anyhow::Result<()> {
                    anyhow::ensure!(
                        store.active_authority().as_ref() == Some(owner),
                        "creator account changed"
                    );
                    store.install_founding_view(view, commits)
                })?;
            }
            return Ok(());
        }

        // A later explicit activation is governed by the current tenure,
        // which need not be the creator's home Station.
        let (Request::Event(slot), [commit]) = (request, commits) else {
            anyhow::bail!("unexpected creator submission or receipt length")
        };
        let event = &slot.event;
        let realm = event.require_realm_id()?;
        let basis = self
            .state_store
            .as_ref()
            .and_then(|state| state.read(|store| store.realm_authority_basis(realm.as_str())))
            .ok_or_else(|| anyhow::anyhow!("missing verified Realm authority basis"))?;
        anyhow::ensure!(basis.accepts(commit), "wrong Genesis governance tenure");
        let suite = event.event_id.digest_suite_code().digest_suite();
        event.verify_event_id_matches_content_with_digest_suite(suite)?;
        event.validate_proof_bindings_with_digest_suite(suite)?;
        anyhow::ensure!(
            commit.event_ref == event.event_id && commit.stream_ref == event.stream_ref()?,
            "creator slot mismatch"
        );
        let station = &basis.current_service_id;
        let (did, _) = commit
            .signature
            .verification_method
            .as_str()
            .split_once('#')
            .ok_or_else(|| anyhow::anyhow!("invalid authority method"))?;
        let did = arkret_wire::Did::new(did.to_owned())?;
        anyhow::ensure!(
            arkret_wire::project_did_to_core_id(&did)? == *station,
            "wrong authenticated authority"
        );
        let resolution = self
            .http
            .resolve_service_from_did(&did, arkret_wire::ServiceKind::Station)
            .await?;
        let history = arkret_identity::VerifiedStationHistory::verify(
            resolution,
            station,
            arkret_canonical::Timestamp::now(),
        )?;
        history.verify_stream_commit(commit)?;
        crate::station_connection::STATION_HISTORY
            .remember(station, history.resolution().clone())?;
        Ok(())
    }

    pub(super) async fn complete_creator_request(
        &self,
        scope: &arkret_wire::ScopeRef,
        received: Option<&garth::SendQueueItem>,
    ) -> anyhow::Result<()> {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody as Response;
        let vault = self.outbound(OutboundLane::Standard)?.store().clone();
        let owner = self.authority()?;
        let record = self
            .creator_bootstrap_record(scope)
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing staged Genesis"))?;
        if record.ready_receipt().is_some() {
            return Ok(());
        }
        let request = record
            .request()
            .ok_or_else(|| anyhow::anyhow!("Genesis attempt closed"))?;
        let retained;
        let item = if let Some(received) = received {
            received
        } else {
            retained = vault
                .terminal_item(record.queue_id())
                .await?
                .ok_or_else(|| anyhow::anyhow!("creator result unconfirmed"))?;
            &retained
        };
        anyhow::ensure!(item.request() == request, "creator request mismatch");
        let commits = match &item.submission.state {
            garth::SubmissionState::UnitCommitted { outcome } => {
                outcome.validate_for_request(request)?;
                match outcome.as_ref() {
                    Response::OrdinaryRealmBootstrap(value) => value.commits.clone(),
                    Response::DirectConversationFounding(value) => value.commits.to_vec(),
                    _ => anyhow::bail!("wrong founding receipt"),
                }
            }
            garth::SubmissionState::Committed { commit, .. } => vec![commit.as_ref().clone()],
            _ => anyhow::bail!("creator has no verified acceptance"),
        };
        self.verify_creator_commits(request, &commits).await?;
        let mut ready = record.clone();
        ready.publish_verified(commits)?;
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        let device = record.intent().creator_device_id();
        let secret = crate::outbound_store::creator_protection::checkpoint_secret(
            secure_store.as_ref(),
            owner,
            device,
        )?;
        let unit = record
            .epoch_zero()
            .ok_or_else(|| anyhow::anyhow!("missing staged epoch zero"))?;
        let (private, _) =
            match crate::mls::runtime::restore_creator_epoch_zero(unit, record.intent(), &secret) {
                Ok(restored) => restored,
                Err(error) => {
                    let mut quarantined = record.clone();
                    quarantined.quarantine(error.user_message().to_string())?;
                    vault.finish_creator(&record, quarantined).await?;
                    anyhow::bail!("damaged creator checkpoint");
                }
            };
        let state = self
            .state_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("creator has no local state"))?;
        let account_secret = crate::mls::runtime::load_device_checkpoint_secret(
            secure_store.as_ref(),
            owner,
            device,
        )?;
        let barrier = state.write(|store| -> anyhow::Result<_> {
            anyhow::ensure!(
                store.active_authority().as_ref() == Some(owner),
                "creator account changed"
            );
            if let Some(existing) = store.mls_checkpoint_for_scope(scope) {
                anyhow::ensure!(
                    existing.group_id == record.intent().mls_group_id().as_str(),
                    "creator group changed"
                );
                if existing.epoch > 0 {
                    anyhow::ensure!(
                        store
                            .current_mls_group_for_scope(scope)
                            .is_some_and(
                                |current| &current.genesis_event_ref == record.genesis_event_id()
                            ),
                        "advanced group has another Genesis"
                    );
                } else {
                    anyhow::ensure!(
                        existing
                            .group_state_event_id
                            .as_ref()
                            .is_none_or(|id| id == record.genesis_event_id()),
                        "conflicting Genesis checkpoint"
                    );
                }
            } else {
                let mut salt = [0u8; 16];
                getrandom::fill(&mut salt)?;
                let cache = garth::mls::checkpoint::CheckpointBinding::new(
                    0,
                    Some(record.genesis_event_id().clone()),
                )
                .seal_now(
                    scope.effective_scope_key()?,
                    record.intent().mls_group_id().as_str(),
                    0,
                    &private,
                    &account_secret,
                    &salt,
                )?;
                store
                    .save_mls_checkpoint_for_scope(scope, cache)
                    .map_err(anyhow::Error::msg)?;
            }
            store
                .mark_mls_genesis_emitted_for_scope_with_event(scope, record.genesis_event_id())
                .map_err(anyhow::Error::msg)
        })?;
        barrier
            .wait()
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let snapshot = state
            .read(|store| store.durable_mls_checkpoint_for_scope(scope))?
            .ok_or_else(|| anyhow::anyhow!("missing durable checkpoint"))?;
        if snapshot.epoch == 0 {
            let group = crate::mls::persistence::restore_envelope(&snapshot, &account_secret, 0)?;
            let (info, tree) = group.public_group_state_bytes()?;
            anyhow::ensure!(
                snapshot.group_state_event_id.as_ref() == Some(record.genesis_event_id())
                    && info == unit.group_info_bytes()
                    && tree == unit.ratchet_tree_bytes(),
                "durable Genesis mismatch"
            );
        }
        vault.finish_creator(&record, ready).await?;
        Ok(())
    }

    pub(crate) async fn activate_creator(
        &self,
        scope: &arkret_wire::ScopeRef,
        device_id: &arkret_wire::DeviceId,
        retry: bool,
    ) -> anyhow::Result<()> {
        let mut writer = OutboundWriter::acquire().await;
        let prior = self.creator_bootstrap_record(scope).await?;
        let vault = self.outbound(OutboundLane::Standard)?.store().clone();
        let submission = if let Some(record) = prior.as_ref().filter(|r| r.request().is_some()) {
            if vault.terminal_item(record.queue_id()).await?.is_some() {
                return self.settle_creator_attempt(scope).await;
            }
            QueuedSubmission {
                event_id: record.queue_id().clone(),
                request: record
                    .request()
                    .ok_or_else(|| anyhow::anyhow!("creator bootstrap request unavailable"))?
                    .clone(),
                state: garth::SubmissionState::Queued,
            }
        } else {
            anyhow::ensure!(
                prior
                    .as_ref()
                    .is_none_or(|r| retry && r.rejection().is_some()),
                "creator attempt closed"
            );
            anyhow::ensure!(
                self.find_mls_genesis_event_id(scope.require_realm_id()?.as_str())
                    .await?
                    .is_none(),
                "already activated; use MLS recovery"
            );
            let (submission, record) = self
                .prepare_creator_request(scope, device_id, None, prior.as_ref())
                .await?;
            vault
                .stage_creator(record, submission.clone(), prior.as_ref())
                .await?;
            submission
        };
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody as Request;
        let (founding, local_operation_id) = match &submission.request {
            Request::OrdinaryRealmBootstrap(unit) => {
                (true, unit.idempotency_key.as_uuid().to_string())
            }
            Request::DirectConversationFounding(unit) => {
                (true, unit.idempotency_key.as_uuid().to_string())
            }
            _ => (false, submission.event_id.to_string()),
        };
        let result = self
            .enqueue_and_drive(
                &mut writer,
                QueuedWrite {
                    lane: OutboundLane::Standard,
                    submission,
                    local_operation_id,
                    post_accept: PostAccept::None,
                    retry_scope: if founding {
                        InteractiveRetryScope::RealmBootstrap
                    } else {
                        InteractiveRetryScope::Ordinary
                    },
                },
            )
            .await;
        if let Err(error) = result {
            if !founding
                && let Some(record) = self.creator_bootstrap_record(scope).await?
                && record.request().is_some()
                && vault.terminal_item(record.queue_id()).await?.is_some()
            {
                return self.settle_creator_attempt(scope).await;
            }
            return Err(error);
        }
        self.settle_creator_attempt(scope).await
    }

    async fn settle_creator_attempt(&self, scope: &arkret_wire::ScopeRef) -> anyhow::Result<()> {
        let Err(error) = self.complete_creator_request(scope, None).await else {
            return Ok(());
        };
        let vault = self.outbound(OutboundLane::Standard)?.store().clone();
        if let Some(record) = self.creator_bootstrap_record(scope).await?
            && record.request().is_some()
            && record.queue_id() == record.genesis_event_id()
            && let Some(item) = vault.terminal_item(record.queue_id()).await?
            && matches!(
                item.submission.state,
                garth::SubmissionState::Rejected { .. }
            )
            && let Some(winner) = self
                .find_mls_genesis_event_id(scope.require_realm_id()?.as_str())
                .await?
            && &winner != record.genesis_event_id()
        {
            let mut closed = record.clone();
            closed.supersede(winner)?;
            vault.finish_creator(&record, closed).await?;
        }
        Err(error)
    }
}

/// Derive only positive current facts from the verified, contiguous prefix.
/// A founding receipt is not a snapshot proving absence of other selectors.
pub(super) fn founding_view(
    unit: &arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission,
    commits: &[arkret_wire::StreamCommit],
) -> anyhow::Result<crate::current_projection::RealmCurrentView> {
    use arkret_sdk::{EventKind as K, EventPayloadExt, event_spec};
    use arkret_wire::{CurrentRevision, CurrentSelector as S, CurrentState};
    use serde_json::to_value;
    anyhow::ensure!(
        !commits.is_empty() && commits.len() == unit.events.len(),
        "incomplete founding prefix"
    );
    let mut entries = Vec::new();
    for (slot, commit) in unit.events.iter().zip(commits) {
        let event = &slot.event;
        let mut row = |selector, value| {
            entries.push(CurrentState::Value {
                selector,
                revision: CurrentRevision {
                    commit_id: commit.commit_id.clone(),
                    stream_position: commit.stream_position,
                },
                value,
            })
        };
        match event.kind {
            K::RealmCreate => {
                row(S::RealmGenesis, to_value(event.as_realm_create()?.object)?);
                row(
                    S::RealmAuthorityRoot,
                    to_value(arkret_wire::RealmAuthorityRootValue {
                        controller_actor_id: event.actor_id.clone(),
                        controller_epoch: 0,
                        authority_generation: 0,
                        authority_event_ref: event.event_id.clone(),
                    })?,
                );
            }
            K::RealmProfile => row(
                S::RealmProfile,
                to_value(event.as_realm_profile()?.profile)?,
            ),
            K::RealmSettingsUpdate => row(
                S::RealmSettings,
                to_value(event.as_realm_settings_update()?.settings)?,
            ),
            K::RealmAlias => row(S::RealmAlias, to_value(event.as_realm_alias()?)?),
            K::MemberState => {
                let member = event.as_member_state()?;
                anyhow::ensure!(
                    member.member_id == event.actor_id
                        && member.membership == arkret_sdk::MembershipPayloadState::Join,
                    "invalid founder join"
                );
                row(
                    S::MemberState {
                        actor_id: member.member_id,
                    },
                    to_value(arkret_wire::MemberStateValue {
                        membership: arkret_wire::MembershipState::Join,
                    })?,
                );
            }
            K::StrandCreate => {
                let mut strand = event.typed_payload::<event_spec::StrandCreate>()?.object;
                let strand_id = arkret_sdk::StrandId::from_event_id(&event.event_id);
                strand.id = Some(strand_id.clone());
                strand.state = Some(arkret_sdk::ObjectState::Active);
                row(S::Strand { strand_id }, to_value(strand)?);
            }
            K::MlsGenesis => {
                let genesis = event.typed_payload::<event_spec::MlsGenesis>()?;
                row(
                    S::MlsGroup {
                        scope_ref: genesis.effective_scope().clone(),
                    },
                    to_value(arkret_wire::MlsGroupValue {
                        effective_scope: genesis.effective_scope().clone(),
                        genesis_event_ref: event.event_id.clone(),
                        cipher_suite: genesis.cipher_suite,
                        current_mls_commit_event_ref: event.event_id.clone(),
                        epoch: 0,
                        current_key_access_revision: 0,
                        covered_key_access_revision: 0,
                        public_tree_ref: genesis.ratchet_tree_ref,
                    })?,
                );
            }
            _ => anyhow::bail!("unexpected founding slot"),
        }
    }
    Ok(crate::current_projection::RealmCurrentView {
        realm_id: unit.events[0].event.require_realm_id()?.to_string(),
        entries,
        complete_cut: false,
        realm_stream_position: commits.last().map(|c| c.stream_position),
        since_join_floor: None,
    })
}

#[cfg(test)]
mod tests;
