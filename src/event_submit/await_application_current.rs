use super::*;

impl EventSubmitter {
    // ------------------------------------------------------------- authoring
    //                                                                 gates

    /// A newly selected Realm may hydrate after its composer mounts. Wait
    /// within the existing 15-second current-refresh window before sealing
    /// or authoring; an incomplete cut never means plaintext permission.
    pub(super) async fn await_application_current(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<()> {
        if !matches!(intent.scope_ref(), arkret_sdk::ScopeRef::Realm { .. })
            || crate::mls::send_gate::ApplicationBody::of_event(intent)?.is_none()
        {
            return Ok(());
        }
        let Some(store) = self.state_store.as_ref() else {
            return Ok(());
        };
        let authority = self.authority()?;
        let realm = intent
            .realm_id_opt()
            .ok_or_else(|| anyhow::anyhow!("application scope has no Realm"))?;
        for _ in 0..60 {
            anyhow::ensure!(
                store.read(|state| state.active_authority().as_ref() == Some(authority)),
                "application current crossed its Account fence"
            );
            if store.read(|state| {
                state.current_reset_required() || state.realm_detail_invalidated(realm.as_str())
            }) {
                crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
                continue;
            }
            let location = store.read(crate::state::LocalStateStore::current_index_location);
            let index = crate::state::CurrentIndex::open_committed(authority, location, || {
                store.read(|state| {
                    anyhow::ensure!(
                        state.active_authority().as_ref() == Some(authority),
                        "application current crossed its Account fence"
                    );
                    Ok(state.current_generation())
                })
            })
            .await?;
            if index.read_complete_cut(realm.as_str()).await?.is_some() {
                anyhow::ensure!(
                    store.read(|state| state.active_authority().as_ref() == Some(authority)),
                    "application current crossed its Account fence"
                );
                // A durable cut can outlive the selected Realm's in-memory
                // baseline while a just-accepted write invalidates its detail.
                // Recheck both fences after the asynchronous current read.
                if store.read(|state| {
                    state.current_reset_required() || state.realm_detail_invalidated(realm.as_str())
                }) {
                    crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
                    continue;
                }
                return Ok(());
            }
            crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
        }
        anyhow::bail!("application current is unavailable: Realm baseline is still incomplete")
    }

    /// Refuse to activate or enter end-to-end encryption before this account
    /// can recover its MLS material.
    ///
    /// Encryption is no longer a Realm-create choice: a scope becomes
    /// encrypted when its `ak.mls.genesis` commits. So the gate fires exactly
    /// on authoring that activation, and on joining a scope that already has
    /// one.
    pub(super) async fn ensure_recovery_material_ready(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<()> {
        if !self.event_enters_encrypted_scope(intent).await? {
            return Ok(());
        }
        let authority = self.authority()?;
        let cache_key = recovery_gate_cache_key(authority, intent);
        let active_endpoint = crate::secure_key_store::active_device_seed_scope();
        if cache_key.is_some() {
            anyhow::ensure!(
                active_endpoint.as_ref().is_some_and(|endpoint| {
                    endpoint.authority == *authority
                        && recovery_gate_account_cache_key(authority, endpoint.device_id.as_str())
                            == cache_key
                }) && self.state_store.as_ref().is_some_and(|store| {
                    store.read(|state| state.active_authority().as_ref() == Some(authority))
                }),
                "recovery-material gate requires the active Account and Device context"
            );
        }
        let mut accepted_principal_control = cache_key.as_ref().is_some_and(|key| {
            verified_recovery_gate_cache()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(key)
        });
        // Cold boot may reach authoring before the UI recovery effect has
        // verified the durable evidence. Resolve that same evidence here;
        // neither a local marker nor an active policy alone opens the gate.
        if !accepted_principal_control {
            let endpoint = crate::secure_key_store::active_device_seed_scope();
            let evidence = self.state_store.as_ref().and_then(|store| {
                store.read(|state| {
                    (state.active_authority().as_ref() == Some(authority))
                        .then(|| state.recovery_material_evidence())
                        .flatten()
                })
            });
            if let (Some(key), Some(endpoint), Some(evidence)) =
                (cache_key.as_ref(), endpoint.as_ref(), evidence.as_ref())
            {
                anyhow::ensure!(
                    endpoint.authority == *authority
                        && evidence.account_id == *authority
                        && evidence.device_id == endpoint.device_id,
                    "recovery-material evidence belongs to another Account or Device"
                );
                let api = crate::transport::TransportClient::from_http(
                    self.http.clone(),
                    crate::transport::RequestContext::new(""),
                );
                crate::recovery_flow::verify_recovery_material_evidence(&api, evidence).await?;
                anyhow::ensure!(
                    self.state_store
                        .as_ref()
                        .is_some_and(|store| store.read(|state| {
                            state.active_authority().as_ref() == Some(authority)
                                && state.recovery_material_evidence().as_ref() == Some(evidence)
                        }))
                        && crate::secure_key_store::active_device_seed_scope().as_ref()
                            == Some(endpoint),
                    "recovery-material context changed during verification"
                );
                verified_recovery_gate_cache()
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key.clone());
                accepted_principal_control = true;
            }
        }
        let policy: arkret_models_crypto::RecoveryPolicyStatusView =
            crate::transport::key_backup::fetch_recovery_policy(&self.http).await?;
        if cache_key.is_some() {
            anyhow::ensure!(
                crate::secure_key_store::active_device_seed_scope() == active_endpoint
                    && self.state_store.as_ref().is_some_and(|store| {
                        store.read(|state| state.active_authority().as_ref() == Some(authority))
                    }),
                "recovery-material context changed during policy verification"
            );
        }
        match crate::recovery_flow::first_backup_gate_status(accepted_principal_control, &policy) {
            crate::recovery_flow::FirstBackupGateStatus::Satisfied => Ok(()),
            crate::recovery_flow::FirstBackupGateStatus::Blocked(reason) => {
                anyhow::bail!("recovery_material_pending blocks E2EE activation/join: {reason:?}")
            }
        }
    }

    pub(super) async fn event_enters_encrypted_scope(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<bool> {
        if intent.kind() == &arkret_sdk::EventKind::MlsGenesis {
            return Ok(true);
        }
        let is_join = matches!(
            intent.kind().as_str(),
            event_kind_str::INVITE_ACCEPT | event_kind_str::REALM_INVITE_LINK_ACCEPT
        ) || (intent.kind().as_str() == event_kind_str::MEMBER_STATE
            && intent.payload().get("membership").and_then(Value::as_str) == Some("join"));
        if !is_join {
            return Ok(false);
        }
        // Only a complete verified cut without the scope's `mls_group` shows
        // the join targets a plaintext scope. Every other answer (activated,
        // not ready, no current index for a Realm not yet joined) keeps the
        // recovery gate armed.
        let Some(input) = self.mls_send_gate_input(intent.scope_ref()) else {
            return Ok(true);
        };
        Ok(!matches!(
            crate::mls::send_gate::resolve_mls_send_gate(&input, intent.scope_ref()).await,
            Ok(crate::mls::send_gate::MlsSendGate::Plaintext)
        ))
    }

    /// The durable send-gate input of `scope` from this submitter's account
    /// store, or `None` when the submitter has no store to read.
    pub(super) fn mls_send_gate_input(
        &self,
        scope: &arkret_sdk::ScopeRef,
    ) -> Option<crate::mls::send_gate::MlsSendGateInput> {
        self.state_store
            .as_ref()
            .map(|store| crate::mls::send_gate::MlsSendGateInput::capture(store, scope))
    }

    /// Resolve the controller's join Event from its complete current revision,
    /// then read that exact accepted stream position. A cached roster or a
    /// principal-only identity cannot supply an Agent membership generation.
    pub(crate) async fn read_agent_controller_membership_binding(
        &self,
        realm: &arkret_sdk::RealmId,
    ) -> anyhow::Result<arkret_sdk::AgentControllerMembershipBinding> {
        let controller = self.authority()?.clone();
        let member = arkret_sdk::ActorId::account(controller.clone());
        let revision = self.read_parent_membership_revision(realm, &member).await?;
        let stream = arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let page = self
            .scan_stream(&stream, revision.stream_position.checked_sub(1), 1)
            .await?;
        let row = page
            .0
            .committed_events
            .first()
            .ok_or_else(|| anyhow::anyhow!("controller membership Event is unavailable"))?;
        anyhow::ensure!(
            row.commit().commit_id == revision.commit_id
                && row.commit().stream_position == revision.stream_position
                && row.commit().stream_ref == stream,
            "controller membership Event differs from the verified current revision"
        );
        let event = row
            .reducer_input()
            .ok_or_else(|| anyhow::anyhow!("controller membership Event is not disclosed"))?;
        anyhow::ensure!(
            event.realm_id().as_ref() == Some(realm),
            "controller membership belongs to another Realm"
        );
        match event.kind {
            arkret_sdk::EventKind::MemberState => {
                let payload: arkret_sdk::MembershipPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                anyhow::ensure!(
                    payload.member_id == member
                        && payload.membership == arkret_sdk::MembershipPayloadState::Join
                        && payload.strand_id.is_none()
                        && payload.agent_controller_binding.is_none(),
                    "controller is not in an accepted ordinary joined generation"
                );
            }
            arkret_sdk::EventKind::InviteAccept | arkret_sdk::EventKind::RealmInviteLinkAccept => {
                anyhow::ensure!(
                    event.actor_id == member,
                    "accepted Invite names another controller"
                );
            }
            _ => anyhow::bail!("controller membership revision does not cover a join Event"),
        }
        Ok(arkret_sdk::AgentControllerMembershipBinding {
            controller_account_id: controller,
            controller_membership_generation_ref: event.event_id.clone(),
            controller_terminal_event_ref: None,
        })
    }

    pub(crate) async fn read_parent_membership_revision(
        &self,
        realm: &arkret_sdk::RealmId,
        member: &arkret_sdk::ActorId,
    ) -> anyhow::Result<arkret_wire::CurrentRevision> {
        let authority = self.authority()?.clone();
        let store = self.state_store.as_ref().ok_or_else(|| {
            anyhow::anyhow!("membership authoring requires an account current index")
        })?;
        for _ in 0..60 {
            let location = store.read(|state| state.current_index_location());
            let index = crate::state::CurrentIndex::open_committed(&authority, location, || {
                store.read(|state| {
                    anyhow::ensure!(
                        state.active_authority().as_ref() == Some(&authority),
                        "the active account changed before the membership current read"
                    );
                    anyhow::ensure!(
                        !state.current_reset_required(),
                        "membership authoring awaits a fresh account baseline"
                    );
                    Ok(state.current_generation())
                })
            })
            .await?;
            if let Some(revision) = index
                .read_parent_membership_revision_at_complete_cut(realm, member)
                .await?
            {
                return Ok(revision);
            }
            crate::runtime_helpers::sleep_for(Duration::from_millis(250)).await;
        }
        anyhow::bail!("membership authoring requires a complete verified parent Realm cut")
    }

    pub(super) async fn ensure_queued_application_send_gate(
        &self,
        request: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    ) -> anyhow::Result<()> {
        let arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
            submission,
        ) = request
        else {
            return Ok(());
        };
        let event = &submission.event;
        if !matches!(event.scope_ref, arkret_sdk::ScopeRef::Realm { .. }) {
            return Ok(());
        }
        if let arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id,
        } = &event.scope_ref
            && event.kind == arkret_sdk::EventKind::MessageCreate
        {
            let owner = self.authority()?;
            let is_sidecar = self.state_store.as_ref().is_some_and(|state| {
                state.read(|store| {
                    store.verified_sidecar_inputs(sidecar_id.as_str()).is_ok()
                        || crate::sidecar::pending_sidecar_submissions(
                            store,
                            owner.principal_id.as_str(),
                        )
                        .into_iter()
                        .any(|(_, pending)| pending.sidecar_id == *sidecar_id)
                })
            });
            if is_sidecar {
                let state = self.state_store.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("Private send requires its original account store")
                })?;
                let operation = self
                    .outbound(OutboundLane::Standard)?
                    .store()
                    .unsettled_items()
                    .await?
                    .into_iter()
                    .find(|item| item.event_id() == &event.event_id)
                    .and_then(|item| item.local_operation_id)
                    .ok_or_else(|| anyhow::anyhow!("Private request has no holder operation"))?;
                let original = state
                    .read(|store| {
                        crate::sidecar::pending_sidecar_submissions(
                            store,
                            owner.principal_id.as_str(),
                        )
                        .into_iter()
                        .find_map(|(_, pending)| {
                            (pending.local_operation_id == operation
                                && pending.controller_account_id == *owner
                                && pending.sidecar_id == *sidecar_id)
                                .then_some(pending.access)
                                .flatten()
                        })
                    })
                    .ok_or_else(|| {
                        anyhow::anyhow!("Private request awaits its original recipient selection")
                    })?;
                let view = garth::sidecar_query::get(&self.http, owner, sidecar_id, None).await?;
                anyhow::ensure!(
                    event.actor_id.as_account_id() == Some(owner)
                        && original.matches(&view)
                        && state.read(|store| crate::sidecar::host_ready(store, &view)),
                    "Private recipients or protection changed. The original request cannot be replayed."
                );
            }
        }
        if let Some(body) = crate::mls::send_gate::ApplicationBody::of_event(event)? {
            let input = self.mls_send_gate_input(&event.scope_ref).ok_or_else(|| {
                anyhow::anyhow!("outbound application send requires an account current index")
            })?;

            crate::mls::send_gate::check_sidecar_event(&input, &event.scope_ref, event, &body)?;
            crate::mls::send_gate::check_application_body(&input, &event.scope_ref, body).await?;
        }
        Ok(())
    }

    /// Refuse an application body the durable accepted MLS current of its
    /// scope does not admit (encryption-and-audit §2.5.2).
    ///
    /// Every chat, Kanban and ordinary Event write reaches the authority
    /// through this submitter, so this is the one client-side gate between a
    /// built body and the network: plaintext needs a complete verified cut
    /// without the scope's `mls_group`, ciphertext needs the exact current
    /// epoch and group-state reference with a covered key-access revision.
    /// A Sidecar uses its own verified history and independent protection floor.
    pub(super) async fn ensure_application_send_gate(
        &self,
        intent: &EventIntent,
    ) -> anyhow::Result<()> {
        if !matches!(intent.scope_ref(), arkret_sdk::ScopeRef::Realm { .. }) {
            return Ok(());
        }
        let Some(body) = crate::mls::send_gate::ApplicationBody::of_event(intent)? else {
            return Ok(());
        };
        let input = self
            .mls_send_gate_input(intent.scope_ref())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "MLS send gate is not ready: no account store to read the scope's current"
                )
            })?;
        crate::mls::send_gate::check_sidecar_event(&input, intent.scope_ref(), intent, &body)?;
        crate::mls::send_gate::check_application_body(&input, intent.scope_ref(), body)
            .await
            .map_err(anyhow::Error::from)
    }

    /// Refresh before authoring. A service-observed binding closes bootstrap
    /// but never substitutes for the Realm's own committed founding unit.
    pub(super) async fn refresh_direct_message_authority(
        &self,
        intent: &EventIntent,
        state_store: Option<&crate::runtime::input::StateStoreHandle>,
    ) -> anyhow::Result<()> {
        if intent.kind() != &arkret_sdk::EventKind::MessageCreate {
            return Ok(());
        }
        let Some(realm) = intent.realm_id_opt() else {
            return Ok(());
        };
        let store = state_store.or(self.state_store.as_ref()).ok_or_else(|| {
            anyhow::anyhow!("Direct Conversation requires an account state store")
        })?;
        if store.read(|state| state.realm_collaboration_role(realm.as_str()))
            != Some(arkret_models_collaboration::sync_frames::account_sync::WindowStartRealmPurpose::DirectConversation)
        {
            return Ok(());
        }
        let authority = self
            .authority
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Direct Conversation requires an account"))?;
        if store.read(|state| {
            state
                .direct_message_context(realm.as_str(), intent.actor_id())
                .is_some_and(|context| {
                    context.authority_source
                        == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
                })
        }) {
            return Ok(());
        }
        // Bootstrap authority exits when the first binding is accepted. Refresh
        // this transient source before signing; a settled participant context
        // remains usable while the peer or network is unavailable.
        let epoch = crate::identity::device_directory::session_cache_epoch();
        let peer = store
            .read(|state| state.direct_conversation_peer(realm.as_str()))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Open the Direct Conversation to refresh its exact peer coordinates"
                )
            })?;
        let _query_guard = crate::mls::direct_binding::coordinate_query(authority, &peer).await?;
        anyhow::ensure!(
            epoch == crate::identity::device_directory::session_cache_epoch(),
            "Direct Conversation session changed while waiting for query"
        );
        let query_sequence = crate::mls::direct_binding::begin_query(authority, &peer)?;
        let outcome = self
            .http
            .direct_conversation_resolve(
                &arkret_sdk::direct_conversation::DirectConversationResolveRequestBody {
                    peer: peer.clone(),
                },
            )
            .await?;
        anyhow::ensure!(
            outcome
                .coordinates()
                .is_some_and(|coordinates| coordinates.realm_id == *realm),
            "Direct Conversation resolver returned another Realm"
        );
        crate::mls::direct_binding::install_resolved_message_context(
            &self.http,
            store,
            authority,
            epoch,
            query_sequence,
            peer,
            &outcome,
        )
        .await?;
        anyhow::ensure!(
            store.read(|state| state
                .direct_message_context(realm.as_str(), intent.actor_id())
                .is_some()),
            "Direct Conversation authoring is not ready"
        );
        Ok(())
    }
}
