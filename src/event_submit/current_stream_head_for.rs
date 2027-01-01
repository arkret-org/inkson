use super::*;

impl EventSubmitter {
    /// Only the connected account's validated Station description supplies
    /// this limit. Non-UI producers resolve the Station themselves.
    pub(crate) fn with_session_ttl(mut self, ttl: jiff::SignedDuration) -> Self {
        self.session_ttl = Some(ttl);
        self
    }

    // --------------------------------------------------------------- signals

    /// The current head of the commit stream a Signal is scoped to.
    ///
    /// `signal.md` binds an envelope to the stream head its sender observed,
    /// read from the enrolled own Station's original current snapshot.
    pub(crate) async fn current_stream_head_for(
        &self,
        scope_ref: &arkret_sdk::ScopeRef,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<arkret_wire::StreamCommitId> {
        let stream_ref = arkret_wire::StreamRef::from_scope(scope_ref.authority_scope(), None)?;
        let client = crate::transport::own_station_results::client_for_http(&self.http).await?;
        // Signal binds an observed accepted commit. Use a complete durable cut
        // only when independent history agrees, under the same account and
        // publication generation. Station still checks both authorization cuts.
        if let arkret_sdk::StreamRef::Realm { realm_id } = &stream_ref {
            let account = client.session()?.account_id();
            let local = || {
                state_store.read(|store| {
                    let id = realm_id.as_str();
                    if store.active_authority().as_ref() != Some(account)
                        || store.current_reset_required()
                        || store.realm_projection_is_invalid(id)
                        || store.account_scope_read_denied(id)
                        || store.stream_frozen(&stream_ref)
                    {
                        return None;
                    }
                    Some((
                        store.current_generation(),
                        store.verified_commit_stream_cursor(&stream_ref).ok()??,
                        store.realm_list_read_fence(id),
                    ))
                })
            };
            if let Some(basis) = local()
                && basis.0 > 0
                && let Ok(index) = crate::state::CurrentIndex::open_committed(
                    account,
                    state_store.read(|store| store.current_index_location()),
                    || {
                        anyhow::ensure!(local().as_ref() == Some(&basis), "Signal basis changed");
                        Ok(basis.0)
                    },
                )
                .await
                && let Ok(Some(heads)) = index.read_complete_cut_heads(realm_id).await
                && heads.contains(&basis.1)
                && local().as_ref() == Some(&basis)
            {
                client.check_session()?;
                return Ok(basis.1.commit_id);
            }
        }
        let response = client.snapshot_head(&stream_ref).await?;
        let mut replica =
            garth::own_station_results::OwnStationReplica::for_stream(stream_ref.clone());
        replica.install_bound_snapshot(&response)?;
        let head = response
            .value()?
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == stream_ref)
            .ok_or_else(|| {
                anyhow::anyhow!("current own Station cut does not cover the Signal stream")
            })?;
        // This is current coverage, not a downloaded replay predecessor.
        // The actual scope remains its independent Realm/Sidecar stream.
        Ok(head.commit_id.clone())
    }

    /// [`Self::send_signal`] with the scope header assembled from the current
    /// authenticated stream head.
    pub async fn send_scope_signal(
        &self,
        scope_ref: arkret_sdk::ScopeRef,
        authority: &arkret_sdk::AccountId,
        device_id: &arkret_sdk::DeviceId,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<arkret_sdk::SignalSubmitResponseBody> {
        self.send_scope_signal_with_transport_observation(
            scope_ref,
            authority,
            device_id,
            material,
            payload,
            state_store,
        )
        .await
        .map(|(outcome, _observation)| outcome)
    }

    /// Identical producer path with metadata from the actual HTTP response.
    pub async fn send_scope_signal_with_transport_observation(
        &self,
        scope_ref: arkret_sdk::ScopeRef,
        authority: &arkret_sdk::AccountId,
        device_id: &arkret_sdk::DeviceId,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<(
        arkret_sdk::SignalSubmitResponseBody,
        arkret_sdk::http_client::SignalSendTransportObservation,
    )> {
        state_store.read(|store| store.require_blocklist_signal_freshness(payload))?;
        let stream_head_ref = self
            .current_stream_head_for(&scope_ref, state_store)
            .await?;
        let header = crate::signal::SignalHeader::new(
            scope_ref,
            arkret_sdk::ActorId::account(authority.clone()),
            device_id.clone(),
            stream_head_ref,
            payload.signal_class(),
            crate::clock::now_utc(),
        );
        self.send_signal_with_transport_observation(
            authority,
            header,
            material,
            payload,
            state_store,
        )
        .await
    }

    /// Seal and submit one Signal.
    ///
    /// `state_store` is not optional plumbing: the AEAD nonce counter lives in
    /// the persisted MLS snapshot and `encoding.md` §10.1 requires it to be
    /// durably burnt before the envelope leaves this device.
    pub async fn send_signal(
        &self,
        authority: &arkret_sdk::AccountId,
        header: crate::signal::SignalHeader,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<arkret_sdk::SignalSubmitResponseBody> {
        self.send_signal_with_transport_observation(
            authority,
            header,
            material,
            payload,
            state_store,
        )
        .await
        .map(|(outcome, _observation)| outcome)
    }

    pub async fn send_signal_with_transport_observation(
        &self,
        authority: &arkret_sdk::AccountId,
        header: crate::signal::SignalHeader,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<(
        arkret_sdk::SignalSubmitResponseBody,
        arkret_sdk::http_client::SignalSendTransportObservation,
    )> {
        let envelope = self
            .seal_signal_for_scope(authority, header, material, payload, state_store)
            .await?;
        self.submit_signal_envelope_with_transport_observation(&envelope)
            .await
    }

    pub(super) async fn seal_signal_for_scope(
        &self,
        authority: &arkret_sdk::AccountId,
        mut header: crate::signal::SignalHeader,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<arkret_wire::SignalEnvelope> {
        state_store.read(|store| store.require_blocklist_signal_freshness(payload))?;
        if header.sender_actor_id.as_account_id() != Some(authority) {
            anyhow::bail!("Signal sender does not match the encryption authority");
        }
        if payload.signal_class() == arkret_wire::SignalClass::Session {
            let ttl = if let Some(ttl) = self.session_ttl {
                ttl
            } else {
                let description = self.service_describe().await?;
                anyhow::ensure!(
                    description.service_id == authority.station_id,
                    "Signal limit belongs to another Station"
                );
                crate::signal::session_outer_ttl(description.limits.signal_session_max_ttl_ms)?
            };
            header.expires_at = header.sent_at + ttl;
        }
        if let crate::signal::SignalPayload::CallSignal { call_id, .. } = payload {
            let own = crate::runtime::boxed_future_from(|| {
                crate::transport::own_station_results::client_for_http(&self.http)
            })
            .await?;
            crate::runtime::boxed_future_from(|| {
                crate::transport::media::call_scope::require_call_origin(
                    &own,
                    header.scope_ref.authority_scope(),
                    call_id,
                    authority,
                )
            })
            .await?;
        }
        // The own-Station head read may overlap account sync. A newer
        // generation is visible to the UI before its IndexedDB transaction
        // commits. Join that exact write before opening the durable MLS gate.
        #[cfg(target_arch = "wasm32")]
        if let Some(pending) = state_store.read(|store| store.pending_current_commit())? {
            let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
            let deadline = header.expires_at.min(header.sent_at + payload.ttl());
            let remaining = deadline
                .as_millisecond()
                .saturating_sub(crate::clock::now_utc().as_millisecond());
            anyhow::ensure!(
                remaining > 0,
                "Signal expired before current became durable"
            );
            tokio::select! {
                result = pending.wait() => result?,
                _ = crate::runtime_helpers::sleep_for(Duration::from_millis(remaining as u64)) => {
                    anyhow::bail!("Signal expired while waiting for current");
                }
            }
            fence.check()?;
            anyhow::ensure!(
                fence.belongs_to_account(authority)
                    && fence.signer.device_id() == Some(header.sender_device_id.as_str())
                    && crate::clock::now_utc() < deadline,
                "Signal endpoint changed or expired while waiting for current"
            );
            state_store.read(|store| -> anyhow::Result<()> {
                store.signal_sequence_store_context(&header.sender_actor_id)?;
                store.require_blocklist_signal_freshness(payload)?;
                anyhow::ensure!(
                    store.account_commit_state() == crate::state::AccountCommitState::Ready,
                    "Signal account current is not durable"
                );
                Ok(())
            })?;
        }
        // A Signal is sealed under the scope's accepted current group only;
        // the durable send gate decides, and the sealing material must name
        // exactly that current epoch and group-state reference.
        let input =
            crate::mls::send_gate::MlsSendGateInput::capture(state_store, &header.scope_ref);
        match crate::mls::send_gate::resolve_mls_send_gate(&input, &header.scope_ref).await? {
            crate::mls::send_gate::MlsSendGate::Encrypted(current) => anyhow::ensure!(
                current.epoch == material.epoch
                    && current.current_mls_commit_event_ref.as_str() == material.group_state_ref,
                "Signal material does not name the scope's accepted current MLS state"
            ),
            crate::mls::send_gate::MlsSendGate::Plaintext => {
                anyhow::bail!("the Signal scope has no accepted MLS Genesis")
            }
        }
        let sequence = crate::signal::next_signal_sequence(
            state_store,
            &header.sender_actor_id,
            &header.sender_device_id,
            &header.scope_ref,
        )
        .await?;
        if matches!(payload, crate::signal::SignalPayload::Presence { .. }) {
            crate::runtime::boxed_future_from(|| {
                self.require_presence_send(authority, &header.scope_ref, state_store)
            })
            .await?;
        }
        if let crate::signal::SignalPayload::ReadReceipt {
            strand_id,
            event_id,
        } = payload
        {
            state_store.read(|store| {
                store.require_read_receipt_send(&header.scope_ref, strand_id, event_id)
            })?;
        }
        let plaintext = payload.to_plaintext_with_limit(
            &header.sender_actor_id,
            sequence,
            header.expires_at - header.sent_at,
        )?;
        let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
        state_store.read(|store| -> anyhow::Result<()> {
            if let crate::signal::SignalPayload::ReadReceipt {
                strand_id,
                event_id,
            } = payload
            {
                store.require_read_receipt_send(&header.scope_ref, strand_id, event_id)?;
            }
            store.signal_sequence_store_context(&header.sender_actor_id)?;
            Ok(())
        })?;
        let encrypted_payload = crate::signal::encrypt_signal_payload_with_store(
            state_store,
            secure_store.as_ref(),
            authority,
            &header,
            material,
            &plaintext,
        )
        .await?;
        let envelope = crate::signal::seal_signal_envelope(header, encrypted_payload)?;
        Ok(envelope)
    }

    pub(super) async fn require_presence_send(
        &self,
        holder: &arkret_sdk::AccountId,
        scope: &arkret_sdk::ScopeRef,
        store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<()> {
        let visibility = store.read(|s| s.presence_visibility());
        anyhow::ensure!(
            visibility.allows_presence_send(),
            "Presence is hidden by the holder"
        );
        if visibility == arkret_sdk::PresenceVisibility::Public {
            return Ok(());
        }
        let view = store
            .read(|s| s.current_product_view())
            .ok_or_else(|| anyhow::anyhow!("Presence requires a complete current audience"))?;
        let members = view
            .complete_joined_members_for_scope(scope)?
            .ok_or_else(|| anyhow::anyhow!("Presence audience is incomplete"))?;
        let own_actor = arkret_sdk::ActorId::account(holder.clone());
        anyhow::ensure!(
            members.contains(&own_actor),
            "Presence sender is outside its current scope"
        );
        let epoch = crate::identity::device_directory::session_cache_epoch();
        let guard = || -> anyhow::Result<()> {
            anyhow::ensure!(
                store.read(|s| s.active_authority()) == Some(holder.clone())
                    && !store.read(|s| s.current_reset_required())
                    && store.read(|s| s.presence_visibility()) == visibility
                    && store.read(|s| s.current_product_view()).as_ref() == Some(&view)
                    && crate::identity::device_directory::session_cache_epoch() == epoch,
                "Presence audience, visibility or Device session changed"
            );
            Ok(())
        };
        guard()?;
        if visibility == arkret_sdk::PresenceVisibility::ContactsOnly {
            let contacts = self.http.contacts_list().await?;
            guard()?;
            anyhow::ensure!(
                members
                    .iter()
                    .filter(|peer| *peer != &own_actor)
                    .all(|peer| contacts.contacts.iter().any(|row| row.state
                        == arkret_sdk::contact_operations::ContactState::Accepted
                        && row.peer.contact_actor_id() == *peer
                        && row.validate_shape().is_ok()
                        && row
                            .granted_to_peer_scopes
                            .contains(&arkret_sdk::contact_operations::ContactScope::Presence)
                        && row.tombstone_event_ref.is_none())),
                "Presence scope contains a peer without accepted Contact facts"
            );
            return Ok(());
        }
        anyhow::ensure!(
            visibility == arkret_sdk::PresenceVisibility::ConsentOnly,
            "unknown Presence authorization mode"
        );
        let principal =
            crate::transport::account::current_principal_for_authority(&self.http, holder).await?;
        let registered = crate::config::LocalConfigStore::default()
            .known_account_context(holder)
            .ok_or_else(|| {
                anyhow::anyhow!("Presence Consent requires the registered Account PCR pin")
            })?;
        anyhow::ensure!(
            principal.principal_control_realm_id == registered.principal_control_realm_id,
            "Presence Consent current principal differs from the registered PCR"
        );
        let pcr = &registered.principal_control_realm_id;
        guard()?;
        let client = crate::transport::own_station_results::client_for_http(&self.http).await?;
        let authority = crate::transport::own_station_results::consent_current_authority(
            &self.http, &client, holder, pcr,
        )
        .await?;
        let mut responses = Vec::new();
        for peer in members.iter().filter(|peer| *peer != &own_actor) {
            guard()?;
            let response = client
                .consent_current_self(
                    &arkret_sdk::ConsentCurrentReadRequestBody {
                        holder_account_id: holder.clone(),
                        peer: arkret_sdk::ConsentPeer::Actor {
                            actor_id: peer.clone(),
                        },
                        audience_actor_id: arkret_sdk::ActorId::service(holder.station_id.clone()),
                        nonce: crate::random::base64url_token(
                            32,
                            "Presence Consent nonce unavailable",
                        )?,
                    },
                    pcr,
                    &authority,
                )
                .await?;
            anyhow::ensure!(
                crate::signal_receive_engine::install_consent_current_for_holder(
                    store,
                    holder,
                    pcr,
                    &response,
                    arkret_sdk::ConsentScope::Presence,
                    epoch,
                    &guard
                )
                .await?,
                "Presence scope contains an unauthorized peer"
            );
            responses.push(response);
        }
        // Recheck every original response against the final durable high water.
        // A later peer read may have observed a revoke affecting an earlier peer.
        let index = crate::state::CurrentIndex::open_committed(
            holder,
            store.read(|s| s.current_index_location()),
            || Ok(store.read(|s| s.current_generation())),
        )
        .await?;
        let progress = index.read_progress(pcr.as_str()).await?;
        for response in &responses {
            let value = response.value()?;
            anyhow::ensure!(
                progress.observed_governance_generation == Some(value.governance_generation())
                    && progress
                        .observed_heads
                        .contains(value.effective_stream_head())
                    && crate::transport::own_station_results::consent_permits(
                        value,
                        response.request(),
                        arkret_sdk::ConsentScope::Presence,
                        crate::clock::now_utc()
                    ),
                "Presence Consent cut became stale before sealing"
            );
        }
        guard()
    }

    /// Submit only to the explicitly selected current holder accounts.
    pub async fn send_call_invitation(
        &self,
        scope_ref: arkret_sdk::ScopeRef,
        recipients: &std::collections::BTreeSet<arkret_sdk::AccountId>,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<()> {
        let holders = match &scope_ref {
            arkret_sdk::ScopeRef::Realm { realm_id } => state_store.read(|store| {
                if let Some(cut) = store
                    .confirmed_call_audience(realm_id.as_str())
                    .filter(|cut| &cut.controller_account_id == authority)
                {
                    Ok(Some(
                        cut.desired_agents
                            .unwrap_or_default()
                            .into_iter()
                            .map(|agent| arkret_sdk::ActorId::account(agent.agent_account_id))
                            .collect(),
                    ))
                } else if store.is_known_sidecar(realm_id.as_str()) {
                    Ok(None)
                } else {
                    store.complete_joined_member_hint_for_realm(realm_id.as_str())
                }
            })?,
            _ => None,
        }
        .ok_or_else(|| anyhow::anyhow!("complete holder membership is unavailable"))?;
        anyhow::ensure!(
            !recipients.is_empty()
                && recipients.iter().all(|holder| {
                    holder != authority
                        && holders.contains(&arkret_sdk::ActorId::account(holder.clone()))
                }),
            "Select current participants other than the calling account"
        );
        for holder in recipients {
            let request = self
                .prepare_call_invitation(
                    scope_ref.clone(),
                    authority,
                    device,
                    holder.clone(),
                    material,
                    payload,
                    state_store,
                )
                .await?;
            self.http.call_invitation_send(&request).await?;
        }
        Ok(())
    }

    /// Freeze actual sealed bytes after durably burning their nonce. Sending
    /// later still requires each receiver's fresh admission cut.
    pub(crate) async fn prepare_call_invitation(
        &self,
        scope_ref: arkret_sdk::ScopeRef,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        holder: arkret_sdk::AccountId,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<arkret_sdk::CallInvitationSendRequestBody> {
        let crate::signal::SignalPayload::CallSignal {
            call_id,
            signal: arkret_sdk::CallSignalData::Invite(invite),
            ..
        } = payload
        else {
            anyhow::bail!("call invitation producer requires an invite plaintext");
        };
        let envelope = self
            .prepare_signal_envelope(
                scope_ref.clone(),
                authority,
                device,
                material,
                payload,
                state_store,
            )
            .await?;
        let signer = crate::event_signer::active_signer()
            .ok_or_else(|| anyhow::anyhow!("call invitation signer is unavailable"))?;
        anyhow::ensure!(
            signer.verification_method() == envelope.proof.verification_method.as_str(),
            "call invitation signer changed during encryption"
        );
        let holder_admission_generation = if let arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id,
        } = &scope_ref
            && state_store.read(|store| store.is_known_sidecar(sidecar_id.as_str()))
        {
            let view = garth::sidecar_query::get(&self.http, authority, sidecar_id, None).await?;
            anyhow::ensure!(
                state_store.read(|store| crate::sidecar::host_ready(store, &view)),
                "Private call membership changed"
            );
            let endpoint = view
                .effective_endpoints
                .iter()
                .find(|entry| {
                    entry.agent_account_id == holder
                        && matches!(entry.endpoint, arkret_wire::EndpointId::AgentRuntime { .. })
                })
                .ok_or_else(|| anyhow::anyhow!("No admitted Agent runtime for this Call"))?;
            Some(endpoint.admission_generation)
        } else {
            None
        };
        let mut invitation = arkret_sdk::CallInvitationEnvelope {
            holder_admission_generation,
            inviter_admission_generation: None,
            inviter_actor_id: envelope.sender_actor_id.clone(),
            holder_account_id: holder,
            scope_ref,
            call_id: call_id.clone(),
            media: arkret_sdk::CallInvitationMedia::from_selection(&invite.media),
            envelope_digest: arkret_sdk::call_invitation_envelope_digest(&envelope)?,
            expires_at: envelope.expires_at,
            proof: arkret_sdk::CallInvitationProof {
                verification_method: envelope.proof.verification_method.clone(),
                signature: String::new(),
            },
        };
        invitation.proof.signature =
            arkret_sdk::base64url_encode(signer.sign_raw(&invitation.signature_input()?)?);
        Ok(arkret_sdk::CallInvitationSendRequestBody {
            invitation,
            envelope,
        })
    }

    pub(crate) async fn prepare_signal_envelope(
        &self,
        scope_ref: arkret_sdk::ScopeRef,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        material: &crate::signal::SignalKeyMaterial,
        payload: &crate::signal::SignalPayload,
        state_store: &crate::runtime::input::StateStoreHandle,
    ) -> anyhow::Result<arkret_wire::SignalEnvelope> {
        if let crate::signal::SignalPayload::CallSignal {
            call_id, signal, ..
        } = payload
        {
            let valid = match signal {
                arkret_sdk::CallSignalData::Invite(_) | arkret_sdk::CallSignalData::Reject(_) => {
                    scope_ref.validate_chat().is_ok()
                }
                _ => matches!(&scope_ref,arkret_sdk::ScopeRef::Call{call_id:id,..} if id==call_id),
            };
            anyhow::ensure!(valid, "Call signal does not use the matching MLS scope");
        }
        let stream_head_ref = self
            .current_stream_head_for(&scope_ref, state_store)
            .await?;
        let header = crate::signal::SignalHeader::new(
            scope_ref.clone(),
            arkret_sdk::ActorId::account(authority.clone()),
            device.clone(),
            stream_head_ref,
            payload.signal_class(),
            crate::clock::now_utc(),
        );
        let envelope = self
            .seal_signal_for_scope(authority, header, material, payload, state_store)
            .await?;
        Ok(envelope)
    }

    pub async fn submit_signal_envelope_with_transport_observation(
        &self,
        envelope: &arkret_wire::SignalEnvelope,
    ) -> anyhow::Result<(
        arkret_sdk::SignalSubmitResponseBody,
        arkret_sdk::http_client::SignalSendTransportObservation,
    )> {
        envelope
            .validate_structural()
            .map_err(|error| anyhow::anyhow!("signal submit rejected locally: {error}"))?;
        self.http
            .signal_send_with_transport_observation(envelope)
            .await
            .map_err(anyhow::Error::from)
    }
}
