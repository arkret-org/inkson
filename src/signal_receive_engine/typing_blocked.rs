use super::*;

impl InksonSignalSink {
    pub(super) fn typing_blocked(&self, signal: &AdmittedSignal, now: Timestamp) -> bool {
        self.state_store.read(|store| {
            let Some(realm_id) = signal.scope_ref().realm_id() else {
                return crate::account_data::hides_typing(
                    &store.client_blocklist(),
                    signal,
                    &[],
                    now,
                );
            };
            let row = garth::mls::membership::validated_realm_roster_entries(
                store.realm_tree_projection(realm_id.as_str()).as_ref(),
            )
            .into_iter()
            .find(|row| row.actor_id == *signal.actor_id());
            let handles = row
                .map(|row| {
                    let Some(account) = row.subject_account_id.as_ref() else {
                        return Vec::new();
                    };
                    let policies =
                        crate::identity::member_identity_store::realm_handle_issuer_policies(
                            store,
                            realm_id.as_str(),
                        );
                    row.handle_claims
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|claim| {
                            arkret_sdk::identity::select_primary_handle(
                                &arkret_sdk::identity::PrimaryHandleSelectInput {
                                    account_id: account,
                                    context: Some(realm_id.as_str()),
                                    claim_set_snapshot: std::slice::from_ref(claim),
                                    handle_issuer_policies: &policies,
                                    holder_primary_handle_at_as_of: None,
                                    resolution_as_of: now,
                                },
                            )
                            .map(|verified| verified.claim.handle)
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            crate::account_data::hides_typing(&store.client_blocklist(), signal, &handles, now)
        })
    }

    pub(super) fn typing_product_allowed(
        &self,
        signal: &AdmittedSignal,
        target: &SignalTargetRef,
        now: Timestamp,
    ) -> bool {
        let Some(recipient) = self.state_store.read(|store| store.active_authority()) else {
            return false;
        };
        signal.expires_at > now
            && !self.typing_blocked(signal, now)
            && signal.product_authority.as_deref().is_some_and(|material| {
                let (
                    SignalProductAuthority::Realm(material),
                    SignalTargetRef::Strand { strand_id: strand },
                ) = (material, target)
                else {
                    return self.private_product_allowed(signal, now);
                };
                arkret_policy::signal_authorization::typing_visible(
                    material,
                    &arkret_sdk::ActorId::account(recipient.clone()),
                    signal.scope_ref(),
                    strand,
                    arkret_policy::signal_authorization::SignalPolicyTimes {
                        sent_at: signal.sent_at,
                        now,
                    },
                ) && arkret_policy::signal_authorization::typing_allowed(
                    material,
                    signal.actor_id(),
                    signal.scope_ref(),
                    strand,
                    arkret_policy::signal_authorization::SignalPolicyTimes {
                        sent_at: signal.sent_at,
                        now,
                    },
                )
            })
    }

    pub(super) fn private_product_allowed(&self, signal: &AdmittedSignal, now: Timestamp) -> bool {
        let (
            Some(SignalProductAuthority::Sidecar(material)),
            Some(SignalTargetRef::SidecarContext { source_context_ref }),
            Some(id),
        ) = (
            signal.product_authority.as_deref(),
            product_target(signal),
            signal.scope_ref().realm_id(),
        )
        else {
            return false;
        };
        if signal.expires_at <= now || material.authority_commit_id != signal.authority_commit_id {
            return false;
        }
        let permitted = match &signal.payload {
            arkret_sdk::SignalPlaintext::Typing(_) => {
                arkret_policy::signal_authorization::sidecar_typing_allowed(
                    material,
                    signal.scope_ref(),
                    source_context_ref,
                    now,
                )
            }
            arkret_sdk::SignalPlaintext::MessageStream(_) => preview_authorized(signal, now),
            _ => false,
        };
        permitted && self.state_store.read(|store| {
            if store.current_reset_required() || crate::account_data::is_blocked(&store.client_blocklist(),&signal.actor_id().to_string()) {return false}
            if store.live_sidecar_position(id.as_str()).is_none() {return false}
            let Ok((snapshot,history)) = store.verified_sidecar_inputs(id.as_str()) else {return false};
            if !snapshot.visible_stream_heads.contains(&material.current_scope_head) ||
               !snapshot.current_state_entries.iter().any(|row| matches!(row,arkret_sdk::CurrentState::Value {
                   selector:arkret_sdk::CurrentSelector::SidecarContext {realm_id: sidecar_id,source_context_ref:context},
                   ..} if sidecar_id == id && context==source_context_ref)) {
                return false;
            }
            let Some(creation) = history.get(id.as_str()).and_then(|rows|rows.first()) else { return false };
            let Some(owner) = creation.event.actor_id.as_account_id() else { return false };
            if !creation.event.is_sidecar_genesis() || store.active_authority().as_ref()!=Some(owner) { return false; }
            match (&material.current_sender, signal.sender_endpoint()) {
                (SidecarSignalSender::Owner {..},arkret_sdk::SignalSequenceEndpoint::AccountDevice {..}) =>
                    signal.actor_id() == &creation.event.actor_id,
                (SidecarSignalSender::Agent {..},arkret_sdk::SignalSequenceEndpoint::AgentKey {..}) =>
                    signal.actor_id().as_account_id().is_some_and(|account| account != owner),
                _ => false,
            }
        })
    }

    /// Recheck retained authenticated Typing without waiting for a peer frame.
    /// IO never holds the projection lock; comparison prevents an older refresh
    /// from erasing a newer admitted sequence that arrived while it waited.
    pub(super) async fn refresh_typing(&self, now: Timestamp) {
        let retained = match self.live.lock() {
            Ok(live) => live
                .bodies
                .iter()
                .filter_map(|(key, body)| body.typing.clone().map(|typing| (key.clone(), typing)))
                .collect::<Vec<_>>(),
            Err(_) => return,
        };
        let mut rejected = Vec::new();
        for (key, typing) in retained {
            if typing.session_epoch != crate::identity::device_directory::session_cache_epoch()
                || typing.recipient != self.state_store.read(|store| store.active_authority())
                || typing.signal.expires_at <= now
                || !self
                    .strand_target_at_verified_cut(&typing.signal)
                    .await
                    .unwrap_or(false)
            {
                rejected.push((key, typing.signal));
            }
        }
        let Ok(mut live) = self.live.lock() else {
            return;
        };
        for (key, signal) in rejected {
            if live
                .bodies
                .get(&key)
                .and_then(|body| body.typing.as_ref())
                .is_some_and(|typing| typing.signal == signal)
            {
                live.bodies.remove(&key);
            }
        }
        let bodies = live.bodies();
        drop(live);
        let cached = self
            .state_store
            .read(|store| store.load().presence_projection);
        let mut next = cached.clone();
        next.retain(|body| {
            body.get("kind").and_then(Value::as_str) != Some("ak.typing") || bodies.contains(body)
        });
        if next != cached {
            self.state_store
                .write(|store| store.save_presence_projection(&next));
        }
    }

    pub(super) async fn refresh_message_streams(&self, now: Timestamp) {
        let mut eligible = Vec::new();
        for signal in self.products.retained_message_streams() {
            let arkret_sdk::SignalPlaintext::MessageStream(_) = &signal.payload else {
                continue;
            };
            if signal.expires_at > now
                && self
                    .strand_target_at_verified_cut(&signal)
                    .await
                    .unwrap_or(false)
                && preview_authorized(&signal, now)
            {
                eligible.push(signal);
            }
        }
        self.products.retain_message_streams(&eligible);
    }

    pub(super) async fn strand_target_at_verified_cut(
        &self,
        signal: &AdmittedSignal,
    ) -> garth::Result<bool> {
        if product_target(signal).is_some()
            && (matches!(
                signal.product_authority.as_deref(),
                Some(SignalProductAuthority::Sidecar(_))
            ) || matches!(
                product_target(signal),
                Some(SignalTargetRef::SidecarContext { .. })
            ))
        {
            return Ok(self.private_product_allowed(signal, crate::clock::now_utc()));
        }
        let Some(strand) = plaintext_strand_target(signal)? else {
            return Ok(true);
        };
        let (authority, reset, location) = self.state_store.read(|store| {
            (
                store.active_authority(),
                store.current_reset_required(),
                store.current_index_location(),
            )
        });
        let Some(authority) = authority else {
            return Ok(false);
        };
        if reset {
            return Ok(false);
        }
        let epoch = crate::identity::device_directory::session_cache_epoch();
        let mut generation = 0;
        let index = crate::state::CurrentIndex::open_committed(&authority, location, || {
            generation = self.state_store.read(|store| store.current_generation());
            Ok(generation)
        })
        .await
        .map_err(|_| garth::Error::Protocol("Signal Strand current is unavailable".to_owned()))?;
        if matches!(
            signal.kind(),
            arkret_sdk::SignalPlaintextKind::MessageStream
                | arkret_sdk::SignalPlaintextKind::Typing
        ) {
            let Some(SignalProductAuthority::Realm(material)) = signal.product_authority.as_deref()
            else {
                return Ok(false);
            };
            if !index
                .signal_product_cut_current(material)
                .await
                .unwrap_or(false)
                || self.state_store.read(|store| {
                    crate::account_data::is_blocked(
                        &store.client_blocklist(),
                        &signal.actor_id().to_string(),
                    )
                })
            {
                return Ok(false);
            }
        }
        if let arkret_sdk::SignalPlaintext::Typing(typing) = &signal.payload
            && !self.typing_product_allowed(signal, &typing.target_ref, crate::clock::now_utc())
        {
            return Ok(false);
        }
        let current = if matches!(
            signal.kind(),
            arkret_sdk::SignalPlaintextKind::Typing
                | arkret_sdk::SignalPlaintextKind::MessageStream
        ) {
            index
                .read_typing_strand_ready(
                    signal.scope_ref(),
                    &strand,
                    signal.actor_id(),
                    &arkret_sdk::ActorId::account(authority.clone()),
                )
                .await
        } else {
            index
                .read_strand_ready(signal.scope_ref().require_realm_id()?, &strand)
                .await
        }
        .map_err(|_| garth::Error::Protocol("Signal Strand current is not ready".to_owned()))?;
        let same_attempt = self
            .state_store
            .read(|store| call_current_attempt_matches(store, &authority, generation))
            && epoch == crate::identity::device_directory::session_cache_epoch();
        Ok(same_attempt
            && current
                .as_ref()
                .is_some_and(|current| strand_scope_matches(current, signal.scope_ref())))
    }

    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    pub(super) fn observe_typing(
        &self,
        signal: &AdmittedSignal,
        principal: Option<String>,
        epoch: u64,
        target_scope_matches: bool,
        live_applied: bool,
        target_scope_error: Option<String>,
    ) {
        let arkret_sdk::SignalPlaintext::Typing(typing) = &signal.payload else {
            return;
        };
        let Some(principal) = principal else {
            return;
        };
        let now = crate::clock::now_utc();
        let actor = serde_json::to_value(signal.actor_id()).ok();
        let target = serde_json::to_value(&typing.target_ref).ok();
        let visible_count = self.state_store.read(|store| {
            store
                .load()
                .presence_projection
                .iter()
                .filter(|body| {
                    body.get("target_ref") == target.as_ref()
                        && body.get("actor_id") == actor.as_ref()
                        && body.get("typing").and_then(Value::as_bool) == Some(true)
                        && body
                            .get("expires_at")
                            .and_then(Value::as_str)
                            .and_then(|value| value.parse::<arkret_canonical::Timestamp>().ok())
                            .is_some_and(|expiry| expiry > now)
                })
                .count()
        });
        record_signal_receiver_evidence(
            principal,
            epoch,
            serde_json::json!({
                "scope_ref": signal.scope_ref(), "target_ref": typing.target_ref,
                "sender_actor_id": signal.actor_id(), "sender_endpoint": signal.sender_endpoint(),
                "payload_sequence": signal.payload_sequence(), "typing": typing.typing,
                "observed_at": now, "expires_at": signal.expires_at,
                "product_authority_present": signal.product_authority.is_some(),
                "typing_product_allowed": self.typing_product_allowed(signal, &typing.target_ref, now),
                "admitted_and_decrypted": true, "target_scope_matches": target_scope_matches,
                "target_scope_error": target_scope_error,
                "live_applied": live_applied, "visible_count": visible_count
            }),
        );
    }

    pub(super) async fn call_ready_for_dispatch(
        &self,
        signal: &AdmittedSignal,
    ) -> garth::Result<bool> {
        if signal
            .scope_ref()
            .authority_scope()
            .validate_chat()
            .is_err()
        {
            return Ok(false);
        }
        let (arkret_sdk::SignalPlaintext::CallSignal(call), Some(account)) =
            (&signal.payload, &self.call_account)
        else {
            return Ok(false);
        };
        let scoped = match &call.signal {
            arkret_sdk::CallSignalData::Invite(_) | arkret_sdk::CallSignalData::Reject(_) => {
                signal.scope_ref().validate_chat().is_ok()
            }
            _ => {
                matches!(signal.scope_ref(),arkret_sdk::ScopeRef::Call{call_id,..} if call_id==&call.call_id)
            }
        };
        if !scoped {
            return Ok(false);
        }
        let valid_until = signal
            .call_invitation
            .as_ref()
            .map_or(signal.expires_at, |delivery| {
                signal.expires_at.min(delivery.invitation.expires_at)
            });
        let epoch = crate::identity::device_directory::session_cache_epoch();
        let current_session = || {
            crate::clock::now_utc() < valid_until
                && crate::identity::device_directory::session_cache_epoch() == epoch
                && self.state_store.read(|s| {
                    !s.current_reset_required()
                        && s.active_authority().as_ref() == Some(&account.authority)
                })
        };
        if !current_session() {
            return Ok(false);
        }
        if let Some(delivery) = &signal.call_invitation
            && (!matches!(&call.signal, arkret_sdk::CallSignalData::Invite(_))
                || delivery.invitation.holder_account_id != account.authority
                || delivery.invitation.call_id != call.call_id
                || delivery.invitation.scope_ref != *signal.scope_ref())
        {
            return Ok(false);
        }
        let local = self.call_exists_at_verified_cut(signal).await;
        if signal.call_invitation.is_none() && !matches!(local, Ok(true)) {
            return local;
        }
        if !current_session() {
            return Ok(false);
        }
        let http = match &self.call_http {
            Some(http) => http.clone(),
            None => crate::identity::session_refresh::provide_authenticated_sdk_client(
                account.server_url.as_str(),
            )
            .await
            .map_err(|e| garth::Error::Http(e.to_string()))?,
        };
        let own = crate::transport::own_station_results::client_for_http(&http).await?;
        if crate::transport::media::call_scope::require_call_origin(
            &own,
            signal.scope_ref().authority_scope(),
            &call.call_id,
            &account.authority,
        )
        .await
        .is_err()
            || !current_session()
        {
            return Ok(false);
        }

        if matches!(local, Ok(true)) {
            return Ok(current_session());
        }
        // A live invitation can arrive before the local Realm follower
        // installs Call current. Existence was verified above; repair only the
        // same authorized Realm, never a source project or private stream.
        if !current_session() {
            return Ok(false);
        }
        crate::realm_events_engine::refresh_joined_realm(
            &http,
            &account.authority,
            signal.scope_ref().require_realm_id()?,
            self.state_store.clone(),
        )
        .await?;
        let ready = self.call_exists_at_verified_cut(signal).await?;
        Ok(ready && current_session())
    }
}
