use super::*;

impl InksonSignalSink {
    pub(super) async fn call_exists_at_verified_cut(
        &self,
        signal: &AdmittedSignal,
    ) -> garth::Result<bool> {
        #[cfg(feature = "spec-conformance")]
        let started = std::time::Instant::now();
        let arkret_sdk::SignalPlaintext::CallSignal(call) = &signal.payload else {
            return Ok(false);
        };
        if let arkret_sdk::ScopeRef::Realm {
            realm_id: sidecar_id,
        } = signal.scope_ref().authority_scope()
            && self
                .state_store
                .read(|store| store.verified_sidecar_inputs(sidecar_id.as_str()).is_ok())
        {
            return Ok(self.state_store.read(|store|store.call_product_view(sidecar_id.as_str()).is_some_and(|view|{
                view.entries.iter().any(|arkret_wire::CurrentState::Value{selector,value,..}|{
                    matches!(selector,arkret_wire::CurrentSelector::CallState{call_id} if call_id==&call.call_id) &&
                    serde_json::from_value::<arkret_sdk::CallStateCurrentValue>(value.clone()).is_ok_and(|state|matches!(state.to,arkret_sdk::CallLifecycleState::Ringing|arkret_sdk::CallLifecycleState::Connecting|arkret_sdk::CallLifecycleState::Active))
                })
            })));
        }
        let (authority, reset, location) = self.state_store.read(|store| {
            (
                store.active_authority(),
                store.current_reset_required(),
                store.current_index_location(),
            )
        });
        let Some(authority) = authority else {
            #[cfg(feature = "spec-conformance")]
            eprintln!("[call-product-cut] active_authority=false");
            return Ok(false);
        };
        if reset {
            #[cfg(feature = "spec-conformance")]
            eprintln!("[call-product-cut] current_reset_required=true");
            return Ok(false);
        }
        let mut generation = 0;
        let index = crate::state::CurrentIndex::open_committed(&authority, location, || {
            generation = self.state_store.read(|store| store.current_generation());
            Ok(generation)
        })
        .await
        .map_err(|error| garth::Error::Protocol(format!("Call current is unavailable: {error}")))?;
        let current = index
            .read_call_state_ready(signal.scope_ref().authority_scope(), &call.call_id)
            .await
            .map_err(|error| {
                garth::Error::Protocol(format!("Call current is not ready: {error}"))
            })?;
        #[cfg(feature = "spec-conformance")]
        eprintln!(
            "[call-product-cut] call_current_millis={} signal_live={}",
            started.elapsed().as_millis(),
            signal.expires_at > crate::clock::now_utc()
        );
        // A store await cannot carry the previous account's permission across
        // an account switch, current reset or a newly installed generation.
        let same_attempt = self
            .state_store
            .read(|store| call_current_attempt_matches(store, &authority, generation));
        let ready = current.as_ref().is_some_and(|state| {
            !matches!(
                state.to,
                arkret_sdk::CallLifecycleState::Ended
                    | arkret_sdk::CallLifecycleState::Failed
                    | arkret_sdk::CallLifecycleState::Cancelled
                    | arkret_sdk::CallLifecycleState::Missed
            )
        }) && same_attempt;
        #[cfg(feature = "spec-conformance")]
        if !ready {
            eprintln!(
                "[call-product-cut] call_current_present={} same_attempt={same_attempt}",
                current.is_some()
            );
        }
        Ok(ready)
    }

    /// The product boundary runs only after the accepted Call current gate.
    pub(super) async fn dispatch_call_product(&self, signal: &AdmittedSignal) -> garth::Result<()> {
        if signal.call_invitation.is_some()
            && !matches!(&signal.payload, arkret_sdk::SignalPlaintext::CallSignal(call)
                if matches!(&call.signal, arkret_sdk::CallSignalData::Invite(_)))
        {
            return Ok(());
        }
        if matches!(&signal.payload, arkret_sdk::SignalPlaintext::CallSignal(call)
            if matches!(&call.signal, arkret_sdk::CallSignalData::Invite(_)))
        {
            let consent = self.call_consent_at_ring(signal).await;
            #[cfg(feature = "spec-conformance")]
            if !matches!(&consent, Ok(true)) {
                eprintln!("[call-product-cut] holder_consent={consent:?}");
            }
            if !consent.unwrap_or(false) {
                return Ok(());
            }
        }
        if matches!(&signal.payload, arkret_sdk::SignalPlaintext::CallSignal(call)
            if matches!(&call.signal, arkret_sdk::CallSignalData::Invite(_)))
            && self.state_store.read(|store| {
                crate::account_data::blocks_call_invite(
                    &store.client_blocklist(),
                    signal.actor_id(),
                )
            })
        {
            return Ok(());
        }
        self.products
            .call_signal(signal, decrypted_body_value(signal)?)
            .await;
        Ok(())
    }

    pub(super) async fn call_consent_at_ring(
        &self,
        signal: &AdmittedSignal,
    ) -> anyhow::Result<bool> {
        let Some(account) = &self.call_account else {
            return Ok(false);
        };
        let Some(delivery) = &signal.call_invitation else {
            return Ok(false);
        };
        let arkret_sdk::SignalPlaintext::CallSignal(call) = &signal.payload else {
            return Ok(false);
        };
        let arkret_sdk::CallSignalData::Invite(invite) = &call.signal else {
            return Ok(false);
        };
        if delivery.invitation.holder_account_id != account.authority
            || delivery.invitation.call_id != call.call_id
            || delivery.invitation.scope_ref != *signal.scope_ref()
            || delivery.invitation.inviter_actor_id != *signal.actor_id()
            || delivery.invitation.media
                != (arkret_sdk::CallInvitationMedia {
                    audio: invite.media.audio,
                    video: invite.media.video,
                    screen: invite.media.screen.unwrap_or(false),
                })
            || delivery.invitation.expires_at <= crate::clock::now_utc()
            || signal.expires_at <= crate::clock::now_utc()
        {
            #[cfg(feature = "spec-conformance")]
            eprintln!(
                "[call-product-cut] holder_matches={} call_matches={} scope_matches={} inviter_matches={} media_matches={} invitation_live={} signal_live={}",
                delivery.invitation.holder_account_id == account.authority,
                delivery.invitation.call_id == call.call_id,
                delivery.invitation.scope_ref == *signal.scope_ref(),
                delivery.invitation.inviter_actor_id == *signal.actor_id(),
                delivery.invitation.media
                    == (arkret_sdk::CallInvitationMedia {
                        audio: invite.media.audio,
                        video: invite.media.video,
                        screen: invite.media.screen.unwrap_or(false)
                    }),
                delivery.invitation.expires_at > crate::clock::now_utc(),
                signal.expires_at > crate::clock::now_utc(),
            );
            return Ok(false);
        }
        let session_epoch = crate::identity::device_directory::session_cache_epoch();
        let guard = || -> anyhow::Result<()> {
            anyhow::ensure!(
                self.state_store.read(|s| s.active_authority()) == Some(account.authority.clone())
                    && !self.state_store.read(|s| s.current_reset_required())
                    && crate::identity::device_directory::session_cache_epoch() == session_epoch,
                "ring attempt changed its account/device/current session"
            );
            Ok(())
        };
        guard()?;
        let http = match &self.call_http {
            Some(http) => http.clone(),
            None => {
                crate::identity::session_refresh::provide_authenticated_sdk_client(
                    account.server_url.as_str(),
                )
                .await?
            }
        };
        let client = crate::transport::own_station_results::client_for_http(&http).await?;
        let request = arkret_sdk::ConsentCurrentReadRequestBody {
            holder_account_id: account.authority.clone(),
            peer: arkret_sdk::ConsentPeer::Actor {
                actor_id: signal.actor_id().clone(),
            },
            audience_actor_id: arkret_sdk::ActorId::service(account.authority.station_id.clone()),
            nonce: crate::random::base64url_token(32, "Consent read nonce unavailable")?,
        };
        let authority = crate::transport::own_station_results::consent_current_authority(
            &http,
            &client,
            &account.authority,
            &account.principal_control_realm_id,
        )
        .await?;
        guard()?;
        let response = client
            .consent_current_self(&request, &account.principal_control_realm_id, &authority)
            .await?;
        guard()?;
        let permitted = install_call_consent_current(
            &self.state_store,
            account,
            &response,
            delivery.invitation.media.consent_scope(),
            session_epoch,
            &guard,
        )
        .await?;
        // A fresh holder read cannot rehabilitate product material issued by
        // a previous authority generation or outside its original window.
        if !permitted {
            #[cfg(feature = "spec-conformance")]
            eprintln!("[call-product-cut] private_current_permitted=false");
            return Ok(false);
        }
        Ok(delivery.invitation.expires_at > crate::clock::now_utc())
    }

    /// Drop presence/typing bodies whose effective TTL has passed.
    ///
    /// A typing indicator lives five seconds and a presence signal thirty, so
    /// without a clock edge the last body from a peer who stopped typing would
    /// stay in the projection until that peer sent something else.
    pub(super) fn expire_live_bodies(&self, now: arkret_canonical::Timestamp) {
        let Ok(mut live) = self.live.lock() else {
            return;
        };
        let blocklist = self.state_store.read(|store| store.client_blocklist());
        let before = live.bodies.len();
        live.bodies.retain(|_, body| {
            body.body.get("kind").and_then(Value::as_str) != Some("ak.typing")
                || body.typing.as_ref().is_some_and(|typing| {
                    typing.session_epoch == crate::identity::device_directory::session_cache_epoch()
                        && typing.recipient
                            == self.state_store.read(|store| store.active_authority())
                        && !self.typing_blocked(&typing.signal, now)
                })
        });
        let changed = live.expire(now) || live.bodies.len() != before;
        let bodies = changed.then(|| live.bodies());
        let retained_typing = live
            .bodies
            .values()
            .filter(|body| body.typing.is_some())
            .map(|body| body.body.clone())
            .collect::<Vec<_>>();
        drop(live);
        let cached = self
            .state_store
            .read(|store| store.load().presence_projection);
        // A restarted receiver has no in-memory keys for the prior projection.
        // Its admitted cached bodies still expire without a new network frame.
        let mut bodies = bodies.unwrap_or_else(|| cached.to_vec());
        bodies.retain(|body| {
            (body.get("kind").and_then(Value::as_str) != Some("ak.typing")
                || retained_typing.iter().any(|retained| retained == body))
                && !typing_body_blocked(body, &blocklist)
                && body
                    .get("expires_at")
                    .and_then(Value::as_str)
                    .and_then(|value| value.parse::<arkret_canonical::Timestamp>().ok())
                    .is_some_and(|expiry| expiry > now)
        });
        if bodies != *cached {
            self.state_store
                .write(|store| store.save_presence_projection(&bodies));
        }
    }

    /// The exact scope's accepted `settings.read_receipt_policy` at the account's
    /// current committed generation.
    ///
    /// Only an accepted complete current cut can prove an undeclared policy.
    /// Legacy presentation snapshots never establish this privacy boundary.
    pub(super) async fn scope_read_receipt_policy(
        &self,
        signal: &AdmittedSignal,
    ) -> Option<arkret_sdk::ReadReceiptPolicy> {
        let (authority, reset, location) = self.state_store.read(|store| {
            (
                store.active_authority(),
                store.current_reset_required(),
                store.current_index_location(),
            )
        });
        let authority = authority?;
        if reset {
            return None;
        }
        let epoch = crate::identity::device_directory::session_cache_epoch();
        let mut generation = 0;
        let index = crate::state::CurrentIndex::open_committed(&authority, location, || {
            generation = self.state_store.read(|store| store.current_generation());
            Ok(generation)
        })
        .await
        .ok()?;
        let holder = arkret_sdk::ActorId::account(authority.clone());
        index
            .read_parent_membership_revision_at_complete_cut(
                signal.scope_ref().realm_id()?,
                &holder,
            )
            .await
            .ok()??;

        let policy = match index
            .read_read_receipt_policy_ready(signal.scope_ref())
            .await
        {
            Ok(policy) => policy,
            Err(error) => {
                tracing::debug!(%error, "receipt policy current is unavailable; receipt discarded");
                return None;
            }
        };
        let same_attempt = self
            .state_store
            .read(|store| call_current_attempt_matches(store, &authority, generation))
            && epoch == crate::identity::device_directory::session_cache_epoch();
        same_attempt.then_some(policy)
    }

    pub(super) fn apply_live_body(&self, signal: &AdmittedSignal) -> garth::Result<bool> {
        if let arkret_sdk::SignalPlaintext::Typing(typing) = &signal.payload
            && !self.typing_product_allowed(signal, &typing.target_ref, crate::clock::now_utc())
        {
            return Ok(false);
        }
        let body = live_body_value(signal)?;
        let now = crate::clock::now_utc();
        let Ok(mut live) = self.live.lock() else {
            return Ok(false);
        };
        if !live.apply_admitted(signal, body, now)? {
            return Ok(false);
        }
        if signal.kind() == arkret_sdk::SignalPlaintextKind::Typing {
            let key = live_signal_projection_key(signal)?;
            if let Some(body) = live.bodies.get_mut(&key) {
                body.typing = Some(TypingAdmission {
                    signal: signal.clone(),
                    recipient: self.state_store.read(|store| store.active_authority()),
                    session_epoch: crate::identity::device_directory::session_cache_epoch(),
                });
            }
        }
        let bodies = live.bodies();
        drop(live);
        self.state_store
            .write(|store| store.save_presence_projection(&bodies));
        Ok(true)
    }
}
