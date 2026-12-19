//! The sign-in panel's two writes, out of the `rsx!` and named.
//!
//! Opening server sign-in is a two-hundred-line command that reaches the
//! secure key store, the OIDC authorization endpoint and the durable state
//! store. It used to live inside the closure the button calls, so nothing
//! about it was reachable without mounting `LoginPanel`.

use super::*;

/// UI outcomes remain owned by the page that started authentication.
#[derive(Clone)]
pub(super) struct LoginController {
    pub(super) state: LoginState,
    pub(super) owner: glory::ui::WeakScope,
}

impl LoginController {
    /// Open server sign-in for `principal`.
    ///
    /// The click already resolved which account is returning and set the
    /// in-progress status; everything from here is network and durable state.
    pub(super) fn launch_sign_in(
        self,
        principal: String,
        ui_locale: String,
        returning_principal: Option<arkret_sdk::Did>,
        persisted_account: Option<crate::config::ActiveAccountContext>,
        context: Rc<InksonContext>,
    ) {
        let reset_state_store = context.state_store.clone();
        let state = self.state;
        let is_busy = state.busy;
        let auth_status = state.status;
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        if let Err(error) = owner.spawn(async move {
            let description = match crate::station_connection::discover(&principal).await {
                Ok(description) => description,
                Err(error) => {
                    if let Some(change) = error.downcast_ref::<crate::station_connection::ConnectionTrustChange>() {
                        auth_status.revise(String::clear);
                        state.connection_change.revise(|value| *value = Some(change.clone()));
                    } else {
                        auth_status.revise(|value| *value = format_sign_in_discovery_error(&principal, &error));
                    }
                    is_busy.revise(|value| *value = false);
                    return;
                }
            };
            #[cfg(target_arch = "wasm32")]
            if let Err(error) =
                crate::secure_key_store::ensure_wasm_secure_key_store_ready("inkson").await
            {
                tracing::warn!(%error, "secure store unavailable before sign-in");
                is_busy.revise(|current| *current = false);
                auth_status.revise(|current| *current = format!(
                    "Could not open browser secure storage for sign-in: {error}. Close other Inkson tabs and try again."
                ));
                return;
            }
            let secure_store = crate::secure_key_store::default_secure_key_store("inkson");
            let returning_device = if let Some(expected) = persisted_account.as_ref() {
                match returning_device_id(secure_store.as_ref(), expected) {
                    Ok(device) => device,
                    Err(error) => {
                        is_busy.revise(|current| *current = false);
                        auth_status.revise(|current| *current = error);
                        return;
                    }
                }
            } else {
                None
            };
            let (retained_state, current_checkpoint) = reset_state_store.read(|store| {
                (
                    store.retained_account_state(),
                    store.pending_principal_registration(),
                )
            });
            let retained_state = match retained_state {
                Ok(state) => state,
                Err(error) => {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = format!("Could not read the retained account: {error}"));
                    return;
                }
            };
            let retained = match prepare_retained_account_sign_in(
                secure_store.as_ref(),
                retained_state,
                current_checkpoint.as_ref(),
            )
            .await
            {
                Ok(retained) => retained,
                Err(error) => {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = error);
                    return;
                }
            };
            if let Some(retained) = retained.as_ref()
                && let Some((handoff, checkpoint, record)) = retained.onboarding.as_ref()
            {
                let result = reset_state_store.write(|store| {
                    let pending =
                        crate::secure_key_store::PendingLocalStore::new(retained.device_id.clone());
                    store
                        .set_pending_account_handoff(Some(handoff.clone()))
                        .and_then(|()| {
                            store.set_pending_principal_registration(Some(checkpoint.clone()))
                        })
                        .and_then(|()| {
                            store
                                .set_pending_dpop_device_key_with_secure_store(
                                    Some(record.clone()),
                                    secure_store.as_ref(),
                                    &pending,
                                )
                                .map(|_| ())
                                .map_err(anyhow::Error::from)
                        })
                        .and_then(|()| store.begin_durable_flush())
                });
                let result = match result {
                    Ok(barrier) => barrier.wait().await,
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = format!("Could not restore the accepted setup: {error}"));
                    return;
                }
            }
            let (pending_handoff, pending_checkpoint) = reset_state_store.read(|store| {
                (
                    store.pending_account_handoff(),
                    store.pending_principal_registration(),
                )
            });
            let checkpoint_disposition = pending_checkpoint.as_ref().map(|checkpoint| {
                crate::identity::account_auth::registration_checkpoint_disposition(
                    checkpoint,
                    pending_handoff.as_ref(),
                    arkret_canonical::Timestamp::now(),
                )
            });
            if checkpoint_disposition
                == Some(garth::RegistrationCheckpointDisposition::DiscardStale)
                && let Some(checkpoint) = pending_checkpoint.as_ref()
            {
                if let Err(error) =
                    crate::identity::account_auth::clear_prepared_identity_creation_request_for_checkpoint(
                        checkpoint,
                    )
                {
                    tracing::warn!(%error, "clear stale identity-creation request artifact failed");
                }
                if let Err(error) = reset_state_store
                    .write(|store| store.set_pending_principal_registration(None))
                {
                    tracing::warn!(%error, "prune stale identity-creation checkpoint failed");
                }
            }
            record_registration_checkpoint_disposition(
                pending_handoff.as_ref(),
                checkpoint_disposition,
            );
            let pending_device = pending_handoff
                .as_ref()
                .map(|handoff| handoff.device_id.clone())
                .or_else(|| {
                    reset_state_store
                        .read(LocalStateStore::pending_login)
                        .map(|pending| pending.device_id.to_string())
                })
                .filter(|device| crate::config::is_valid_device_id(device));
            let resume_account_handoff = if let Some(pending_device) = pending_device.as_deref() {
                reset_state_store.write(|store| recover_pending_handoff_for_sign_in(
                    store,
                    secure_store.as_ref(),
                    pending_device,
                ))
            } else {
                false
            };
            let pending_pairing_candidate = if resume_account_handoff {
                match pending_handoff
                    .as_ref()
                    .map(|handoff| pending_pairing_for_handoff(secure_store.as_ref(), handoff))
                {
                    Some(Ok(candidate)) => candidate,
                    Some(Err(error)) => {
                        is_busy.revise(|current| *current = false);
                        auth_status.revise(|current| *current = error);
                        return;
                    }
                    None => None,
                }
            } else {
                None
            };
            #[allow(clippy::expect_used)]
            let device = if resume_account_handoff {
                pending_device.expect("resumable handoff has a device id")
            } else {
                crate::config::new_device_id()
            };
            let pending_device_id = match arkret_sdk::DeviceId::new(device.clone()) {
                Ok(device_id) => device_id,
                Err(error) => {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = format!("The generated device id is invalid: {error}"));
                    return;
                }
            };
            // Only a checkpoint this exact transaction can still finish owns
            // the authentication. A stale, terminal, fenced-out or foreign
            // draft never suppresses the returning candidate: the old
            // account/device is carried as a candidate and compared against
            // the Bound handoff returned by the Account Authority.
            #[allow(clippy::expect_used)]
            let (expected_principal, expected_device) = if checkpoint_disposition
                == Some(garth::RegistrationCheckpointDisposition::ContinuesIdentityCreation)
            {
                (None, None)
            } else if let Some(pairing) = pending_pairing_candidate {
                (Some(pairing.principal_did), Some(pairing.device_id))
            } else {
                let returning = returning_principal
                    .zip(returning_device)
                    .map(|(principal, device)| {
                        (
                            principal,
                            arkret_sdk::DeviceId::new(device)
                                .expect("secure-store device id was validated when loaded"),
                        )
                    })
                    .or_else(|| {
                        retained.as_ref().map(|retained| {
                            (retained.principal_did.clone(), retained.device_id.clone())
                        })
                    });
                match returning {
                    Some((principal, device)) => (Some(principal), Some(device)),
                    None => (None, None),
                }
            };
            #[cfg(all(windows, feature = "spec-conformance", feature = "desktop"))]
            let (expected_principal,expected_device) = match crate::conformance::workspace_login::DEVICE.get() {
                Some(device) => (Some(device.principal.clone()),Some(device.device.clone())),
                None => (expected_principal,expected_device),
            };
            let pending_store =
                crate::secure_key_store::PendingLocalStore::new(pending_device_id.clone());
            if !resume_account_handoff {
                if let Err(error) =
                    crate::identity::device_pairing::clear_pending_device_pairing_verification(
                        &pending_store,
                        secure_store.as_ref(),
                    )
                {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = format!(
                        "Could not clear the previous pending device pairing: {error}"
                    ));
                    return;
                }
                if let Err(error) = pending_store.delete(secure_store.as_ref()) {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = format!("Could not rotate the pending sign-in key: {error}"));
                    return;
                }
            }
            if let Err(error) = pending_store
                .save_device_id_durable(secure_store.as_ref())
                .await
            {
                is_busy.revise(|current| *current = false);
                auth_status.revise(|current| *current = format!(
                    "Could not durably prepare the pending sign-in device: {error}"
                ));
                return;
            }
            let prepared_authorization = match prepare_oidc_authorization(
                &principal,
                &description,
                device.trim(),
                OidcEntryPoint::SignIn,
                expected_principal.as_ref(),
                expected_device.as_ref(),
                &ui_locale,
            )
            .await
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = error);
                    return;
                }
            };

            // Authentication already owns this route. Changing local scope
            // is not a terminal rejection of the previous account session.
            if resume_account_handoff {
                // An unfinished identity-creation lease is fenced to this DPoP
                // holder. Rotating the key here makes the same browser look like
                // another device and leaves it stuck behind its own lease until
                // expiry. Re-authentication for this one resumable flow is a
                // soft continuation, so retain the holder key.
                crate::secure_key_store::set_active_device_seed_scope(None);
                let resumed = reset_state_store
                    .write(|store| store.resume_pending_login(&pending_device_id));
                debug_assert!(resumed, "validated handoff resume must remain valid");
            } else {
                // Pre-DID: keep all bootstrap material in the transaction's
                // `pending.<device_id>` namespace until accepted-context
                // promotion re-homes it under the resolved principal.
                reset_state_store
                    .write(|store| store.begin_pending_login(&pending_device_id, None));
                if let Err(error) = crate::secure_key_store::reset_device_seed_scope_for_signin(
                    secure_store.as_ref(),
                    &pending_device_id,
                ) {
                    tracing::warn!(%error, "reset device seed scope for sign-in failed");
                }
                reset_state_store.write(|store| store.set_dpop_device_key(None));
            }
            pending_store.activate();
            #[cfg(not(target_arch = "wasm32"))]
            match prepared_authorization.native_sign_in(&reset_state_store).await {
                Ok(url) => complete_callback(context, state, Some(url)).await,
                Err(error) => {
                    is_busy.revise(|current| *current = false);
                    auth_status.revise(|current| *current = error);
                }
            }
            #[cfg(target_arch = "wasm32")]
            if let Err(error) = prepared_authorization.launch(&reset_state_store) {
                is_busy.revise(|current| *current = false);
                auth_status.revise(|current| *current = error);
            }
        }) {
            owner.report_error(error);
        }
    }

    /// Refresh the current session credential on demand.
    pub(super) fn refresh_session(
        self,
        session: crate::runtime::session::SessionCoordinator,
        token: glory::Cage<String>,
        on_login: std::rc::Rc<dyn Fn()>,
    ) {
        let is_busy = self.state.busy;
        let auth_status = self.state.status;
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        if let Err(error) = owner.spawn(async move {
            match session.refresh().await {
                crate::runtime::session::CurrentSessionRefresh::Credential(session_credential) => {
                    token.revise(|current| *current = session_credential);
                    auth_status.revise(|current| *current = "Session restored".to_owned());
                    on_login();
                }
                crate::runtime::session::CurrentSessionRefresh::SignInRequired { reason } => {
                    auth_status.revise(|current| *current = format!("Sign in required: {reason}"));
                }
                crate::runtime::session::CurrentSessionRefresh::LoginRequired { reason } => {
                    auth_status.revise(|current| {
                        *current = format!("Session could not be restored: {reason}")
                    });
                }
                crate::runtime::session::CurrentSessionRefresh::RetryLater { reason } => {
                    auth_status
                        .revise(|current| *current = format!("Session refresh pending: {reason}"));
                }
            }
            is_busy.revise(|current| *current = false);
        }) {
            owner.report_error(error);
        }
    }
}
