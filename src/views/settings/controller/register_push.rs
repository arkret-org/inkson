use super::*;

impl SettingsController {
    /// Register this device with the push gateway through chime.
    pub(in super::super) fn register_push(
        self,
        base: String,
        dev: String,
        push_account_id: arkret_sdk::AccountId,
        persisted_grant: Option<crate::state::PersistedSessionGrant>,
    ) {
        let registration = self.state_store.read(|store| store.push_registration());
        self.run_push_write(
            base,
            dev,
            persisted_grant,
            registration,
            Some(push_account_id),
        );
    }

    /// Unregister this device from the push gateway.
    pub(in super::super) fn unregister_push(
        self,
        base: String,
        dev: String,
        persisted_grant: Option<crate::state::PersistedSessionGrant>,
        registration: Option<chime::PushRegistrationState>,
    ) {
        self.run_push_write(base, dev, persisted_grant, registration, None);
    }

    fn run_push_write(
        self,
        base: String,
        dev: String,
        grant: Option<crate::state::PersistedSessionGrant>,
        previous: Option<chime::PushRegistrationState>,
        register: Option<arkret_sdk::AccountId>,
    ) {
        use crate::push::registration::*;
        let Self {
            context,
            owner,
            state_store,
            settings_session,
            push_state,
            ..
        } = self;
        let started = settings_session.capture();
        let expected_grant = grant.as_ref().map(|g| g.grant_ref.clone());
        let registering = register.is_some();
        context.spawn_session_write(async move {
            let current = || {
                settings_session.is_current(&started)
                    && state_store
                        .read(|store| store.session_grant().map(|g| g.grant_ref) == expected_grant)
            };
            if !current() {
                return;
            }
            let result: anyhow::Result<Option<chime::PushRegistrationState>> = async {
                let holder = state_store.write(|store| {
                    crate::identity::account_auth::grant_dpop::load_or_recover_device_key(store)
                })?;
                let evidence = state_store.read(|store| store.recovery_material_evidence());
                let persist =
                    async |next: Option<chime::PushRegistrationState>| -> anyhow::Result<()> {
                        anyhow::ensure!(current(), "push session changed");
                        state_store
                            .write(|store| {
                                store.replace_push_registration(&previous, next.clone())
                            })?
                            .wait()
                            .await?;
                        anyhow::ensure!(
                            current()
                                && state_store.read(|store| store.push_registration()) == next,
                            "push registration was replaced"
                        );
                        Ok(())
                    };
                if let Some(account_id) = register {
                    let outcome = register_via_chime(
                        RegisterContext {
                            station_url: base,
                            floria_gateway_url: crate::push::floria_gateway_url(),
                            device_id: dev,
                            account_id: Some(account_id),
                        },
                        grant,
                        holder,
                        evidence,
                    )
                    .await?;
                    let registered = Some(outcome.state.clone());
                    persist(registered.clone()).await?;
                    outcome.acknowledge_persisted().await?;
                    Ok(registered)
                } else {
                    let outcome = unregister_via_chime(
                        UnregisterContext {
                            station_url: base,
                            device_id: dev,
                        },
                        grant,
                        holder,
                        previous.clone(),
                        evidence,
                    )
                    .await?;
                    persist(None).await?;
                    outcome.acknowledge_persisted().await?;
                    Ok(None)
                }
            }
            .await;
            if !current() {
                return;
            }
            let latest = state_store.read(|store| store.push_registration());
            match result {
                Ok(committed) => {
                    if latest != committed {
                        return;
                    }
                    let label = committed.as_ref().map_or_else(
                        || crate::i18n::tr("settings.push.not_registered"),
                        |state| crate::push::push_status_label(Some(state)),
                    );
                    push_state.revise(|value| *value = label.clone());
                    if owner.upgrade().is_none() {
                        return;
                    }
                    if registering {
                        crate::components::feedback::toast_success(
                            "feedback.push_registered",
                            vec![("label", label)],
                        );
                    } else {
                        crate::components::feedback::toast_success(
                            "feedback.push_unregistered",
                            vec![],
                        );
                    }
                }
                Err(error) => {
                    if latest != previous || owner.upgrade().is_none() {
                        tracing::warn!("push write could not be confirmed");
                        return;
                    }
                    let key = if registering {
                        "feedback.push_register_failed"
                    } else {
                        "feedback.push_unregister_failed"
                    };
                    push_state.revise(|value| *value = crate::i18n::tr(key));
                    crate::components::feedback::toast_error(key, vec![], Some(error.to_string()));
                }
            }
        });
    }
}
