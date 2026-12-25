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
        let _context = self.context.clone();
        let page_owner = self.owner.clone();

        let SettingsController {
            push_state,
            state_store,
            ..
        } = self;
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    let holder = state_store
                        .write(|store| {
                            crate::identity::account_auth::grant_dpop::load_or_recover_device_key(
                                store,
                            )
                        })
                        .ok()
                        .flatten();
                    let context = crate::push::registration::RegisterContext {
                        station_url: base,
                        floria_gateway_url: crate::push::floria_gateway_url(),
                        device_id: dev,
                        account_id: Some(push_account_id),
                    };
                    let expected_grant = persisted_grant
                        .as_ref()
                        .map(|grant| grant.grant_ref.clone());
                    match crate::push::registration::register_via_chime(
                        context,
                        persisted_grant,
                        holder,
                        state_store.read(|store| store.recovery_material_evidence()),
                    )
                    .await
                    {
                        Ok(outcome) => {
                            if state_store.read(|store| {
                                store.session_grant().map(|grant| grant.grant_ref.clone())
                            }) != expected_grant
                            {
                                return;
                            }
                            let label = outcome.response.push_registration_handle.to_string();
                            let saved = state_store.write(|store| {
                                store.save_push_registration(outcome.state.clone());
                                store.begin_durable_flush()
                            });
                            let persisted = async {
                                saved?.wait().await?;
                                outcome.acknowledge_persisted().await
                            }
                            .await;
                            if let Err(error) = persisted {
                                push_state.revise(|value| {
                                    *value =
                                        format!("push registration persistence failed: {error}")
                                });
                                return;
                            }
                            push_state.revise(|value| {
                                *value = label.clone();
                            });
                            crate::components::feedback::toast_success(
                                "feedback.push_registered",
                                vec![("label", label)],
                            );
                        }
                        Err(err) => {
                            let message = format!("push register failed: {err}");
                            push_state.revise(|value| {
                                *value = message.clone();
                            });
                            crate::components::feedback::toast_error(
                                "feedback.push_register_failed",
                                vec![],
                                Some(message),
                            );
                        }
                    }
                });
            }
        };
    }

    /// Unregister this device from the push gateway.
    pub(in super::super) fn unregister_push(
        self,
        base: String,
        dev: String,
        persisted_grant: Option<crate::state::PersistedSessionGrant>,
        registration: Option<chime::PushRegistrationState>,
    ) {
        let _context = self.context.clone();
        let page_owner = self.owner.clone();

        let SettingsController {
            push_state,
            state_store,
            ..
        } = self;
        {
            let current_owner = page_owner.clone();
            if let Some(scope) = current_owner.upgrade() {
                super::super::widgets::spawn(&scope, async move {
                    let holder = state_store
                        .write(|store| {
                            crate::identity::account_auth::grant_dpop::load_or_recover_device_key(
                                store,
                            )
                        })
                        .ok()
                        .flatten();
                    let context = crate::push::registration::UnregisterContext {
                        station_url: base,
                        device_id: dev,
                    };
                    match crate::push::registration::unregister_via_chime(
                        context,
                        persisted_grant,
                        holder,
                        registration.clone(),
                        state_store.read(|store| store.recovery_material_evidence()),
                    )
                    .await
                    {
                        Ok(_) => {
                            state_store.write(|store| {
                                if store.push_registration() == registration {
                                    store.clear_push_registration();
                                }
                            });
                            push_state.revise(|value| {
                                *value = crate::i18n::tr("settings.push.not_registered")
                            });
                            crate::components::feedback::toast_success(
                                "feedback.push_unregistered",
                                vec![],
                            );
                        }
                        Err(err) => {
                            let message = format!("push unregister failed: {err}");
                            push_state.revise(|value| {
                                *value = message.clone();
                            });
                            crate::components::feedback::toast_error(
                                "feedback.push_unregister_failed",
                                vec![],
                                Some(message),
                            );
                        }
                    }
                });
            }
        };
    }
}
