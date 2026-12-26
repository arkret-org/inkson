use super::*;

pub(super) fn save_contact_remark(
    context: Rc<InksonContext>,
    state_store: crate::presentation::SharedStateStore,
    busy: Cage<bool>,
    row_status: Cage<ContactFeedback>,
    base_url: String,
    api_token: String,
    principal_id: arkret_sdk::DidCoreId,
    edit: crate::account_data::ContactRemarkEdit,
    success_key: &'static str,
) {
    let Some(authority) = state_store.read(|store| store.active_authority()) else {
        return;
    };
    busy.revise(|value| {
        *value = true;
    });
    row_status.revise(|value| {
        *value = ContactFeedback::new("contacts.remark.saving");
    });
    {
        let generation = context.session_generation.get_untracked();
        let account = context.active_account.get_untracked();
        let task_owner = context.clone();
        let _ = task_owner.spawn(async move {
            let result = crate::views::settings::save_contact_remark_edit(
                base_url,
                api_token,
                authority.clone(),
                principal_id,
                edit,
            )
            .await;
            if state_store.read(|store| store.active_authority()).as_ref() != Some(&authority) {
                return;
            }
            if !context.session_matches(generation, &account) {
                return;
            }
            match result {
                Ok(remark) => {
                    let principal = remark.subject.principal_id.to_string();
                    state_store.write(|store| store.set_contact_remark(principal, remark));
                    let _ = row_status.try_revise(|value| {
                        *value = ContactFeedback::new(success_key);
                    });
                }
                Err(error) => {
                    let _ = row_status.try_revise(|value| {
                        *value =
                            ContactFeedback::new("contacts.action_failed").with_api_error(error);
                    });
                }
            }
            let _ = busy.try_revise(|value| {
                *value = false;
            });
        });
    };
}

pub(super) fn scope_label(scope: &ContactScope) -> String {
    let key = match scope {
        ContactScope::DirectMessage => "contacts.scope.direct_message",
        ContactScope::Invite => "contacts.scope.invite",
        ContactScope::VoiceCall => "contacts.scope.voice_call",
        ContactScope::VideoCall => "contacts.scope.video_call",
        ContactScope::Presence => "contacts.scope.presence",
    };
    tr(key)
}

pub(crate) fn run_contact_action(
    context: Rc<InksonContext>,
    base: String,
    api_token: String,
    action: ContactRowAction,
    pending_key: &'static str,
    busy: Cage<bool>,
    row_status: Cage<ContactFeedback>,
    on_changed: Rc<dyn Fn(())>,
    confirmation: Option<ContactAcceptConfirmation>,
) {
    busy.revise(|value| {
        *value = true;
    });
    row_status.revise(|value| {
        *value = ContactFeedback::new(pending_key);
    });
    let confirmation_base = base.clone();
    let confirmation_token = api_token.clone();
    {
        let stamp = ContactSessionStamp::capture(&context);
        let task_owner = context.clone();
        let _ = task_owner.spawn(async move {
            let result = match action {
                ContactRowAction::Respond {
                    requester,
                    request_event_ref,
                    verb,
                } => {
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    with_authed_sdk_client(&base, api_token, |http| async move {
                        request_stamp.require_current(&request_context)?;
                        match request_event_ref {
                            Some(request_event_ref) => {
                                crate::transport::account::respond_contact_with_request_id(
                                    &http,
                                    &requester,
                                    &request_event_ref,
                                    &verb,
                                )
                                .await
                            }
                            None => {
                                crate::transport::account::respond_contact(&http, &requester, &verb)
                                    .await
                            }
                        }
                    })
                    .await
                    .map(|_| ())
                }
                ContactRowAction::Tombstone { peer, block } => {
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    with_authed_sdk_client(&base, api_token, |http| async move {
                        request_stamp.require_current(&request_context)?;
                        crate::transport::account::tombstone_contact(&http, &peer, block).await
                    })
                    .await
                    .map(|_| ())
                }
                ContactRowAction::ScopeUpdate { peer, scopes } => {
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    with_authed_sdk_client(&base, api_token, |http| async move {
                        request_stamp.require_current(&request_context)?;
                        crate::transport::account::update_contact_scopes(&http, &peer, scopes).await
                    })
                    .await
                    .map(|_| ())
                }
            };
            // Refresh stale grants without resubmitting a signed Contact intent.
            // A lineage conflict cannot replace the last confirmed direction.
            let stale_scope = result.as_ref().is_err_and(|error| {
                crate::api_error::api_error_status_and_envelope(error.inner()).is_some_and(
                    |(status, problem)| {
                        status.as_u16() == problem.status
                            && garth::admission_precondition_reason(problem)
                                == Some(arkret_wire::ReasonCode::ContactScopeStale)
                    },
                )
            });
            if stamp.is_current(&context) && (result.is_ok() || stale_scope) {
                context
                    .contact_refresh
                    .revise(|revision| *revision = revision.wrapping_add(1));
            }
            if !stamp.is_current(&context) || !busy.is_alive() || !row_status.is_alive() {
                return;
            }
            match result {
                Ok(()) => {
                    row_status.revise(|value| {
                        *value = ContactFeedback::default();
                    });
                    if let Some(confirmation) = confirmation {
                        crate::views::settings::push_contact_remark_edit(
                            context.clone(),
                            confirmation_base,
                            confirmation_token,
                            confirmation.principal_id,
                            crate::account_data::ContactRemarkEdit::ConfirmDisplayName(
                                confirmation.display_name,
                            ),
                        );
                    }
                    on_changed(());
                }
                Err(err) => row_status.revise(|value| {
                    *value = ContactFeedback::new("contacts.action_failed").with_api_error(err);
                }),
            }
            busy.revise(|value| {
                *value = false;
            });
        });
    };
}
