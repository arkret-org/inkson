use super::*;

pub fn contact_new_panel(
    scope: &Scope,
    context: Rc<InksonContext>,
    on_submitted: Option<Rc<dyn Fn(())>>,
) -> View {
    let target = scope.cage(String::new());
    let message = scope.cage(String::new());
    let sending = scope.cage(false);
    let status = scope.cage(ContactFeedback::default());
    let token = context.token;
    let base_url = context.base_url.get_untracked();
    let enabled = scope.bond(move || {
        !sending.get()
            && !target.get().trim().is_empty()
            && message.get().chars().count() <= CONTACT_MESSAGE_MAX
    });
    let request = {
        let context = context.clone();
        let owner = scope.downgrade();
        let base = base_url.clone();
        move |_| {
            let api_token = token.get();
            let base = base.clone();
            let target_did = target.get().trim().to_owned();
            let scopes = crate::transport::DEFAULT_CONTACT_SCOPE_NAMES
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect::<Vec<_>>();
            let greeting = message.get();
            sending.revise(|value| {
                *value = true;
            });
            status.revise(|value| {
                *value = ContactFeedback::new("contacts.new.sending");
            });
            {
                let Some(scope) = owner.upgrade() else {
                    return;
                };
                let context = context.clone();
                let stamp = ContactSessionStamp::capture(&context);
                let on_submitted = on_submitted.clone();
                let _ = scope.owner().spawn(async move {
                    let greeting_opt = if greeting.is_empty() {
                        None
                    } else {
                        Some(greeting.as_str())
                    };
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    let result = with_authed_api(&base, api_token, |api| async move {
                        request_stamp.require_current(&request_context)?;
                        api.request_contact_with_message(&target_did, &scopes, greeting_opt)
                            .await
                    })
                    .await;
                    if !stamp.is_current(&context) {
                        return;
                    }
                    match result {
                        Ok(_) => {
                            context
                                .contact_refresh
                                .revise(|revision| *revision = revision.wrapping_add(1));
                            status.revise(|value| {
                                *value = ContactFeedback::new("contacts.new.sent");
                            });
                            message.revise(|value| {
                                *value = String::new();
                            });
                            if let Some(cb) = on_submitted.as_ref() {
                                cb(());
                            }
                        }
                        Err(err) => status.revise(|value| {
                            *value = ContactFeedback::new("contacts.new.send_failed")
                                .with_api_error(err);
                        }),
                    }
                    sending.revise(|value| {
                        *value = false;
                    });
                });
            };
        }
    };
    stack(
        "event contact-request-panel",
        vec![
            line(
                "event-head",
                vec![
                    plain(context.translated(scope, "contacts.new.title")),
                    plain(context.translated(scope, "contacts.new.subtitle")),
                ],
            ),
            paragraph("muted", context.translated(scope, "contacts.new.intro")),
            input(
                scope,
                context.clone(),
                "contact-target-input",
                "contacts.new.target_label",
                target,
                scope.bond(move || !sending.get()),
            ),
            field(
                scope,
                context.clone(),
                "contact-message-input",
                "contacts.new.message_label",
                message,
                true,
                true,
                move |next| message.revise(|value| *value = next),
            ),
            paragraph(
                "muted contact-message-counter",
                scope.bond(move || {
                    format!(
                        "{} / {}",
                        message.get().chars().count(),
                        CONTACT_MESSAGE_MAX
                    )
                }),
            ),
            action(
                scope,
                context.clone(),
                "send-contact-request-button",
                "contacts.new.submit",
                "primary",
                enabled,
                {
                    let request = request;
                    move || request(())
                },
            ),
            paragraph(
                "muted contact-request-status",
                scope.bond(move || status.get().render()),
            ),
        ],
    )
}

pub(super) fn contact_petname_draft(scope: &Scope, saved: glory::Bond<String>) -> Cage<String> {
    let initial = saved.get_untracked();
    let draft = scope.cage(initial.clone());
    let baseline = scope.cage(initial);
    scope.effect(move || {
        let next = saved.get();
        let previous = baseline.get_untracked();
        if next == previous {
            return;
        }
        if draft.get_untracked() == previous {
            draft.revise(|value| *value = next.clone());
        }
        baseline.revise(|value| *value = next);
    });
    draft
}

pub(super) fn contact_row(
    scope: &Scope,
    context: Rc<InksonContext>,
    contact: ContactView,
    advanced: bool,
    selected: Option<Cage<String>>,
    on_changed: Rc<dyn Fn(())>,
) -> View {
    let peer = contact.peer.contact_actor_id();
    let principal = crate::models::contact_peer_id(&contact).to_string();
    let busy = scope.cage(false);
    let status = scope.cage(ContactFeedback::default());
    let confirm = scope.cage(false);
    let petname_context = context.clone();
    let petname_principal = principal.clone();
    let saved_petname = scope.bond(move || {
        let _ = petname_context.state_revision.get();
        petname_context.state_store.read(|store| {
            store
                .contact_remark(&petname_principal)
                .map(|remark| remark.petname.into_value())
                .unwrap_or_default()
        })
    });
    let petname = contact_petname_draft(scope, saved_petname);
    let label_context = context.clone();
    let label_contact = contact.clone();
    let label = scope.bond(move || {
        let _ = label_context.state_revision.get();
        label_context
            .state_store
            .read(|store| crate::views::helpers::contact_peer_label(store, &label_contact))
    });
    let shared = contact
        .direct_conversation
        .as_ref()
        .map(|c| c.realm_id.clone());
    let resolve = {
        let ctx = context.clone();
        let shared = shared.clone();
        let peer = peer.clone();
        crate::presentation::widgets::resource(scope, move || {
            let base = ctx.base_url.get();
            let token = ctx.token.get();
            let shared = shared.clone();
            let peer = peer.clone();
            async move {
                if let Some(realm) = shared {
                    crate::identity::contact_profile::refresh(&base, token, realm, vec![peer])
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        })
    };
    let state = ContactRowState {
        context: context.clone(),
        contact: contact.clone(),
        selected,
        busy,
        status,
        confirm,
        petname,
        confirmed_name: None,
        accept_confirmation: None,
        on_changed,
    };
    let enabled = scope.bond(move || !busy.get());
    let accepted = contact.state == arkret_sdk::ContactState::Accepted;
    let human = matches!(
        &contact.peer,
        arkret_sdk::contact_operations::ContactPeer::Human { .. }
    );
    let state_key = match contact.state {
        arkret_sdk::ContactState::PendingIncoming => "pending_incoming",
        arkret_sdk::ContactState::PendingOutgoing => "pending_outgoing",
        arkret_sdk::ContactState::Accepted => "accepted",
        arkret_sdk::ContactState::Rejected => "rejected",
        arkret_sdk::ContactState::Tombstoned => "tombstoned",
        arkret_sdk::ContactState::Expired => "expired",
    };
    let identity = match peer.as_account_id() {
        Some(account) => format!(
            "Principal: {} · Station: {}",
            account.principal_id, account.station_id
        ),
        None => peer.to_string(),
    };
    use sha2::Digest;
    let identity_id = match glory::render::SemanticId::new(format!(
        "contact-recipient-{}",
        hex::encode(sha2::Sha256::digest(peer.to_string().as_bytes())),
    )) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    let description_id = identity_id.clone();
    let row_name = label;
    let mut nodes = vec![Box::new(
        glory::ui::text()
            .class("sr-only contact-row-identity")
            .content(identity)
            .semantics(Some(Box::new(glory::render::Semantics {
                id: Some(identity_id),
                ..Default::default()
            }))),
    ) as View];
    if contact.state == arkret_sdk::ContactState::PendingIncoming
        && contact.request_event_ref.is_some()
        && let Some(message) = &contact.request_message
    {
        nodes.push(paragraph("contact-request-message", message.clone()));
    }
    nodes.push(line(
        "event-head",
        vec![
            plain(context.translated(scope, format!("contacts.state.{state_key}"))),
            paragraph("mono", label),
        ],
    ));
    {
        let ctx = context.clone();
        let shared = shared.clone();
        let peer = peer.clone();
        let st = state.clone();
        let identity_context = ctx.clone();
        let identity_principal = principal.clone();
        let identity = scope.bond(move || {
            let _ = identity_context.state_revision.get();
            if !matches!(resolve.data.get(), Some(Ok(()))) {
                return None;
            }
            let realm = shared.as_ref()?;
            let remark = identity_context
                .state_store
                .read(|store| store.contact_remark(&identity_principal));
            Some((
                crate::identity::contact_profile::current_display_name(realm, &peer),
                crate::identity::contact_profile::current_verified_display_name(realm, &peer),
                crate::identity::contact_profile::confirmed_display_name_state(
                    realm,
                    &peer,
                    remark.as_ref(),
                ),
            ))
        });
        nodes.push(crate::presentation::widgets::reactive_distinct(identity, move |scope, identity| {
            let Some((current, verified, confirmation)) = identity else {
                return empty();
            };
            let mut children = vec![];
            if let Some(current) = current {
                children.push(paragraph("muted contact-profile-display", current));
            }
            use arkret_models_collaboration::actor_profile_resolution::ConfirmedDisplayNameState;
            match confirmation {
                ConfirmedDisplayNameState::Changed { confirmed, current } => {
                    let mut st = st.clone();
                    st.confirmed_name = Some(current.clone());
                    children.push(stack(
                        "event contact-display-name-changed",
                        vec![
                            plain(ctx.translated(scope, "contacts.confirmed_name.changed_title")),
                            paragraph(
                                "muted",
                                crate::i18n::tr_args(
                                    "contacts.confirmed_name.changed_body",
                                    &[("confirmed", confirmed), ("current", current)],
                                ),
                            ),
                            action(
                                scope,
                                ctx.clone(),
                                "contact-confirm-name",
                                "contacts.confirmed_name.confirm",
                                "secondary",
                                enabled,
                                move || st.clone().confirm_changed(),
                            ),
                        ],
                    ));
                }
                ConfirmedDisplayNameState::Unconfirmed if accepted && human => {
                    if let Some(name) = verified {
                        let mut st = st.clone();
                        st.confirmed_name = Some(name);
                        children.push(action(
                            scope,
                            ctx.clone(),
                            "contact-confirm-identity",
                            "contacts.confirmed_name.confirm",
                            "secondary",
                            enabled,
                            move || st.clone().confirm_changed(),
                        ));
                    }
                }
                _ => {}
            }
            stack("contact-identity", children)
        }));
    }
    if advanced && !contact.bidirectional_scopes.is_empty() {
        nodes.push(paragraph(
            "muted",
            format!(
                "{} {}",
                tr("contacts.shared_scopes"),
                contact
                    .bidirectional_scopes
                    .iter()
                    .map(scope_label)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    if advanced && accepted {
        let scopes = scope.cage(contact.granted_to_peer_scopes.clone());
        let mut fields = vec![];
        for (index, kind) in [
            ContactScope::DirectMessage,
            ContactScope::Invite,
            ContactScope::VoiceCall,
            ContactScope::VideoCall,
            ContactScope::Presence,
        ]
        .into_iter()
        .enumerate()
        {
            let k = kind;
            let selected = scope.bond(move || scopes.get().contains(&k));
            let k = kind;
            fields.push(Box::new(
                sapid::checkbox()
                    .unstyled()
                    .class("metric")
                    .label(scope_label(&kind))
                    .checked(selected)
                    .enabled(enabled)
                    .on_checked_change(move |on| {
                        scopes.revise(|scopes| {
                            scopes.retain(|s| s != &k);
                            if on {
                                scopes.push(k);
                            }
                            scopes.sort();
                            scopes.dedup();
                        })
                    }),
            ) as View);
            let _ = index;
        }
        let ctx = context.clone();
        let st = state.clone();
        let original = contact.granted_to_peer_scopes.clone();
        let changed = scope.bond(move || {
            let mut old = original.clone();
            old.sort();
            old.dedup();
            let mut selected = scopes.get();
            selected.sort();
            selected.dedup();
            !busy.get() && selected != old
        });
        let save_control = action(
            scope,
            context.clone(),
            "contact-scope-save",
            "contacts.scope_update.save",
            "secondary",
            changed,
            move || {
                run_contact_action(
                    ctx.clone(),
                    ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    ContactRowAction::ScopeUpdate {
                        peer: st.contact.peer.contact_actor_id().to_string(),
                        scopes: scopes.get_untracked(),
                    },
                    "contacts.scope_update.saving",
                    busy,
                    status,
                    st.on_changed.clone(),
                    None,
                )
            },
        );
        nodes.push(stack(
            "contact-scope-editor",
            vec![
                paragraph(
                    "muted",
                    context.translated(scope, "contacts.scope_update.label"),
                ),
                stack("settings-list", fields),
                line("actions", vec![save_control]),
                reactive(scope.bond(move || scopes.get().is_empty()), {
                    let context = context.clone();
                    move |scope, is_empty| {
                        if is_empty {
                            paragraph(
                                "muted",
                                context.translated(scope, "contacts.scope_update.empty_hint"),
                            )
                        } else {
                            empty()
                        }
                    }
                }),
            ],
        ));
    }
    if advanced && let Some(summary) = &contact.direct_conversation {
        nodes.push(paragraph(
            "muted mono contact-direct-summary",
            format!(
                "{} / {}",
                short_protocol_id(&summary.realm_id),
                short_protocol_id(&summary.main_strand_id)
            ),
        ));
    }
    let mut actions: Vec<View> = vec![];
    if advanced && accepted && human {
        actions.push(Box::new(
            sapid::text_field()
                .placeholder(context.translated(scope, "contacts.petname.placeholder"))
                .unstyled()
                .class("input contact-petname")
                .name(context.translated(scope, "contacts.petname.placeholder"))
                .value(petname)
                .enabled(enabled)
                .on_value_change(move |next| petname.revise(|value| *value = next)),
        ));
        let st = state.clone();
        actions.push(action(
            scope,
            context.clone(),
            "contact-petname-save",
            "contacts.petname.save",
            "secondary",
            enabled,
            move || st.clone().save_petname(),
        ));
        actions.push(paragraph(
            "pill muted xs",
            context.translated(scope, "contacts.petname.badge"),
        ));
    }
    if cfg!(feature = "contact-device-verification")
        && human
        && accepted
        && advanced
        && contact.direct_conversation.as_ref().is_some_and(|direct| {
            direct.state == arkret_sdk::contact_operations::DirectConversationSummaryState::Found
        })
    {
        nodes.push(device_comparison::panel(
            scope,
            context.clone(),
            contact.clone(),
        ));
    }
    if contact.state == arkret_sdk::ContactState::PendingIncoming {
        for (key, label, accept) in [
            ("contact-accept", "contacts.action.accept", true),
            ("contact-reject", "contacts.action.reject", false),
        ] {
            let st = state.clone();
            actions.push(action(
                scope,
                context.clone(),
                key,
                label,
                if accept { "primary" } else { "secondary" },
                enabled,
                move || {
                    if accept {
                        st.clone().accept()
                    } else {
                        st.clone().reject()
                    }
                },
            ));
        }
    }
    if contact.state == arkret_sdk::ContactState::PendingOutgoing {
        actions.push(paragraph(
            "muted contact-pending-outgoing",
            context.translated(scope, "contacts.state.pending_outgoing"),
        ));
        actions.push(action(
            scope,
            context.clone(),
            // Withdraw remains closed until accepted contact lineage is available.
            "contact-withdraw",
            "contacts.action.withdraw",
            "ghost",
            false,
            || {},
        ));
    }
    if accepted {
        let st = state.clone();
        actions.push(action(
            scope,
            context.clone(),
            "contact-message",
            "contacts.action.message",
            "primary",
            enabled,
            move || st.clone().message(),
        ));
        if crate::views::call::media_route_adapter_available() {
            for (video, label) in [
                (false, "contacts.action.call_voice"),
                (true, "contacts.action.call_video"),
            ] {
                let ctx = context.clone();
                let call_peer = peer.to_string();
                let call_realm = shared.as_ref().map(ToString::to_string).unwrap_or_default();
                actions.push(action(
                    scope,
                    context.clone(),
                    if video {
                        "contact-call-video"
                    } else {
                        "contact-call-voice"
                    },
                    label,
                    "secondary",
                    enabled,
                    move || {
                        ctx.navigate(Route::Call {
                            call_id: String::new(),
                            peer: call_peer.clone(),
                            realm_id: call_realm.clone(),
                            video: if video { "1" } else { "0" }.into(),
                            incoming: "0".into(),
                        })
                    },
                ));
            }
        }
        actions.push(action(
            scope,
            context.clone(),
            "contact-block",
            "contacts.action.block",
            "destructive",
            false,
            move || confirm.revise(|v| *v = true),
        ));
    }
    nodes.push(line("actions", actions));
    {
        let st = state.clone();
        let ctx = context.clone();
        nodes.push(reactive(confirm, move |scope, open| {
            if open {
                let st = st.clone();
                stack(
                    "event contact-block-confirm",
                    vec![
                        plain(ctx.translated(scope, "contacts.block.confirm_title")),
                        paragraph(
                            "muted",
                            ctx.translated(scope, "contacts.block.confirm_body"),
                        ),
                        action(
                            scope,
                            ctx.clone(),
                            "contact-block-confirm-button",
                            "contacts.block.confirm_button",
                            "destructive",
                            enabled,
                            move || st.clone().block(),
                        ),
                        action(
                            scope,
                            ctx.clone(),
                            "contact-block-cancel-button",
                            "contacts.block.cancel",
                            "secondary",
                            true,
                            move || confirm.revise(|v| *v = false),
                        ),
                    ],
                )
            } else {
                empty()
            }
        }));
    }
    nodes.push(paragraph(
        "muted contact-row-status",
        scope.bond(move || status.get().render()),
    ));
    Box::new(
        glory::ui::view()
            .role(glory::render::Role::Group)
            .name(row_name)
            .semantics(Some(Box::new(glory::render::Semantics {
                described_by: Some(description_id),
                ..Default::default()
            })))
            .class(
                if matches!(
                    contact.state,
                    arkret_sdk::ContactState::Rejected | arkret_sdk::ContactState::Tombstoned
                ) {
                    "event contact-row weak"
                } else {
                    "event contact-row"
                },
            )
            .fill(nodes),
    )
}

pub(super) fn contact_list_text(class: &str, label: impl Into<glory::Vary<String>>) -> View {
    Box::new(glory::ui::text().class(class.to_owned()).content(label))
}
