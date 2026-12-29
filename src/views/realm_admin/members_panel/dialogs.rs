use super::*;

pub(super) fn invite_modal(_scope: &Scope, state: &MembersPage) -> View {
    let open = state.controller.invite_modal_open;
    let modal_state = state.clone();
    reactive(open, move |scope, open| {
        if !open {
            return empty();
        }
        let state = modal_state.clone();
        let context = state.context.clone();
        let selected = state.controller.selected_contacts;
        let target = state.controller.invite_target;
        let target_reference = scope.cage(None);
        let focus_pending = scope.cage(true);
        let focus_owner = scope.downgrade();
        scope.effect(move || {
            if focus_pending.get_untracked()
                && let Some(node) = target_reference.get()
                && let Some(scope) = focus_owner.upgrade()
                && scope
                    .capabilities()
                    .is_ok_and(|capabilities| capabilities.focus)
            {
                focus_pending.revise(|pending| *pending = false);
                if let Err(error) = scope.action(glory::render::Action::Focus(node)) {
                    scope.report_error(error);
                }
            }
        });
        let feedback = state.controller.invite_contacts_status;
        let permissions = state.controller.permissions;
        let invite_context = context.clone();
        let realm = state.realm.clone();
        // The capability response may arrive before the current Realm cut
        // required by the independent Event signer.
        let invite_ready = scope.bond(move || {
            permissions.get().can_invite && super::super::realm_write_ready(&invite_context, &realm)
        });
        let contacts = state.controller.invite_contacts;
        let contacts_context = context.clone();
        let contact_command = state.clone();
        let contact_list = reactive(contacts, move |scope, contacts| {
            if contacts.is_empty() {
                return empty();
            }
            let context = contacts_context.clone();
            let contact_command = contact_command.clone();
            let mut rows = Vec::new();
            for contact in contacts {
                let actor = contact.peer.contact_actor_id();
                let id = actor.to_string();
                let eligible = crate::models::contact_grants_me_invite(&contact)
                    && actor.as_account_id().is_some();
                let checked_id = id.clone();
                let checked = scope.bond(move || selected.get().contains(&checked_id));
                let label = context
                    .state_store
                    .read(|store| actor_display_label(store, &id));
                rows.push(Box::new(
                    sapid::checkbox()
                        .unstyled()
                        .class("invite-contact-row")
                        .label(label)
                        .checked(checked)
                        .enabled(eligible)
                        .on_checked_change(move |checked| {
                            selected.revise(|values| {
                                if checked {
                                    values.insert(id.clone());
                                } else {
                                    values.remove(&id);
                                }
                            })
                        }),
                ) as View);
            }
            stack(
                "invite-from-contacts",
                vec![
                    paragraph(
                        "invite-section-title",
                        context.translated(scope, "realm_admin.invite_from_contacts"),
                    ),
                    stack("invite-contact-list", rows),
                    action(
                        scope,
                        context.clone(),
                        "realm-invite-send",
                        "realm_admin.invite_selected",
                        "primary",
                        scope.bond(move || invite_ready.get() && !selected.get().is_empty()),
                        move || {
                            let selected = selected.get();
                            let targets = contact_command
                                .controller
                                .invite_contacts
                                .get()
                                .into_iter()
                                .filter(|contact| {
                                    selected.contains(&contact.peer.contact_actor_id().to_string())
                                        && crate::models::contact_grants_me_invite(contact)
                                })
                                .filter_map(|contact| {
                                    contact.peer.contact_actor_id().as_account_id().cloned()
                                })
                                .collect::<Vec<_>>();
                            if targets.is_empty() {
                                return;
                            }
                            contact_command
                                .dispatch(RealmMembersCommand::InviteContacts { targets });
                        },
                    ),
                ],
            )
        });
        let direct_command = state.clone();
        let close = state.controller.invite_modal_open;
        let body = stack(
            "modal-body workflow-form",
            vec![
                status(state.controller.status_msg),
                status(state.controller.permission_status),
                Box::new(
                    sapid::field("invite-target-input")
                        .unstyled()
                        .class("field form-field invite-target-input")
                        .label(context.translated(scope, "realm_admin.invite_target_label"))
                        .control({
                            let prompt = context
                                .translated(scope, "realm_admin.roster.invite_target_placeholder");
                            move |field| {
                                glory::ui::widget(move |scope| {
                                    Box::new(
                                        sapid::text_field()
                                            .placeholder(prompt)
                                            .unstyled()
                                            .class("input")
                                            .field(field.clone())
                                            .node_ref(target_reference)
                                            .value(target)
                                            .on_value_change(move |next| {
                                                target.revise(|value| *value = next)
                                            }),
                                    )
                                    .build(scope)
                                })
                            }
                        }),
                ) as View,
                action(
                    scope,
                    context.clone(),
                    "send-invite-button",
                    "realm_admin.roster.send_invite",
                    "primary",
                    scope.bond(move || invite_ready.get() && !target.get().trim().is_empty()),
                    move || {
                        let target = target.get().trim().to_owned();
                        if target.is_empty() {
                            return;
                        }
                        direct_command.dispatch(RealmMembersCommand::InviteResolvedTarget {
                            target,
                            wait_for: None,
                        });
                    },
                ),
                // Keep the direct target and action together as contact rows arrive.
                paragraph("muted invite-contacts-status", feedback),
                contact_list,
            ],
        );
        let mut body = Some(Box::new(glory::ui::group().fill(vec![
            line(
                "modal-head",
                vec![
                        line(
                            "invite-modal-title",
                            vec![
                                heading(
                                    3,
                                    "",
                                    context.translated(scope, "realm_admin.roster.invite_member"),
                                ),
                                crate::components::help_tip(
                                    scope,
                                    context.clone(),
                                    crate::components::HelpTipProps {
                                        text: context.tr("realm_admin.invite_hint"),
                                    },
                                ),
                            ],
                        ),
                        Box::new(
                            sapid::button()
                                .unstyled()
                                .class("secondary icon-button close invite-modal-close")
                                .name(context.translated(scope, "common.close"))
                                .fill(crate::components::ui_icon("x"))
                                .on(glory::render::EventKind::Activate, move |_| {
                                    close.revise(|value| *value = false)
                                }),
                        ) as View,
                    ],
            ),
            body,
            line(
                "modal-foot",
                vec![action(
                    scope,
                    context.clone(),
                    "invite-modal-cancel",
                    "common.cancel",
                    "secondary",
                    true,
                    move || close.revise(|value| *value = false),
                )],
            ),
        ])) as View);
        Box::new(
            sapid::dialog("invite-modal")
                .unstyled()
                .class("modal event invite-modal invite-member-modal")
                .open(true)
                .show_trigger(false)
                .show_close(false)
                .name(context.translated(scope, "realm_admin.roster.invite_member"))
                .on_open_change(move |open| {
                    if !open {
                        close.revise(|value| *value = false);
                    }
                })
                .content(move || body.take().unwrap_or_else(empty)),
        ) as View
    })
}

pub(super) fn add_agent_modal(scope: &Scope, state: &MembersPage) -> View {
    let open = state.controller.agent_add_modal_open;
    let agents = state.controller.owned_agents;
    let members = state.controller.members;
    let source = scope.bond(move || (open.get(), agents.get(), members.get()));
    let modal_state = state.clone();
    reactive(source, move |scope, (open, agents, members)| {
        if !open {
            return empty();
        }
        let state = modal_state.clone();
        let context = state.context.clone();
        let principal = context
            .principal_id
            .get()
            .map(|value| value.to_string())
            .unwrap_or_default();
        let roster = build_realm_roster(RealmRosterInput {
            members,
            owned_agents: agents,
            principal_id: &principal,
            section: MemberRosterSection::MyAgents,
            query: "",
            visible_limit: MEMBER_PAGE_SIZE,
        });
        let mut choices = Vec::new();
        for agent in roster.available_self_agent_rows {
            let command = state.clone();
            let target = owned_agent_actor_key(&agent.agent_id).unwrap_or_default();
            let label = agent.display_name.clone();
            choices.push(line(
                "member-self-agent-row",
                vec![
                    plain(agent.display_name),
                    Box::new(
                        glory::ui::text()
                            .class("sr-only member-actor-identity")
                            .content(target.clone()),
                    ),
                    action(
                        scope,
                        context.clone(),
                        "member-agent-add-to-realm",
                        "realm_admin.roster.add_agent_short",
                        "primary",
                        {
                            let pending = state.controller.agent_add_state;
                            scope.bond(move || !pending.get().is_pending())
                        },
                        move || {
                            command.dispatch(RealmMembersCommand::AddOwnedAgent {
                                target_id: target.clone(),
                                target_label: label.clone(),
                            })
                        },
                    ),
                ],
            ));
        }
        if choices.is_empty() {
            choices.push(paragraph(
                "muted",
                context.translated(scope, "realm_admin.roster.no_available_agents"),
            ));
        }
        let add_state = state.controller.agent_add_state;
        choices.push(status(scope.bond(move || match add_state.get() {
            AgentAddState::Failed(message) => message,
            AgentAddState::Pending(_) => "正在加入…".into(),
            AgentAddState::Idle => String::new(),
        })));
        let close = state.controller.agent_add_modal_open;
        confirmation(
            scope,
            context.clone(),
            "add-realm-agent-modal",
            context.translated(scope, "realm_admin.roster.add_agent"),
            stack("modal-body workflow-form", choices),
            move || {
                close.revise(|value| {
                    *value = false;
                })
            },
        )
    })
}

pub(super) fn block_modal(_scope: &Scope, state: &MembersPage) -> View {
    let target = state.block;
    let modal_state = state.clone();
    reactive(target, move |scope, id| {
        let Some(id) = id else { return empty() };
        let state = modal_state.clone();
        let context = state.context.clone();
        let write_context = context.clone();
        let body = stack(
            "modal-body",
            vec![
                paragraph("mono", id.clone()),
                paragraph(
                    "muted",
                    context.translated(scope, "member.block_confirm.body"),
                ),
                action(
                    scope,
                    context.clone(),
                    "block-user-confirm-button",
                    "member.block_confirm.confirm",
                    "primary",
                    true,
                    move || {
                        let changed = write_context
                            .state_store
                            .write(|store| store.block_user(&id, None));
                        target.revise(|value| {
                            *value = None;
                        });
                        if changed && let Some(account) = write_context.active_account.get() {
                            let entries = write_context
                                .state_store
                                .read(|store| store.client_blocklist());
                            crate::views::settings::push_blocklist_account_data(
                                write_context.clone(),
                                write_context.base_url.get(),
                                write_context.token.get(),
                                account.principal_id().to_string(),
                                write_context.state_store.clone(),
                                entries,
                            );
                        }
                    },
                ),
            ],
        );
        confirmation(
            scope,
            context.clone(),
            "block-user-confirm-modal",
            context.translated(scope, "member.block_confirm.title"),
            body,
            move || {
                target.revise(|value| {
                    *value = None;
                })
            },
        )
    })
}
