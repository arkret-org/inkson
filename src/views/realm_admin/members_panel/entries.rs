use super::*;

pub(super) fn member_row(
    scope: &Scope,
    state: &MembersPage,
    group: MemberGroup,
    can_remove: bool,
    is_self: bool,
    leave_reason: Option<String>,
) -> View {
    let context = state.context.clone();
    let profile = group.controller;
    let label = profile.primary_label();
    let id = profile.actor_id.clone();
    let avatar = crate::components::identity_avatar(
        scope,
        context.clone(),
        crate::components::IdentityAvatarProps {
            seed: id.clone(),
            alt_text: label.clone(),
            blob_ref: profile.avatar_blob_ref.as_ref().map(ToString::to_string),
            class: "avatar-img member-avatar-image".into(),
            test_id: None,
        },
    );
    let has_agents = !group.agents.is_empty();
    let mut title = vec![member_identity_title(scope, context.clone(), &profile)];
    if is_self {
        title.push(crate::components::self_attribution_badge(
            scope,
            context.clone(),
            crate::components::SelfAttributionBadgeProps {
                class: Some("member-you-badge".into()),
                test_id: Some("member-self-badge".into()),
            },
        ));
    }
    if profile.is_owner {
        title.push(paragraph(
            "badge amber",
            context.translated(scope, "realm_admin.roster.owner"),
        ));
    } else if profile.is_admin {
        title.push(paragraph(
            "badge blue",
            context.translated(scope, "realm_admin.roster.admin"),
        ));
    }
    if profile.is_keyless_ghost {
        title.push(paragraph(
            "badge member-badge-ghost",
            context.translated(scope, "realm_admin.roster.keyless_ghost"),
        ));
    }
    if profile.confusable_contact_warning {
        title.push(paragraph(
            "badge amber member-contact-confusable-warning",
            context.translated(scope, "contacts.petname.confusable_warning"),
        ));
    }
    if !is_self && has_agents {
        title.push(paragraph(
            "badge blue member-agent-count",
            context
                .tr("realm_admin.roster.agent_count")
                .replace("{total}", &group.agents.len().to_string()),
        ));
    }
    let details = vec![
        line("member-row-title", title),
        stack(
            "muted member-row-sub member-profile-lines",
            member_profile_lines(&profile, true),
        ),
    ];
    let mut actions = Vec::new();
    if is_self {
        let command = state.clone();
        actions.push(action(
            scope,
            context.clone(),
            "member-row-leave-button",
            "realm_admin.leave_realm",
            "secondary",
            leave_reason.is_none(),
            move || {
                if leave_reason.is_some() {
                    return;
                }
                command.dispatch(RealmMembersCommand::LeaveRealm);
            },
        ));
    } else {
        if can_remove {
            for ban in [false, true] {
                let command = state.clone();
                let id = id.clone();
                let label = label.clone();
                actions.push(action(
                    scope,
                    context.clone(),
                    if ban {
                        "ban-member-button"
                    } else {
                        "kick-member-button"
                    },
                    if ban {
                        "realm_admin.ban_member"
                    } else {
                        "realm_admin.kick_member"
                    },
                    "secondary",
                    true,
                    move || {
                        command.dispatch(if ban {
                            RealmMembersCommand::BanMember {
                                target_id: id.clone(),
                                target_label: label.clone(),
                            }
                        } else {
                            RealmMembersCommand::KickMember {
                                target_id: id.clone(),
                                target_label: label.clone(),
                            }
                        });
                    },
                ));
            }
        }
        let block = state.block;
        let id = id.clone();
        actions.push(action(
            scope,
            context.clone(),
            "member-row-block-button",
            "member.block",
            "secondary",
            true,
            move || {
                block.revise(|value| {
                    *value = Some(id.clone());
                })
            },
        ));
    }
    let chips = group
        .agents
        .into_iter()
        .map(|agent| paragraph("member-agent-chip", agent.display_name))
        .collect();
    let full_identity = serde_json::from_str::<arkret_sdk::ActorId>(&id)
        .ok()
        .and_then(|actor| actor.as_account_id().cloned())
        .map(|account| {
            format!(
                "Principal: {} · Station: {}",
                account.principal_id, account.station_id
            )
        })
        .unwrap_or_else(|| id.clone());
    use sha2::Digest;
    let identity_id = match glory::render::SemanticId::new(format!(
        "member-recipient-{}",
        hex::encode(sha2::Sha256::digest(
            format!("{}:{id}", state.realm).as_bytes()
        ))
    )) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    let mut rows = vec![Box::new(
        glory::ui::view()
            .class("event member-row member-controller-row")
            .role(glory::render::Role::Group)
            .semantics(Some(Box::new(glory::render::Semantics {
                described_by: Some(identity_id.clone()),
                ..Default::default()
            })))
            .fill(vec![
                line(
                    "event-head member-row-main",
                    vec![
                        stack("member-avatar", vec![avatar]),
                        stack("member-row-text", details),
                    ],
                ),
                line("actions", actions),
                Box::new(
                    glory::ui::text()
                        .class("sr-only member-row-identity")
                        .content(full_identity)
                        .semantics(Some(Box::new(glory::render::Semantics {
                            id: Some(identity_id),
                            ..Default::default()
                        }))),
                ) as View,
            ]),
    ) as View];
    if has_agents {
        rows.push(line("member-agent-list member-agent-chips", chips));
    }
    stack(
        if has_agents {
            "member-group has-agents"
        } else {
            "member-group"
        },
        rows,
    )
}

pub(super) fn pending_invite(
    scope: &Scope,
    state: &MembersPage,
    profile: MemberProfile,
    permissions: RealmMemberCapabilities,
) -> View {
    let context = state.context.clone();
    let id = profile.actor_id.clone();
    let label = profile.primary_label();
    let direct = profile
        .invite_is_direct
        .is_some_and(|value| value)
        .then(|| crate::mls_api_helpers::account_id_from_selector(&id))
        .flatten();
    let is_direct = direct.is_some();
    let invite_id = profile.invite_id.clone().unwrap_or_default();
    let allowed = profile.invite_is_direct.is_some()
        && !invite_id.is_empty()
        && if is_direct {
            permissions.can_cancel_invite
        } else {
            permissions.can_revoke_invite
        };
    let command = state.clone();
    let class_known = profile.invite_is_direct.is_some();
    let can_present = class_known
        && if is_direct {
            permissions.can_cancel_invite
        } else {
            permissions.can_revoke_invite
        };
    let membership = profile
        .normalized_membership()
        .unwrap_or("invite")
        .to_owned();
    let state_key = if matches!(membership.as_str(), "pending" | "pending_invite") {
        "realm_admin.roster.pending"
    } else {
        "realm_admin.roster.invitation_sent"
    };
    let mut lines = vec![line(
        "member-row-title",
        vec![
            member_identity_title(scope, context.clone(), &profile),
            paragraph(
                "badge amber",
                context.translated(scope, "realm_admin.roster.pending_badge"),
            ),
        ],
    )];
    let mut profile_lines = vec![
        line(
            "member-profile-line",
            vec![plain(context.translated(scope, state_key))],
        ),
        line(
            "member-profile-line",
            vec![
                paragraph(
                    "member-profile-label",
                    context.translated(scope, "realm_admin.roster.member_state"),
                ),
                plain(membership),
            ],
        ),
    ];
    profile_lines.extend(member_identity_lines(&profile));
    lines.push(stack(
        "muted member-row-sub member-profile-lines",
        profile_lines,
    ));
    let mut actions = Vec::new();
    if can_present {
        actions.push(action(
            scope,
            context.clone(),
            "pending-invite-terminate",
            if is_direct {
                "realm_admin.roster.cancel_invite"
            } else {
                "realm_admin.roster.revoke_invite"
            },
            "secondary",
            allowed,
            move || {
                if !allowed {
                    return;
                }
                command.dispatch(RealmMembersCommand::TerminatePendingInvite {
                    invite_id: invite_id.clone(),
                    member_id: id.clone(),
                    member_label: label.clone(),
                    direct_invitee: direct.clone(),
                });
            },
        ));
        if !allowed {
            actions.push(crate::components::help_tip(
                scope,
                context.clone(),
                crate::components::HelpTipProps {
                    text: context.tr("realm_admin.roster.invite_id_unavailable"),
                },
            ));
        }
    }
    line(
        "event member-row member-pending-invite-row pending-invite-row",
        vec![
            line(
                "event-head member-row-main",
                vec![
                    stack(
                        "member-avatar member-avatar-pending",
                        vec![crate::components::identity_avatar(
                            scope,
                            context.clone(),
                            crate::components::IdentityAvatarProps {
                                seed: profile.actor_id.clone(),
                                alt_text: profile.primary_label(),
                                blob_ref: profile.avatar_blob_ref.as_ref().map(ToString::to_string),
                                class: "avatar-img member-avatar-image".into(),
                                test_id: None,
                            },
                        )],
                    ),
                    stack("member-row-text", lines),
                ],
            ),
            line("actions", actions),
        ],
    )
}

pub(super) fn owned_agent(scope: &Scope, state: &MembersPage, agent: MemberAgentRow) -> View {
    let context = state.context.clone();
    let id = agent.agent_id.clone();
    let label = agent.display_name.clone();
    let pending = state.agent_pending;
    let check_id = id.clone();
    let enabled = scope.bond(move || !pending.get().contains(&check_id));
    let remove = state.clone();
    let remove_id = owned_agent_actor_key(&id).unwrap_or_default();
    let remove_label = label.clone();
    let mut interaction = Vec::new();
    for (mode, label) in [
        (
            arkret_sdk::AgentInteractionMode::Private,
            "realm_admin.roster.private",
        ),
        (
            arkret_sdk::AgentInteractionMode::Public,
            "realm_admin.roster.public",
        ),
    ] {
        let command = state.clone();
        let id = id.clone();
        interaction.push(action(
            scope,
            context.clone(),
            &format!(
                "member-agent-interaction-{}",
                if matches!(mode, arkret_sdk::AgentInteractionMode::Private) {
                    "private"
                } else {
                    "public"
                }
            ),
            label,
            "secondary",
            enabled,
            move || {
                spawn_set_agent_interaction(
                    command.controller.owner.clone(),
                    command.context.clone(),
                    command.context.base_url.get(),
                    command.context.token.get(),
                    command.realm.clone(),
                    id.clone(),
                    mode,
                    command.controller.status_msg,
                    command.agent_pending,
                );
            },
        ));
    }
    let replaceable = agent.replace_input.is_some();
    let behavior_enabled = scope.bond(move || replaceable && enabled.get());
    let mut behavior = Vec::new();
    for (index, label) in [
        "realm_admin.roster.reply",
        "realm_admin.roster.mention",
        "realm_admin.roster.acting_on_behalf_allowed",
    ]
    .into_iter()
    .enumerate()
    {
        let checked = match index {
            0 => agent.selection.message_creation_allowed,
            1 => agent.selection.third_party_mention_delivery_allowed,
            _ => agent.selection.acting_on_behalf_allowed,
        };
        let command = state.clone();
        let id = id.clone();
        behavior.push(switch_toggle(
            scope,
            context.clone(),
            &format!("member-agent-behavior-toggle member-agent-behavior-{index}"),
            label,
            checked,
            behavior_enabled,
            move |checked| {
                let Some(current) = command
                    .controller
                    .owned_agents
                    .get()
                    .into_iter()
                    .find(|agent| agent.agent_id == id)
                else {
                    return;
                };
                let Some(replace_input) = current.replace_input else {
                    return;
                };
                let mut selection = current.selection;
                match index {
                    0 => selection.message_creation_allowed = checked,
                    1 => selection.third_party_mention_delivery_allowed = checked,
                    _ => selection.acting_on_behalf_allowed = checked,
                }
                spawn_set_agent_realm_behavior(
                    command.controller.owner.clone(),
                    command.context.clone(),
                    command.context.base_url.get(),
                    command.context.token.get(),
                    command.realm.clone(),
                    id.clone(),
                    selection,
                    replace_input,
                    command.controller.owned_agents,
                    command.controller.status_msg,
                    command.agent_pending,
                );
            },
        ));
    }
    let mut title = vec![
        plain(label.clone()),
        paragraph(
            crate::views::agents::agent_state_badge_class(&agent.status),
            member_agent_state_label(&agent.status),
        ),
    ];
    if !agent.slug.is_empty() {
        title.push(paragraph("badge", agent.slug.clone()));
    }
    let mut action_children = vec![
        paragraph(
            "badge green",
            context.translated(scope, "realm_admin.roster.in_realm"),
        ),
        paragraph(
            format!(
                "{} member-agent-mention-policy",
                agent.mention_policy.badge_class()
            ),
            member_mention_label(agent.mention_policy),
        ),
        action(
            scope,
            context.clone(),
            "member-agent-remove-from-realm",
            "realm_admin.roster.remove",
            "secondary",
            true,
            move || {
                remove.dispatch(RealmMembersCommand::RemoveOwnedAgent {
                    target_id: remove_id.clone(),
                    target_label: remove_label.clone(),
                })
            },
        ),
    ];
    interaction.insert(
        0,
        plain(context.translated(scope, "realm_admin.roster.interaction")),
    );
    action_children.push(line("member-agent-interaction-mode", interaction));
    action_children.push(owned_authority::authority(
        scope,
        context.clone(),
        state.realm.clone(),
        id.clone(),
        state.authority_inputs.clone(),
    ));
    line(
        "member-self-agent-row",
        vec![
            line(
                "member-agent-summary",
                vec![
                    stack(
                        "member-avatar member-avatar-agent",
                        vec![crate::components::identity_avatar(
                            scope,
                            context.clone(),
                            crate::components::IdentityAvatarProps {
                                seed: id.clone(),
                                alt_text: label,
                                blob_ref: None,
                                class: "avatar-img member-avatar-image".into(),
                                test_id: None,
                            },
                        )],
                    ),
                    stack(
                        "member-row-text",
                        vec![
                            line("member-row-title", title),
                            Box::new(
                                glory::ui::text()
                                    .kind(glory::render::TextKind::Paragraph)
                                    .class("muted member-row-sub mono")
                                    .content(short_protocol_id(&id)),
                            ),
                            Box::new(
                                glory::ui::text()
                                    .class("sr-only member-actor-identity")
                                    .content(
                                        owned_agent_actor_key(&id).unwrap_or_else(|| id.clone()),
                                    ),
                            ),
                        ],
                    ),
                ],
            ),
            line("member-self-agent-actions", action_children),
            line("member-agent-realm-behavior", behavior),
        ],
    )
}
