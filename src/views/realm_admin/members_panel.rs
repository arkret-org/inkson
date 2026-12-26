use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
use arkret_models_kernel::governance::agent_participation::{
    AgentParticipationView, ParticipationNextReplaceInput,
};
use arkret_models_kernel::governance::agent_participation::{
    ParticipationBits, ParticipationScope,
};
use arkret_wire::{CapabilityActionId, event_kind_str};
use glory::ui::Widget;
use glory::{Cage, Scope};
use serde_json::json;

use super::capabilities::RealmMemberCapabilities;
use crate::operation::ak_ops;
use crate::presentation::widgets::reactive_distinct;
use crate::presentation::{InksonContext, SharedStateStore, View};
use crate::state::{LocalStateStore, MoveSubmissionState, RawOperationRecord};
use crate::transport::auth::authed_api_with_sync;
use crate::views::helpers::{actor_display_label, short_protocol_id};
use crate::views::settings::widgets::*;

mod controller;
mod effects;
mod model;
mod owned_authority;
pub(crate) mod private_admission;

use controller::*;
use model::*;

// These helpers translate presentation only; roster classification and wire values stay in the
// model.
fn member_section_title(section: MemberRosterSection) -> String {
    crate::i18n::tr(match section {
        MemberRosterSection::Members => "realm_admin.members",
        MemberRosterSection::Owners => "realm_admin.roster.owners",
        MemberRosterSection::Admins => "realm_admin.roster.admins",
        MemberRosterSection::MyAgents => "realm_admin.roster.my_agents",
        MemberRosterSection::PendingInvites => "realm_admin.roster.pending_invites",
    })
}
fn member_choice_contents(label: String, count: usize) -> impl glory::ui::Widget {
    glory::ui::group().fill((
        glory::ui::text().content(label),
        glory::ui::text().class("badge").content(count.to_string()),
    ))
}
fn member_section_description(section: MemberRosterSection) -> String {
    crate::i18n::tr(match section {
        MemberRosterSection::Members => "realm_admin.roster.members_description",
        MemberRosterSection::Owners => "realm_admin.roster.owners_description",
        MemberRosterSection::Admins => "realm_admin.roster.admins_description",
        MemberRosterSection::MyAgents => "realm_admin.roster.my_agents_description",
        MemberRosterSection::PendingInvites => "realm_admin.roster.pending_invites_description",
    })
}
fn member_role_label(profile: &MemberProfile) -> String {
    crate::i18n::tr(if profile.is_owner {
        "realm_admin.roster.realm_owner"
    } else if profile.is_admin {
        "realm_admin.roster.realm_admin"
    } else {
        "realm_admin.roster.realm_member"
    })
}
fn member_handles_label(all: &[String], visible: &[String]) -> String {
    crate::i18n::tr(if all.len() == visible.len() {
        "realm_admin.roster.handles"
    } else {
        "realm_admin.roster.other_handles"
    })
}
fn member_identity_title(
    scope: &Scope,
    context: Rc<InksonContext>,
    profile: &MemberProfile,
) -> View {
    let tier = profile.display_tier();
    let mut title = vec![Box::new(
        glory::ui::text()
            .class(format!("member-row-primary {}", tier.css_class()))
            .content(profile.primary_label()),
    ) as View];
    title.push(Box::new(
        glory::ui::text()
            .class("sr-only member-actor-identity")
            .content(profile.actor_id.clone()),
    ));
    if matches!(
        serde_json::from_str::<arkret_sdk::ActorId>(&profile.actor_id),
        Ok(arkret_sdk::ActorId::Realm { .. })
    ) {
        title.push(paragraph(
            "badge member-badge",
            context.translated(scope, "applets.managed_member"),
        ));
    }
    if let Some((badge, detail)) = tier.degraded_badge() {
        title.push(paragraph(
            "badge muted identity-tier-badge member-identity-degraded",
            badge,
        ));
        title.push(crate::components::help_tip(
            scope,
            context,
            crate::components::HelpTipProps { text: detail },
        ));
    }
    line("member-row-title member-identity-title", title)
}
fn member_identity_lines(profile: &MemberProfile) -> Vec<View> {
    member_profile_lines(profile, false)
}
fn member_profile_lines(profile: &MemberProfile, include_role: bool) -> Vec<View> {
    let primary = profile.primary_label();
    let public = profile.public_label();
    let identity = profile
        .handles
        .first()
        .cloned()
        .unwrap_or_else(|| member_identity_fallback_label(&profile.actor_id));
    let mut role = Vec::new();
    if include_role {
        role.push(plain(member_role_label(profile)));
    }
    if member_line_identity_visible(&identity, &primary, &profile.handles) {
        role.push(plain(identity));
    }
    let mut lines = Vec::new();
    if !role.is_empty() {
        lines.push(line("member-profile-line", role));
    }
    if let Some(name) = &profile.remark_name
        && !name.is_empty()
        && *name != public
    {
        lines.push(line(
            "member-profile-line",
            vec![
                paragraph(
                    "member-profile-label",
                    crate::i18n::tr("realm_admin.roster.my_name"),
                ),
                plain(name.clone()),
            ],
        ));
    }
    if let Some(display) = &profile.display_name
        && !display.is_empty()
        && *display != primary
    {
        lines.push(line(
            "member-profile-line",
            vec![
                paragraph(
                    "member-profile-label",
                    crate::i18n::tr("realm_admin.roster.display"),
                ),
                plain(display.clone()),
            ],
        ));
    }
    let visible = member_handles_for_line(&profile.handles, &primary);
    if !visible.is_empty() {
        let mut handles = vec![paragraph(
            "member-profile-label",
            member_handles_label(&profile.handles, &visible),
        )];
        handles.extend(
            visible
                .into_iter()
                .map(|handle| paragraph("member-handle-chip", handle)),
        );
        lines.push(line("member-profile-line member-handle-list", handles));
    }
    if let Some(note) = &profile.remark_note
        && !note.is_empty()
    {
        lines.push(line(
            "member-profile-line",
            vec![
                paragraph(
                    "member-profile-label",
                    crate::i18n::tr("realm_admin.roster.note"),
                ),
                plain(note.clone()),
            ],
        ));
    }
    if let Some(subject) = &profile.subject_id
        && !subject.is_empty()
        && *subject != profile.actor_id
    {
        lines.push(line(
            "member-profile-line",
            vec![
                paragraph(
                    "member-profile-label",
                    crate::i18n::tr("realm_admin.roster.subject"),
                ),
                plain(member_identity_fallback_label(subject)),
            ],
        ));
    }
    lines
}

#[derive(Clone)]
struct MembersPage {
    context: Rc<InksonContext>,
    realm: String,
    controller: RealmMembersController,
    section: Cage<MemberRosterSection>,
    query: Cage<String>,
    visible: Cage<usize>,
    block: Cage<Option<String>>,
    agent_pending: Cage<BTreeSet<String>>,
    authority_inputs: owned_authority::AuthorityInputPool,
}
impl MembersPage {
    fn new(scope: &Scope, context: Rc<InksonContext>, realm: String) -> Self {
        let controller = RealmMembersController {
            token: context.token,
            status_msg: scope.cage(String::new()),
            permission_status: scope.cage(String::new()),
            sync_cursor: context.sync_cursor,
            frontier_state: context.frontier_state,
            members: scope.cage(Vec::new()),
            invite_target: scope.cage(String::new()),
            invite_modal_open: scope.cage(false),
            agent_add_modal_open: scope.cage(false),
            agent_add_state: scope.cage(AgentAddState::default()),
            selected_contacts: scope.cage(BTreeSet::new()),
            owned_agents: scope.cage(Vec::new()),
            permissions: scope.cage(RealmMemberCapabilities::default()),
            invite_contacts: scope.cage(Vec::new()),
            invite_contacts_loaded: scope.cage(false),
            invite_contacts_status: scope.cage(String::new()),
            state_store: context.state_store.clone(),
            owner: scope.downgrade(),
        };
        Self {
            context,
            realm,
            controller,
            section: scope.cage(MemberRosterSection::Members),
            query: scope.cage(String::new()),
            visible: scope.cage(MEMBER_PAGE_SIZE),
            block: scope.cage(None),
            agent_pending: scope.cage(BTreeSet::new()),
            authority_inputs: owned_authority::AuthorityInputPool::new(scope),
        }
    }
    fn write_context(&self) -> RealmWriteContext {
        RealmWriteContext {
            base_url: self.context.base_url.get(),
            realm_id: self.realm.clone(),
            actor_id: self
                .context
                .principal_id
                .get()
                .map(|value| value.to_string())
                .unwrap_or_default(),
        }
    }
    fn dispatch(&self, command: RealmMembersCommand) {
        self.controller
            .clone()
            .dispatch(self.write_context(), command);
    }
}

pub(super) fn page(scope: &Scope, context: Rc<InksonContext>, realm: String) -> View {
    let state = MembersPage::new(scope, context.clone(), realm.clone());
    effects::mount(scope, context.clone(), state.controller.clone(), realm);
    let members = state.controller.members;
    let agents = state.controller.owned_agents;
    let permissions = state.controller.permissions;
    let section = state.section;
    let query = state.query;
    let visible = state.visible;
    let list_state = state.clone();
    let source = scope.bond(move || {
        (
            members.get(),
            agents.get(),
            permissions.get(),
            section.get(),
            query.get(),
            visible.get(),
        )
    });
    let roster = reactive(
        source,
        move |scope, (members, agents, permissions, selected, filter_value, limit)| {
            let state = list_state.clone();
            let context = state.context.clone();
            let principal = context
                .principal_id
                .get()
                .map(|value| value.to_string())
                .unwrap_or_default();
            let view = build_realm_roster(RealmRosterInput {
                members,
                owned_agents: agents,
                principal_id: &principal,
                section: selected,
                query: &filter_value,
                visible_limit: limit,
            });
            let mut menu = Vec::new();
            for (next, count) in [
                (MemberRosterSection::Members, view.total_regular_members),
                (MemberRosterSection::Owners, view.total_owner_members),
                (MemberRosterSection::Admins, view.total_admin_members),
                (
                    MemberRosterSection::MyAgents,
                    view.self_realm_agent_rows.len(),
                ),
                (
                    MemberRosterSection::PendingInvites,
                    view.total_pending_invites,
                ),
            ] {
                let label = member_section_title(next);
                menu.push(Box::new(
                    sapid::button()
                        .unstyled()
                        .class(next.menu_item_class(selected))
                        .name(label.clone())
                        .label("")
                        .fill(member_choice_contents(label, count))
                        .on_press(move || {
                            section.revise(|value| {
                                *value = next;
                            });
                            visible.revise(|value| {
                                *value = MEMBER_PAGE_SIZE;
                            });
                        }),
                ) as View);
            }
            let mut rows = vec![line(
                "member-section-head",
                vec![
                    stack(
                        "member-section-heading",
                        vec![
                            heading(
                                3,
                                "entity-title members-section-title",
                                member_section_title(selected),
                            ),
                            paragraph("muted", member_section_description(selected)),
                        ],
                    ),
                    paragraph(
                        "badge member-count-badge member-section-visible-count",
                        context
                            .tr("realm_admin.roster.shown")
                            .replace("{total}", &view.selected_section_visible_count.to_string()),
                    ),
                ],
            )];
            if selected == MemberRosterSection::PendingInvites {
                if view.pending_invite_match_count == 0 {
                    rows.push(paragraph(
                        "muted member-pending-invite-empty",
                        context.translated(scope, "realm_admin.roster.pending_no_match"),
                    ));
                }
                for profile in view.visible_pending_invites {
                    rows.push(pending_invite(scope, &state, profile, permissions));
                }
            } else if selected == MemberRosterSection::MyAgents {
                let total = view.self_realm_agent_rows.len();
                let mut section_body = vec![line(
                    "member-self-agent-settings-head",
                    vec![
                        stack(
                            "member-self-agent-heading",
                            vec![
                                heading(
                                    3,
                                    "entity-title",
                                    context.translated(scope, "realm_admin.roster.agents"),
                                ),
                                paragraph(
                                    "muted",
                                    context.translated(scope, "realm_admin.roster.my_agents_hint"),
                                ),
                            ],
                        ),
                        paragraph(
                            "badge",
                            context
                                .tr("realm_admin.roster.total")
                                .replace("{total}", &total.to_string()),
                        ),
                    ],
                )];
                if total == 0 {
                    let open = state.controller.agent_add_modal_open;
                    let adding = state.controller.agent_add_state;
                    section_body.push(stack(
                        "members-empty compact member-self-agent-empty",
                        vec![
                            crate::components::ui_icon("bot"),
                            paragraph(
                                "members-empty-title",
                                context.translated(scope, "realm_admin.roster.no_realm_agents"),
                            ),
                            paragraph(
                                "muted members-empty-hint",
                                context
                                    .translated(scope, "realm_admin.roster.no_realm_agents_hint"),
                            ),
                            action(
                                scope,
                                context.clone(),
                                "member-agent-empty-add",
                                "realm_admin.roster.add_agent_short",
                                "primary",
                                true,
                                move || {
                                    if !adding.get_untracked().is_pending() {
                                        adding.revise(|value| *value = AgentAddState::Idle);
                                    }
                                    open.revise(|value| *value = true);
                                },
                            ),
                        ],
                    ));
                } else {
                    section_body.push(stack(
                        "member-self-agent-list",
                        view.self_realm_agent_rows
                            .into_iter()
                            .map(|agent| owned_agent(scope, &state, agent))
                            .collect(),
                    ));
                }
                rows.push(stack("member-self-agent-settings", section_body));
                rows.push(owned_authority::withdrawal(
                    scope,
                    context.clone(),
                    state.realm.clone(),
                    state.authority_inputs.clone(),
                ));
            } else {
                for group in view.visible_groups {
                    let self_row = is_local_account_actor(&group.controller.actor_id, &principal);
                    rows.push(member_row(
                        scope,
                        &state,
                        group,
                        permissions.can_remove,
                        self_row,
                        view.self_leave_disabled_reason.clone(),
                    ));
                }
            }
            if view.selected_section_empty
                && selected != MemberRosterSection::PendingInvites
                && selected != MemberRosterSection::MyAgents
            {
                rows.push(paragraph(
                    "members-empty",
                    context.translated(
                        scope,
                        if view.selected_section_total == 0 && view.filter_query.is_empty() {
                            "realm_admin.no_members_loaded"
                        } else {
                            "realm_admin.members_no_match"
                        },
                    ),
                ));
            }
            if view.has_more {
                rows.push(action(
                    scope,
                    context.clone(),
                    "load-more-members-button",
                    "realm_admin.roster.load_more",
                    "secondary",
                    true,
                    move || visible.revise(|value| *value += MEMBER_PAGE_SIZE),
                ));
            }
            let open_invite = state.controller.invite_modal_open;
            let open_agent = state.controller.agent_add_modal_open;
            let refresh_state = state.clone();
            let mut head_actions = vec![paragraph(
                "badge member-count-badge",
                view.total_members.to_string(),
            )];
            if selected == MemberRosterSection::MyAgents {
                head_actions.push(action(
                    scope,
                    context.clone(),
                    "open-add-realm-agent-modal-button",
                    "realm_admin.roster.add_agent",
                    "secondary member-head-icon-btn-accent",
                    true,
                    move || {
                        open_agent.revise(|value| {
                            *value = true;
                        })
                    },
                ));
            } else if permissions.can_invite {
                head_actions.push(member_header_icon(
                    scope,
                    context.clone(),
                    "open-invite-modal-button",
                    "realm_admin.roster.invite_member",
                    "plus",
                    move || {
                        open_invite.revise(|value| {
                            *value = true;
                        })
                    },
                ));
            }
            head_actions.push(member_header_icon(
                scope,
                context.clone(),
                "refresh-members-button",
                "common.refresh",
                "refresh",
                move || {
                    let next = refresh_state.context.state_store.read(|store| {
                        projected_member_profiles_for_realm(store, &refresh_state.realm)
                    });
                    refresh_state.controller.members.revise(|value| {
                        *value = next;
                    });
                    visible.revise(|value| {
                        *value = MEMBER_PAGE_SIZE;
                    });
                },
            ));
            let search = if view.show_search {
                Box::new(
                    sapid::text_field()
                        .placeholder(context.translated(scope, "realm_admin.roster.search"))
                        .unstyled()
                        .class("input member-search-input")
                        .name(context.translated(scope, "realm_admin.roster.search"))
                        .value(query)
                        .on_value_change(move |next| {
                            query.revise(|value| *value = next);
                            visible.revise(|value| *value = MEMBER_PAGE_SIZE);
                        }),
                )
            } else {
                empty()
            };
            stack(
                "event member-list-card realm-members-card",
                vec![
                    line(
                        "event-head",
                        vec![
                            plain(context.translated(scope, "realm_admin.members")),
                            line("member-head-actions", head_actions),
                        ],
                    ),
                    search,
                    line(
                        "members-admin-layout",
                        vec![
                            Box::new(
                                glory::ui::view()
                                    .class("members-admin-menu")
                                    .role(glory::render::Role::Navigation)
                                    .name(context.translated(scope, "realm_admin.roster.sections"))
                                    .fill(menu),
                            ) as View,
                            stack("members-admin-content", rows),
                        ],
                    ),
                ],
            )
        },
    );
    stack(
        "timeline realm-members-panel",
        vec![
            // Keep the command receipt mounted while the modal and roster change.
            reactive(state.controller.status_msg, |_, message| {
                paragraph("muted write-status member-command-status", message)
            }),
            stack(
                "member-permission-status",
                vec![status(state.controller.permission_status)],
            ),
            roster,
            private_admission::panel(state.context.clone(), Some(state.realm.clone())),
            invite_modal(scope, &state),
            add_agent_modal(scope, &state),
            block_modal(scope, &state),
        ],
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod surface_tests;

#[cfg(test)]
mod retained_locale_tests;

mod dialogs;
use dialogs::{add_agent_modal, block_modal, invite_modal};

mod entries;
use entries::{member_row, owned_agent, pending_invite};

mod roster;
pub(crate) use roster::{compact_roster, invite_dialog};
use roster::{member_agent_state_label, member_header_icon, member_mention_label};
