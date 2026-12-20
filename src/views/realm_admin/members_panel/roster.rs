use super::*;

pub(super) fn member_mention_label(policy: AgentMentionPolicy) -> String {
    crate::i18n::tr(match policy {
        AgentMentionPolicy::Allowed => "realm_admin.roster.mention_allowed",
        AgentMentionPolicy::OwnerOnly => "realm_admin.roster.mention_owner_only",
        AgentMentionPolicy::Unknown => "realm_admin.roster.mention_unknown",
    })
}

pub(super) fn member_agent_state_label(state: &str) -> String {
    let key = match state {
        "pending" | "pending_runtime_key" => "realm_admin.roster.agent_awaiting",
        "ready" => "realm_admin.roster.agent_ready",

        "active" => "realm_admin.roster.agent_active",

        "paused" => "realm_admin.roster.agent_paused",
        "deactivated" => "realm_admin.roster.agent_deactivated",
        other => return other.to_owned(),
    };
    crate::i18n::tr(key)
}

pub(super) fn member_header_icon(
    scope: &Scope,
    context: Rc<InksonContext>,
    key: &str,
    label: &str,
    icon: &str,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(format!(
                "btn secondary icon-button member-head-icon-btn {key}"
            ))
            .name(context.translated(scope, label))
            .label("")
            .fill(crate::components::ui_icon(icon))
            .on_press(handler),
    )
}

/// A shell-owned invite surface; the current Board/Chat route and its state stay mounted.
pub(crate) fn invite_dialog(
    _scope: &Scope,
    context: Rc<InksonContext>,
    realm: Cage<Option<String>>,
) -> View {
    reactive_distinct(realm, move |scope, target| {
        let Some(target) = target else { return empty() };
        let state = MembersPage::new(scope, context.clone(), target.clone());
        let open = state.controller.invite_modal_open;
        open.revise(|value| *value = true);
        effects::invitation(scope, context.clone(), state.controller.clone(), target);
        scope.effect(move || {
            if !open.get() {
                realm.revise(|value| *value = None);
            }
        });
        invite_modal(scope, &state)
    })
}

/// A bounded, read-only roster from the same verified membership/display projection
/// as the management page. It never depends on a Chat's selected Strand.
pub(crate) fn compact_roster(scope: &Scope, context: Rc<InksonContext>, realm: String) -> View {
    let query = scope.cage(String::new());
    let visible = scope.cage(MEMBER_PAGE_SIZE);
    let model = scope.bond({
        let context = context.clone();
        move || {
            context.state_revision.get();
            let (members, signals) = context.state_store.read(|store| {
                (
                    projected_member_profiles_for_realm(store, &realm),
                    store.load().presence_projection.to_vec(),
                )
            });
            let principal = context
                .principal_id
                .get()
                .map(|id| id.to_string())
                .unwrap_or_default();
            let actors = members
                .iter()
                .filter(|member| member.membership.as_deref() == Some("join"))
                .map(|member| member.actor_id.clone())
                .collect::<Vec<_>>();
            let presence = crate::views::chat::model::presence_maps_from_sync_events(
                &signals, &actors, &principal, "",
            );
            (
                members,
                query.get(),
                visible.get(),
                context.locale.get(),
                principal,
                context.sync_bootstrap_complete.get(),
                presence,
            )
        }
    });
    let search = Box::new(
        sapid::text_field()
            .unstyled()
            .class("input realm-members-search")
            .name(context.translated(scope, "realm_admin.roster.search"))
            .placeholder(context.translated(scope, "realm_admin.roster.search"))
            .value(query)
            .on_value_change(move |next| {
                query.revise(|value| *value = next);
                visible.revise(|value| *value = MEMBER_PAGE_SIZE);
            }),
    ) as View;
    let rows = reactive_distinct(
        model,
        move |scope, (members, query, limit, _, principal, ready, presence)| {
            let needle = query.trim().to_lowercase();
            let mut members = members
                .into_iter()
                .filter(|profile| {
                    !profile.pending_invite
                        && profile.membership.as_deref() == Some("join")
                        && (needle.is_empty()
                            || profile.primary_label().to_lowercase().contains(&needle)
                            || profile
                                .handles
                                .iter()
                                .any(|handle| handle.to_lowercase().contains(&needle)))
                })
                .collect::<Vec<_>>();
            members.sort_by_cached_key(|profile| {
                (
                    profile.primary_label().to_lowercase(),
                    profile.actor_id.clone(),
                )
            });
            let total = members.len();
            let mut rows = Vec::<View>::new();
            for profile in members.into_iter().take(limit) {
                let mut labels = vec![member_identity_title(scope, context.clone(), &profile)];
                if profile.is_keyless_ghost {
                    labels.push(paragraph(
                        "badge member-badge-ghost",
                        context.translated(scope, "realm_admin.roster.keyless_ghost"),
                    ));
                }
                if profile.confusable_contact_warning {
                    labels.push(paragraph(
                        "badge amber member-contact-confusable-warning",
                        context.translated(scope, "contacts.petname.confusable_warning"),
                    ));
                }
                if let Some((states, ..)) = &presence
                    && let Some(state) = states.get(&profile.actor_id)
                {
                    labels.push(Box::new(
                        glory::ui::text()
                            .class(format!("presence-dot presence-dot-{state}"))
                            .name(state.clone())
                            .content(""),
                    ) as View);
                }
                if is_local_account_actor(&profile.actor_id, &principal) {
                    labels.push(crate::components::self_attribution_badge(
                        scope,
                        context.clone(),
                        crate::components::SelfAttributionBadgeProps {
                            class: Some("member-you-badge".into()),
                            test_id: None,
                        },
                    ));
                }
                rows.push(line(
                    "realm-member-row",
                    vec![
                        crate::components::identity_avatar(
                            scope,
                            context.clone(),
                            crate::components::IdentityAvatarProps {
                                seed: profile.actor_id.clone(),
                                alt_text: profile.primary_label(),
                                blob_ref: profile.avatar_blob_ref.as_ref().map(ToString::to_string),
                                class: "avatar-img realm-member-avatar".into(),
                                test_id: None,
                            },
                        ),
                        stack(
                            "realm-member-info",
                            vec![
                                line("realm-member-name", labels),
                                paragraph("muted realm-member-role", member_role_label(&profile)),
                            ],
                        ),
                    ],
                ));
            }
            if total == 0 {
                rows.push(paragraph(
                    "muted realm-members-empty",
                    context.translated(
                        scope,
                        if !ready {
                            "kanban.ui.members_loading"
                        } else if needle.is_empty() {
                            "realm_admin.no_members_loaded"
                        } else {
                            "realm_admin.members_no_match"
                        },
                    ),
                ));
            }
            if total > limit {
                rows.push(action(
                    scope,
                    context.clone(),
                    "realm-members-load-more",
                    "realm_admin.roster.load_more",
                    "secondary",
                    true,
                    move || visible.revise(|value| *value += MEMBER_PAGE_SIZE),
                ));
            }
            stack("realm-members-list", rows)
        },
    );
    stack("realm-members-content", vec![search, rows])
}
