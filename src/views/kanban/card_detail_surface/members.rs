use super::*;

pub(super) fn member_list(
    scope: &Scope,
    detail: Detail,
    card: KanbanCard,
    realm: String,
    rows: Vec<crate::views::member_display::RealmMemberRow>,
) -> View {
    let agents = detail.agents.clone();
    let modes = detail.modes;
    reactive(
        scope.bond(move || (agents.data.get(), modes.get())),
        move |scope, (inventory, modes)| {
            let Some(inventory) = inventory else {
                return paragraph(
                    "card-detail-empty card-detail-member-identities-pending",
                    crate::i18n::tr("kanban.ui.members_loading"),
                );
            };
            let Ok(inventory) = inventory else {
                return paragraph(
                    "card-detail-empty card-detail-member-identities-error",
                    crate::i18n::tr("kanban.ui.members_unavailable"),
                );
            };
            let (joined, participants) = detail.app.state_store.read(|store| {
                (
                    store
                        .complete_joined_member_hint_for_realm(&detail.context.selected_realm_id)
                        .ok()
                        .flatten(),
                    strand_participant_ids(&store.load().raw_operations, &card.primary_strand_id)
                        .into_iter()
                        .collect::<BTreeSet<_>>(),
                )
            });
            let mut humans = rows
                .iter()
                .filter(|row| {
                    crate::views::member_display::owned_agent_slug(row, &inventory).is_none()
                })
                .collect::<Vec<_>>();
            humans.sort_by_key(|row| {
                !card_member_is_current_account(row, detail.context.principal_id.as_str())
            });
            let owned = crate::operation::authoring_station_id()
                .ok()
                .map(|station| card_owned_agent_rows(joined.as_ref(), &inventory, &station))
                .unwrap_or_default();
            let mut children = vec![];
            for row in humans {
                let is_self =
                    card_member_is_current_account(row, detail.context.principal_id.as_str());
                let label = detail.app.state_store.read(|store| {
                    crate::views::member_display::resolve_member_display(store, &realm, row).label
                });
                children.push(member_row(
                    scope,
                    detail.clone(),
                    row.actor_id.clone(),
                    label,
                    is_self,
                    None,
                    None,
                    participants.contains(&row.actor_id.to_string()),
                ));
                if is_self {
                    for (actor, slug) in &owned {
                        if let Ok(actor) = serde_json::from_str::<arkret_sdk::ActorId>(actor) {
                            let mode = actor
                                .as_account_id()
                                .and_then(|account| modes.get(account))
                                .copied();
                            let in_strand = participants.contains(&actor.to_string());
                            children.push(member_row(
                                scope,
                                detail.clone(),
                                actor,
                                slug.clone(),
                                false,
                                Some(slug.clone()),
                                mode,
                                in_strand,
                            ));
                        }
                    }
                }
            }
            if children.is_empty() {
                children.push(paragraph(
                    "card-detail-empty",
                    "No members yet for this Realm.",
                ));
            }
            stack("card-detail-actor-list card-detail-realm-members", children)
        },
    )
}
fn member_row(
    scope: &Scope,
    detail: Detail,
    actor: arkret_sdk::ActorId,
    label: String,
    is_self: bool,
    agent: Option<String>,
    mode: Option<arkret_sdk::AgentInteractionMode>,
    in_strand: bool,
) -> View {
    let account = actor.as_account_id().cloned();
    let is_agent = agent.is_some();
    let identity = account
        .as_ref()
        .map(|account| {
            let account_identity = format!(
                "Principal: {} · Station: {}",
                account.principal_id, account.station_id
            );
            if is_agent {
                format!("Agent: {} · {account_identity}", account.principal_id)
            } else {
                account_identity
            }
        })
        .unwrap_or_else(|| actor.to_string());
    use sha2::Digest;
    let identity_id = match glory::render::SemanticId::new(format!(
        "card-member-{}",
        hex::encode(sha2::Sha256::digest(actor.to_string().as_bytes()))
    )) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    let description_id = identity_id.clone();
    let mention_name = detail
        .app
        .translated_args(scope, "kanban.ui.mention_member", {
            let label = label.clone();
            move || vec![("name", label.clone())]
        });
    let mut children: Vec<View> = vec![];
    if let Some(slug) = agent.as_ref() {
        children.push(crate::components::generated_avatar::identity_avatar_inline(
            scope,
            detail.app.clone(),
            crate::components::IdentityAvatarProps {
                seed: crate::models::actor_presentation_id(&actor),
                alt_text: slug.clone(),
                blob_ref: None,
                class: "sidebar-nav-icon contact-sidebar-agent-avatar avatar-img".into(),
                test_id: None,
            },
        ));
        children.push(Box::new(
            glory::ui::text()
                .class("grow truncate card-detail-member")
                .content(slug.clone()),
        ));
        let (badge_class, badge_key) = match mode {
            Some(arkret_sdk::AgentInteractionMode::Public) => (
                "pill xs agent-mode-badge is-public",
                "app.sidebar.public_agent_badge",
            ),
            Some(arkret_sdk::AgentInteractionMode::Private) => (
                "pill xs agent-mode-badge is-private",
                "app.sidebar.private_agent_badge",
            ),
            None => ("pill muted xs", "app.sidebar.agent_badge"),
        };
        children.push(Box::new(
            glory::ui::text()
                .class(badge_class)
                .content(detail.app.translated(scope, badge_key)),
        ));
    } else {
        children.push(Box::new(
            glory::ui::text()
                .class(if in_strand {
                    "card-detail-actor-dot participant"
                } else {
                    "card-detail-actor-dot"
                })
                .content(""),
        ));
        children.push(Box::new(
            glory::ui::text()
                .class("card-detail-actor-id card-detail-member")
                .content(label),
        ));
        if is_self {
            children.push(crate::components::self_attribution_badge_inline(
                scope,
                detail.app.clone(),
                crate::components::SelfAttributionBadgeProps::default(),
            ));
        }
    }
    children.push(Box::new(
        glory::ui::text()
            .class("sr-only card-detail-member-identity")
            .content(identity)
            .semantics(Some(Box::new(glory::render::Semantics {
                id: Some(identity_id),
                ..Default::default()
            }))),
    ));
    let mention = Box::new(glory::ui::button()
        .class(if is_agent { "card-detail-actor-mention-button card-detail-agent-mention-button card-detail-member-mention-button" } else { "card-detail-actor-mention-button card-detail-member-mention-button" })
        .name(mention_name)
        .semantics(Some(Box::new(glory::render::Semantics { described_by: Some(description_id), ..Default::default() })))
        .enabled(account.is_some()).fill(children)
        .on(glory::render::EventKind::Activate, move |_| {
            if let Some(account) = account.clone() { detail.mention(account, is_agent); }
        })) as View;
    stack(
        format!(
            "card-detail-actor-row card-member-row{}{}",
            if is_agent {
                " participant-agent-row card-detail-agent-row"
            } else {
                ""
            },
            if in_strand { " participant" } else { "" }
        ),
        vec![mention],
    )
}
