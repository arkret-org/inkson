use super::*;
use crate::navigation_notifications::{destination, message_target, summary};
use crate::state::{StoredInviteNotification, StoredNotification};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InvitationStatus {
    Submitting,
    AwaitingSync,
    Failed(String),
    RefreshJoin(String),
    Knocked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InviteAction {
    Accept,
    Knock,
    Reject,
}

fn respond(context: Rc<InksonContext>, invite: StoredInviteNotification, action: InviteAction) {
    let accept = action == InviteAction::Accept;
    let Some(account) = context.active_account.get_untracked() else {
        return;
    };
    let generation = context.session_generation.get_untracked();
    let id = invite.invite_id.to_string();
    let operations = context.invite_operations;
    let previous = operations.get_untracked().get(&id).cloned();
    if matches!(
        previous,
        Some(InvitationStatus::Submitting | InvitationStatus::AwaitingSync)
    ) {
        return;
    }
    let refresh_only = matches!(previous, Some(InvitationStatus::RefreshJoin(_)));
    let credential = context.snapshot().invite_credential_for(&id).cloned();
    let base = context.base_url.get_untracked();
    let token = context.token.get_untracked();
    let active = Some(account.clone());
    operations.revise(|items| {
        items.insert(id.clone(), InvitationStatus::Submitting);
    });
    let fence = crate::transport::auth::AuthoringSessionFence::capture();
    let worker = context.clone();
    let _ = context.spawn(async move {
        let store = worker.state_store.handle();
        let authority = account.authority;
        let realm = invite.realm_id;
        let request = invite.invite_id;
        let result = crate::transport::auth::with_authed_api(&base, token, |api| async move {
            let fence = fence?;
            fence.check()?;
            anyhow::ensure!(
                fence.belongs_to_account(&authority),
                "invitation belongs to another account"
            );
            let actor = authority.principal_id.as_str();
            if !refresh_only {
                let progress = if action == InviteAction::Knock {
                    api.knock_directed_invitation(
                        &authority,
                        realm.as_str(),
                        request.as_str(),
                        credential.as_ref(),
                    )
                    .await?
                } else if accept {
                    api.accept_realm_invite(
                        realm.as_str(),
                        actor,
                        request.as_str(),
                        credential.as_ref(),
                        authority.clone(),
                    )
                    .await?
                    .0
                } else {
                    crate::transport::realm_write::cancel_realm_invite(
                        &api.event_submitter()?,
                        realm.as_str(),
                        actor,
                        request.as_str(),
                        &authority,
                        "rejected",
                        None,
                    )
                    .await?
                };
                if let Some(reason) = progress.rejection_reason_code {
                    anyhow::bail!("{reason}");
                }
                if !progress.is_committed() {
                    return Ok(Some(InvitationStatus::AwaitingSync));
                }
            }
            if action == InviteAction::Knock {
                return Ok(Some(InvitationStatus::Knocked));
            }
            if accept {
                let refresh = crate::realm_events_engine::refresh_joined_realm(
                    &api.sdk_http_client()?,
                    &authority,
                    &realm,
                    store,
                )
                .await;
                if let Err(error) = refresh {
                    return Ok(Some(InvitationStatus::RefreshJoin(error.to_string())));
                }
            }
            Ok(None)
        })
        .await;
        if !worker.session_matches(generation, &active) {
            return;
        }
        let status = match result {
            Ok(None) => {
                worker.state_store.write(|store| store.complete_invite(&id));
                worker
                    .realm_live_epoch
                    .revise(|epoch| *epoch = epoch.wrapping_add(1));
                None
            }
            Ok(value) => value,
            Err(error) if crate::event_submit::is_durably_queued_error(error.inner()) => {
                Some(InvitationStatus::AwaitingSync)
            }
            Err(error) => Some(InvitationStatus::Failed(error.display_diagnostic())),
        };
        operations.revise(|items| {
            if let Some(status) = status {
                items.insert(id, status);
            } else {
                items.remove(&id);
            }
        });
    });
}

fn invite_card(
    scope: &Scope,
    context: Rc<InksonContext>,
    invite: StoredInviteNotification,
) -> View {
    let id = invite.invite_id.to_string();
    let operations = context.invite_operations;
    let status = scope.bond(move || operations.get().get(&id).cloned());
    let name = context
        .realm_tree_nodes
        .get_untracked()
        .iter()
        .find(|node| node.id == invite.realm_id.as_str())
        .map(|node| node.title.clone())
        .unwrap_or_else(|| short_protocol_id(invite.realm_id.as_str()));
    let details = scope.cage(false);
    let realm = invite.realm_id.to_string();
    let mut rows = vec![
        action("btn notice-title", name, move || {
            details.revise(|value| *value = !*value)
        }),
        reactive_distinct(details, move |_, open| {
            if open {
                paragraph("muted notice-identity", realm.clone())
            } else {
                empty()
            }
        }),
        paragraph(
            "muted",
            invite
                .created_at
                .to_zoned_datetime(jiff::tz::TimeZone::system())
                .map(|local| local.strftime("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|_| invite.created_at.to_string()),
        ),
    ];
    if let Some(inviter) = &invite.inviter_account_id {
        rows.push(paragraph(
            "muted notice-identity",
            format!(
                "{} · {} @ {}",
                context.tr("attention.inviter"),
                inviter.principal_id,
                inviter.station_id
            ),
        ));
    }
    let mut actions = Vec::new();
    rows.push(paragraph("muted", context.tr("mls.join.grant_notice")));
    for (label, action) in [
        ("attention.join", InviteAction::Accept),
        ("setup.opt.join_rule.knock", InviteAction::Knock),
        ("contacts.action.reject", InviteAction::Reject),
    ] {
        let accept = action == InviteAction::Accept;
        let invoke = context.clone();
        let invite = invite.clone();
        actions.push(Box::new(
            sapid::button()
                .unstyled()
                .class(if accept {
                    "btn sm primary"
                } else {
                    "btn sm secondary"
                })
                .label(context.translated(scope, label))
                .enabled(scope.bond(move || match status.get() {
                    None | Some(InvitationStatus::Failed(_)) => true,
                    Some(InvitationStatus::Knocked) => action != InviteAction::Knock,
                    Some(InvitationStatus::RefreshJoin(_)) => accept,
                    _ => false,
                }))
                .on_press(move || respond(invoke.clone(), invite.clone(), action)),
        ) as View);
    }
    rows.push(line("actions", actions));
    let text_context = context.clone();
    rows.push(reactive_distinct(status, move |_, status| match status {
        Some(InvitationStatus::Submitting | InvitationStatus::AwaitingSync) => {
            paragraph("muted", text_context.tr("attention.processing"))
        }
        Some(InvitationStatus::Knocked) => {
            paragraph("muted", text_context.tr("directory.knock_sent"))
        }
        Some(InvitationStatus::Failed(error) | InvitationStatus::RefreshJoin(error)) => {
            paragraph("error", error)
        }
        None => empty(),
    }));
    stack("navigation-notice realm-invitation", rows)
}

pub(super) fn realm_notices(scope: &Scope, context: Rc<InksonContext>) -> View {
    let all = scope.cage(false);
    let source = scope.bond({
        let context = context.clone();
        move || {
            (
                NavigationNotifications::current(&context).invites,
                all.get(),
                context.locale.get(),
            )
        }
    });
    reactive_distinct(source, move |scope, (invites, expanded, _)| {
        if invites.is_empty() {
            return empty();
        }
        let count = invites.len();
        let mut rows = vec![heading(
            3,
            "notice-heading",
            context.translated(scope, "attention.invites"),
        )];
        for invite in invites.into_iter().take(if expanded { count } else { 3 }) {
            rows.push(invite_card(scope, context.clone(), invite));
        }
        if count > 3 && !expanded {
            rows.push(action(
                "btn sm",
                format!("{} ({count})", context.tr("attention.show_all")),
                move || all.revise(|v| *v = true),
            ));
        }
        stack("navigation-notices realm-invitations", rows)
    })
}

pub(crate) fn event_route(
    context: &InksonContext,
    item: &StoredNotification,
    direct: bool,
) -> Route {
    let account_event = context
        .active_account
        .get_untracked()
        .is_some_and(|account| {
            item.realm_id() == Some(account.principal_control_realm_id.as_str())
        });
    let mut route = if account_event {
        Route::Settings
    } else {
        destination(item, direct)
    };
    if route == Route::PrivateChats
        && let Some(realm) = item.realm_id()
    {
        let strand = context
            .contact_rows
            .get_untracked()
            .iter()
            .flat_map(|row| {
                row.direct_conversation.iter().chain(
                    row.contact_agents
                        .iter()
                        .filter_map(|agent| agent.direct_conversation.as_ref()),
                )
            })
            .find(|chat| {
                chat.realm_id.as_str() == realm
                    && chat.state == arkret_sdk::DirectConversationSummaryState::Found
            })
            .map(|chat| chat.main_strand_id.to_string())
            .or_else(|| {
                context.active_account.get_untracked().and_then(|account| {
                    context.state_store.read(|store| {
                        store
                            .direct_message_context(
                                realm,
                                &arkret_sdk::ActorId::account(account.authority),
                            )
                            .map(|binding| binding.main_strand_id.to_string())
                    })
                })
            });
        if let Some(strand_id) = strand {
            route = Route::DirectConversation {
                realm_id: realm.to_owned(),
                strand_id,
            };
        }
    }
    route
}

pub(crate) fn open_event(context: &InksonContext, item: &StoredNotification, direct: bool) {
    let route = event_route(context, item, direct);
    let account_event = route == Route::Settings;
    let focus = if item.source_event_id().is_some() {
        if account_event {
            Some(item.notification_id())
        } else {
            message_target(item).or_else(|| Some(item.notification_id()))
        }
    } else {
        None
    };
    let object_summary = item.source_event_id().is_some()
        && (account_event
            || route == Route::PrivateChats
            || !matches!(
                item.notification_kind(),
                arkret_sdk::NotificationKind::Message
                    | arkret_sdk::NotificationKind::Mention
                    | arkret_sdk::NotificationKind::Reply
            ));
    context.navigate_to_message(route.clone(), focus);
    if object_summary {
        context
            .notification_source
            .revise(|source| *source = Some((route, item.notification_id())));
    }
    if item.invite().is_some() {
        context
            .workspace_navigation
            .list_expanded
            .revise(|value| *value = true);
        context.workspace_navigation.show_list();
    }
}

fn read_event(context: Rc<InksonContext>, item: &StoredNotification, status: Cage<String>) {
    let (Some(realm), Some(event), Some(account)) = (
        item.realm_id(),
        item.source_event_id(),
        context.active_account.get_untracked(),
    ) else {
        return;
    };
    let generation = context.session_generation.get_untracked();
    let realm = realm.to_owned();
    let event = event.to_owned();
    let topic = item.strand_id().map(str::to_owned);
    let read_scope = context
        .state_store
        .read(|store| crate::navigation_notifications::event_read_scope(item, &store.load()));
    let base = context.base_url.get_untracked();
    let token = context.token.get_untracked();
    let worker = context.clone();
    let fence = crate::transport::auth::AuthoringSessionFence::capture();
    let _ = context.spawn(async move {
        if !worker.session_matches(generation, &Some(account.clone())) {
            return;
        }
        let marker = crate::state::LocalStateStore::build_read_cursor_candidate(
            account.authority.principal_id.to_string(),
            account.device_id.to_string(),
            realm,
            topic,
            event,
        )
        .await
        .map(|mut marker| {
            marker.body.read_scope = read_scope;
            marker
        });
        let result =
            crate::transport::auth::with_event_submitter(&base, token, |submitter| async move {
                let fence = fence?;
                fence.check()?;
                let result =
                    crate::transport::account::submit_read_cursor_advance(&submitter, &marker?)
                        .await?;
                fence.check()?;
                Ok(result)
            })
            .await;
        if !worker.session_matches(generation, &Some(account)) {
            return;
        }
        let result = result
            .map_err(|error| error.display_diagnostic())
            .and_then(|outcome| {
                worker
                    .state_store
                    .write(|store| store.apply_read_cursor_outcome(outcome))
                    .map_err(|error| error.to_string())
            });
        if let Err(error) = result {
            let _ = status.try_revise(|v| *v = error);
        }
    });
}

/// Show the source and the same acknowledgement on object routes without a chat viewport.
pub(in crate::app) fn source_detail(scope: &Scope, context: Rc<InksonContext>) -> View {
    let selected = scope.bond({
        let context = context.clone();
        move || {
            let (route, id) = context.notification_source.get()?;
            if route != context.route.get() || !context.workspace_navigation.pane_visible(true) {
                return None;
            }
            let state = context.snapshot();
            state
                .notification_projection
                .iter()
                .find(|item| {
                    item.notification_id() == id
                        && crate::notification_sound::notification_unread(item, &state)
                })
                .cloned()
        }
    });
    reactive_distinct(selected, move |scope, item| {
        let Some(item) = item else { return empty() };
        let status = scope.cage(String::new());
        let worker = context.clone();
        #[cfg(target_arch = "wasm32")]
        let foreground = web_sys::window()
            .and_then(|window| window.document())
            .is_some_and(|doc| !doc.hidden());
        #[cfg(not(target_arch = "wasm32"))]
        let foreground = true;
        if foreground {
            read_event(context.clone(), &item, status);
        }
        let is_ghost = crate::state::projection::notifications::notification_is_ghost_authored(
            &item,
            Some(&context.snapshot()),
        );
        let mut detail_rows = vec![paragraph("notice-title", summary(&context, &item))];
        if is_ghost {
            detail_rows.push(paragraph(
                "badge member-badge member-badge-ghost notification-ghost-badge",
                context.translated(scope, "realm_admin.roster.keyless_ghost"),
            ));
        }
        detail_rows.push(action(
            "btn sm",
            context.translated(scope, "attention.mark_read"),
            move || read_event(worker.clone(), &item, status),
        ));
        detail_rows.push(paragraph("error", status));
        stack("navigation-notice notification-source-detail", detail_rows)
    })
}

pub(crate) fn activities(
    scope: &Scope,
    context: Rc<InksonContext>,
    expanded_groups: Cage<std::collections::BTreeSet<(u64, String)>>,
    realm: String,
    items: Vec<StoredNotification>,
    direct: bool,
) -> View {
    if items.is_empty() {
        return empty();
    }
    // Sync can rebuild the row between opening a group and marking it read.
    // Keep the user's choice on the authenticated shell across those renders.
    let key = (context.session_generation.get_untracked(), realm);
    let expanded = scope.bond({
        let key = key.clone();
        move || expanded_groups.get().contains(&key)
    });
    let label = format!("{} ({})", context.tr("attention.unread"), items.len());
    stack(
        "notice-activity",
        vec![
            action("btn sm notice-activity-toggle", label, move || {
                expanded_groups.revise(|groups| {
                    if !groups.remove(&key) {
                        groups.insert(key.clone());
                    }
                })
            }),
            reactive_distinct(expanded, move |scope, open| {
                if !open {
                    return empty();
                }
                let mut rows = Vec::new();
                for item in &items {
                    let visit = context.clone();
                    let target = item.clone();
                    let read = context.clone();
                    let seen = item.clone();
                    let status = scope.cage(String::new());
                    let is_ghost =
                        crate::state::projection::notifications::notification_is_ghost_authored(
                            item,
                            Some(&context.snapshot()),
                        );
                    let mut row_items = vec![action(
                        "btn notice-source",
                        summary(&context, item),
                        move || open_event(&visit, &target, direct),
                    )];
                    if is_ghost {
                        row_items.push(paragraph(
                            "badge member-badge member-badge-ghost notification-ghost-badge",
                            context.translated(scope, "realm_admin.roster.keyless_ghost"),
                        ));
                    }
                    row_items.push(action(
                        "btn sm",
                        context.translated(scope, "attention.mark_read"),
                        move || read_event(read.clone(), &seen, status),
                    ));
                    row_items.push(paragraph("error", status));
                    rows.push(stack("navigation-notice", row_items));
                }
                stack("notice-activity-items", rows)
            }),
        ],
    )
}
