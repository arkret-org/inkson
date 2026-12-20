use super::*;

#[derive(Clone)]
pub(super) struct CardDetailContext {
    pub principal_id: arkret_sdk::DidCoreId,
    pub authority: arkret_sdk::AccountId,
    pub device_id: arkret_sdk::DeviceId,
    pub selected_realm_id: String,
    pub projection_realm_id: String,
    pub pre_join_titles: glory::Bond<Rc<BTreeSet<String>>>,
    pub synthesis_entries: glory::Bond<Vec<CardSynthesisTrackEntry>>,
    pub selected_scope_security_encrypted: glory::Bond<Option<bool>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CardTrackEditContext {
    pub(super) source_strand_id: String,
}

fn canonicalized_edit_target(
    previous: &str,
    next: &str,
    aliases: &BTreeMap<String, String>,
) -> bool {
    !previous.is_empty()
        && previous != next
        && resolve_event_derived_target_alias(aliases, previous) == next
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SuspendedTrackEdit {
    pub(super) scope: CardEditScope,
    pub(super) synthesis: String,
    pub(super) synthesis_target_id: Option<String>,
}

/// Preserve Synthesis drafts when switching cards. Summary / Calendar edits
/// target `metadata.*` and are unaffected.
pub(super) fn suspend_track_edit(
    scope: CardEditScope,
    synthesis: String,
    synthesis_target_id: Option<String>,
) -> Option<SuspendedTrackEdit> {
    (scope == CardEditScope::Synthesis).then_some(SuspendedTrackEdit {
        scope,
        synthesis,
        synthesis_target_id,
    })
}

/// Keep a content-editing session attached to the visible content tab. Drafts
/// live in separate signals, so moving between Description and Synthesis can
/// reveal the matching editor without discarding either draft. Summary and
/// Calendar forms are independent of the content tabs and remain untouched.
pub(super) fn content_edit_scope_for_tab(
    editing: bool,
    current_scope: CardEditScope,
    tab: CardDetailContentTab,
) -> Option<CardEditScope> {
    if !editing
        || !matches!(
            current_scope,
            CardEditScope::Description | CardEditScope::Synthesis
        )
    {
        return None;
    }

    match tab {
        CardDetailContentTab::Description => Some(CardEditScope::Description),
        CardDetailContentTab::Synthesis => Some(CardEditScope::Synthesis),
        CardDetailContentTab::Discussion => None,
    }
}

fn card_owned_agent_rows(
    joined_members: Option<&BTreeSet<arkret_sdk::ActorId>>,
    inventory: &BTreeMap<String, String>,
    station: &arkret_sdk::DidCoreId,
) -> Vec<(String, String)> {
    // Display roster pages are demand-loaded. Only the complete verified
    // current cut can enumerate joined owned Agents independently of them.
    let Some(joined_members) = joined_members else {
        return Vec::new();
    };
    let mut agents = inventory
        .iter()
        .filter_map(|(principal, slug)| {
            let principal = arkret_sdk::DidCoreId::new(principal.clone()).ok()?;
            let joined_actor = joined_members.iter().find(|actor| {
                actor.as_account_id().is_some_and(|account| {
                    account.principal_id == principal && account.station_id == *station
                })
            })?;
            Some((joined_actor.to_string(), slug.clone()))
        })
        .collect::<Vec<_>>();
    agents.sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(&right.0)));
    agents
}

#[cfg(test)]
mod edit_identity_tests;

#[derive(Clone)]
struct Detail {
    app: Rc<InksonContext>,
    context: CardDetailContext,
    c: KanbanController,
    card: Cage<Option<KanbanCard>>,
    mentions: Cage<Option<crate::views::chat::MentionInsertRequest>>,
    agents: crate::presentation::widgets::Resource<BTreeMap<String, String>>,
    modes: glory::Bond<crate::views::chat::agent_modes::Modes>,
    probe: glory::Bond<crate::views::secure_send::ScopeSendProbe>,
}
impl Detail {
    fn writable_card(&self) -> Option<KanbanCard> {
        let current = self.c.selected_card.get()?;
        let displayed = self.card.get()?;
        (current.primary_strand_id == displayed.primary_strand_id
            && card_detail_write_ready(&current))
        .then_some(current)
    }

    fn save_ready(&self, scope: &Scope) -> glory::Bond<bool> {
        let detail = self.clone();
        scope.bond(move || {
            !detail.c.card_detail_saving.get()
                && detail.writable_card().is_some()
                && detail.probe.get().accepts_submission_intent()
        })
    }

    fn close(&self) {
        let c = self.c;
        c.selected_card.revise(|value| *value = None);
        c.editing_card_detail.revise(|value| *value = false);
        c.card_detail_actions_open.revise(|value| *value = false);
        self.app.replace_route(kanban_card_detail_board_route(
            &self.context.selected_realm_id,
            c.selected_board.get_untracked().as_ref(),
        ));
    }
    fn tab(&self, tab: CardDetailContentTab) {
        let c = self.c;
        if let Some(scope) = content_edit_scope_for_tab(
            c.editing_card_detail.get_untracked(),
            c.card_edit_scope.get_untracked(),
            tab,
        ) {
            c.card_edit_scope.revise(|value| *value = scope);
        }
        c.card_detail_tab.revise(|value| *value = tab);
        if tab == CardDetailContentTab::Discussion
            && let Some(card) = c.selected_card.get_untracked()
        {
            c.card_detail_discussion_mounted_for
                .revise(|value| *value = Some(card.primary_strand_id));
        }
        replace_card_detail_tab_query(self.app.clone(), tab);
    }
    fn begin(&self, scope: CardEditScope, entry: Option<CardSynthesisTrackEntry>) {
        let c = self.c;
        let Some(current) = c.selected_card.get_untracked() else {
            return;
        };
        if !card_detail_edit_ready(&current) {
            return;
        }
        prepare_selected_card_for_edit(c.selected_card);
        c.apply_card_detail_draft(card_detail_draft_from_card(&current));
        if scope == CardEditScope::Synthesis {
            c.card_edit_synthesis.revise(|v| {
                *v = entry
                    .as_ref()
                    .map(|entry| entry.body.clone())
                    .unwrap_or_default()
            });
            c.card_edit_synthesis_target_id
                .revise(|v| *v = entry.map(|entry| entry.id));
        }
        c.card_edit_scope.revise(|v| *v = scope);
        c.card_detail_edit_status.revise(|v| v.clear());
        c.editing_card_detail.revise(|v| *v = true);
        c.card_detail_actions_open.revise(|v| *v = false);
    }
    fn cancel(&self) {
        let c = self.c;
        let Some(current) = c.selected_card.get_untracked() else {
            return;
        };
        reset_card_detail_edit(&current, c);
    }
    fn save(&self) {
        let c = self.c;
        if c.card_detail_saving.get_untracked() {
            return;
        }
        let Some(current) = self.writable_card() else {
            c.card_detail_edit_status.revise(|status| {
                *status = "Waiting for the current card before saving...".to_owned();
            });
            return;
        };
        let app = self.app.clone();
        let context = self.context.clone();
        let entries = context.synthesis_entries.get_untracked();
        let secure = context.selected_scope_security_encrypted.get_untracked();
        c.card_detail_saving.revise(|saving| *saving = true);
        let window = app.clone();
        spawn_write(window, async move {
            save_card_detail_edit(
                app.clone(),
                app.base_url.get_untracked(),
                app.token,
                context.selected_realm_id,
                context.principal_id.to_string(),
                context.device_id.to_string(),
                current,
                entries,
                secure,
                None,
                c.card_edit_scope,
                c.card_edit_title,
                c.card_edit_description,
                c.card_edit_body,
                c.card_edit_synthesis,
                c.card_edit_synthesis_target_id,
                c.card_edit_labels,
                c.card_edit_assignee,
                c.card_edit_due,
                c.editing_card_detail,
                c.card_detail_actions_open,
                c.card_detail_edit_status,
                c.selected_card,
                app.state_store.clone(),
                c.board_status,
            )
            .await;
            let _ = c.card_detail_saving.try_revise(|saving| *saving = false);
        });
    }
    fn due(&self, value: String) {
        let c = self.c;
        if c.card_detail_saving.get_untracked() {
            return;
        }
        let Some(current) = c.selected_card.get_untracked() else {
            return;
        };
        let app = self.app.clone();
        let context = self.context.clone();
        let window = app.clone();
        c.card_detail_saving.revise(|saving| *saving = true);
        spawn_write(window, async move {
            let _ = save_card_due_edit(
                app.clone(),
                app.base_url.get_untracked(),
                app.token,
                context.selected_realm_id,
                context.principal_id.to_string(),
                context.device_id.to_string(),
                current,
                value,
                context.selected_scope_security_encrypted.get_untracked(),
                c.due_picker_open,
                c.due_edit_status,
                c.selected_card,
                app.state_store.clone(),
                c.board_status,
            )
            .await;
            let _ = c.card_detail_saving.try_revise(|saving| *saving = false);
        });
    }
    fn calendar(&self) {
        let c = self.c;
        if c.card_detail_saving.get_untracked() {
            return;
        }
        let Some(current) = c.selected_card.get_untracked() else {
            return;
        };
        let calendar = c.card_edit_calendar.get_untracked();
        #[cfg(any(
            feature = "spec-conformance",
            all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test")
        ))]
        tracing::warn!(
            phase = "calendar_draft_shape",
            start_len = calendar.start.len(),
            end_len = calendar.end.len(),
            all_day = calendar.all_day,
            "calendar editor submission boundary"
        );
        let app = self.app.clone();
        let context = self.context.clone();
        let window = app.clone();
        c.card_detail_saving.revise(|saving| *saving = true);
        spawn_write(window, async move {
            let _ = save_card_calendar_edit(
                app.clone(),
                app.base_url.get_untracked(),
                app.token,
                context.selected_realm_id,
                context.principal_id.to_string(),
                context.device_id.to_string(),
                current,
                calendar,
                context.selected_scope_security_encrypted.get_untracked(),
                c.editing_card_detail,
                c.card_detail_actions_open,
                c.card_detail_edit_status,
                c.selected_card,
                app.state_store.clone(),
                c.board_status,
            )
            .await;
            let _ = c.card_detail_saving.try_revise(|saving| *saving = false);
        });
    }
    fn assignees(&self) {
        let c = self.c;
        let Some(current) = c.selected_card.get_untracked() else {
            return;
        };
        if dispatch_card_assignees_update(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.context.selected_realm_id.clone(),
            self.context.principal_id.to_string(),
            current,
            c.assignee_selected_actor_ids.get_untracked(),
            c.selected_card,
            self.app.state_store.clone(),
            c.board_status,
            c.assignee_edit_status,
        ) {
            c.assignee_picker_open.revise(|v| *v = false);
            c.assignee_filter.revise(String::clear);
        }
    }
    fn observed_position(&self) -> Option<(String, String, StrandPositionExpectation)> {
        let card = self.c.selected_card.get()?;
        let board = self.c.selected_board.get()?;
        let rows = self.c.lifecycle_strand_projection.get();
        let view = rows.iter().find(|row| {
            row.strand_id == card.id
                && row.board_space_id.as_deref() == Some(board.as_str())
                && row.rank.as_deref() == Some(&card.rank)
        })?;
        Some((
            board.to_string(),
            card.id,
            StrandPositionExpectation::At {
                list_space_id: view.list_space_id.clone()?,
                rank: card.rank,
            },
        ))
    }
    fn clear_position(&self) {
        let Some((board, id, current)) = self.observed_position() else {
            return;
        };
        submit_strand_position_move(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.context.selected_realm_id.clone(),
            board,
            self.context.principal_id.to_string(),
            id,
            arkret_wire::event_kind_str::STRAND_MOVE,
            current,
            StrandPositionEffect::Clear,
            self.app.state_store.clone(),
            self.c.board_status,
        );
        self.close();
    }
    fn lifecycle(&self, target: StrandLifecycleState) {
        let Some(card) = self.c.selected_card.get_untracked() else {
            return;
        };
        if !card_detail_edit_ready(&card)
            || !matches!(
                (card.lifecycle, target),
                (StrandLifecycleState::Active, StrandLifecycleState::Archived)
                    | (StrandLifecycleState::Archived, StrandLifecycleState::Active)
            )
        {
            return;
        }
        dispatch_strand_lifecycle(
            self.app.clone(),
            self.app.base_url.get_untracked(),
            self.app.token,
            self.context.selected_realm_id.clone(),
            self.context.principal_id.to_string(),
            card.id,
            target,
            self.app.state_store.clone(),
            self.c.board_status,
        );
        self.close();
    }
    fn mention(&self, actor: arkret_sdk::AccountId, agent: bool) {
        self.tab(CardDetailContentTab::Discussion);
        self.mentions
            .revise(|v| *v = Some(crate::views::chat::MentionInsertRequest::new(actor, agent)));
    }
}
pub(super) fn card_detail(
    scope: &Scope,
    app: Rc<InksonContext>,
    c: KanbanController,
    context: CardDetailContext,
) -> View {
    let agents = {
        let app = app.clone();
        crate::presentation::widgets::resource(scope, move || {
            let base = app.base_url.get();
            let credential = app.token.get();
            let _ = app.owned_agents_rev.get();
            async move {
                if credential.trim().is_empty() {
                    return Err("authenticated Agent inventory is unavailable".into());
                }
                with_authed_sdk_client(&base, credential, |http| async move {
                    let response = garth::agent_runtime::owned_agents(&http).await?;
                    Ok(crate::views::agents::mentionable_owned_agent_slugs(
                        response,
                    ))
                })
                .await
                .map_err(|error| error.display())
            }
        })
    };
    let key = {
        let app = app.clone();
        let context = context.clone();
        let agents = agents.clone();
        scope.bond(move || {
            let inventory = agents
                .data
                .get()
                .and_then(|result| result.ok())
                .unwrap_or_default();
            let credential = app.token.get();
            let _ = app.state_revision.get();
            let sync_ready = crate::app::account_sync_ready(&app.sync_cursor.get());
            app.state_store.read(|store| {
                let joined = store
                    .complete_joined_member_hint_for_realm(&context.selected_realm_id)
                    .ok()
                    .flatten();
                let accounts = crate::operation::authoring_station_id()
                    .ok()
                    .map(|station| {
                        card_owned_agent_rows(joined.as_ref(), &inventory, &station)
                            .into_iter()
                            .filter_map(|(actor, _)| {
                                serde_json::from_str::<arkret_sdk::ActorId>(&actor).ok()
                            })
                            .filter_map(|actor| actor.as_account_id().cloned())
                            .collect()
                    })
                    .unwrap_or_default();
                crate::views::chat::agent_modes::AgentModeReadKey {
                    base: app.base_url.get_untracked(),
                    authority: context.authority.clone(),
                    realm: context.selected_realm_id.clone(),
                    credential: credential.clone(),
                    session_epoch: crate::identity::device_directory::session_cache_epoch(),
                    sync_ready,
                    ready: store.current_product_view_ready(&context.selected_realm_id),
                    complete: store.current_product_view().is_some_and(|view| {
                        view.realm_id == context.selected_realm_id && view.complete_cut
                    }),
                    reset: store.current_reset_required(),
                    head: arkret_sdk::RealmId::new(context.selected_realm_id.clone())
                        .ok()
                        .and_then(|realm_id| {
                            store
                                .verified_commit_stream_cursor(&arkret_sdk::StreamRef::Realm {
                                    realm_id,
                                })
                                .ok()
                                .flatten()
                        }),
                    accounts,
                }
            })
        })
    };
    let modes = crate::views::chat::agent_modes::agent_modes(
        scope,
        app.clone(),
        key.into(),
        "card_members",
    );
    let probe = crate::views::secure_send::scope_send_probe(
        scope,
        app.clone(),
        glory::Vary::from(
            arkret_sdk::RealmId::new(context.selected_realm_id.clone())
                .ok()
                .map(|realm_id| arkret_sdk::ScopeRef::Realm { realm_id }),
        ),
        glory::Vary::from(context.device_id.clone()),
    );
    let retained = retained_card(scope, app.clone(), c.selected_card, &context);
    let detail = Detail {
        card: retained,
        app: app.clone(),
        context,
        c,
        mentions: scope.cage(None),
        agents,
        modes,
        probe,
    };
    {
        let app = app.clone();
        scope.effect(move || {
            let next = CardTrackEditContext {
                source_strand_id: retained
                    .get()
                    .map(|card| card.primary_strand_id)
                    .unwrap_or_default(),
            };
            let previous = c.card_edit_context_seen.get_untracked();
            if previous == next {
                return;
            }
            let aliases = app
                .state_store
                .read(|store| event_derived_target_aliases(&store.load().raw_operations));
            if canonicalized_edit_target(
                &previous.source_strand_id,
                &next.source_strand_id,
                &aliases,
            ) {
                c.card_edit_context_seen.revise(|v| *v = next);
                return;
            }
            if c.editing_card_detail.get_untracked() {
                if let Some(edit) = suspend_track_edit(
                    c.card_edit_scope.get_untracked(),
                    c.card_edit_synthesis.get_untracked(),
                    c.card_edit_synthesis_target_id.get_untracked(),
                ) && !previous.source_strand_id.is_empty()
                {
                    c.suspended_shared_track_edits
                        .revise(|edits| edits.insert(previous.source_strand_id, edit));
                }
                c.editing_card_detail.revise(|v| *v = false);
                c.card_detail_actions_open.revise(|v| *v = false);
                c.card_detail_edit_status.revise(|v| v.clear());
                c.card_edit_synthesis_target_id.revise(|v| *v = None);
            }
            let suspended = c
                .suspended_shared_track_edits
                .revise(|edits| edits.remove(&next.source_strand_id));
            c.card_edit_context_seen.revise(|v| *v = next);
            if let Some(edit) = suspended {
                c.card_edit_scope.revise(|v| *v = edit.scope);
                c.card_edit_synthesis.revise(|v| *v = edit.synthesis);
                c.card_edit_synthesis_target_id
                    .revise(|v| *v = edit.synthesis_target_id);
                c.editing_card_detail.revise(|v| *v = true);
            }
        });
    }
    let target = card_detail_target(scope, retained);
    let authority = detail.context.authority.clone();
    let device = detail.context.device_id.clone();
    let realm = detail.context.selected_realm_id.clone();
    let target = scope.bond(move || {
        target
            .get()
            .map(|(id, strand)| (authority.clone(), device.clone(), realm.clone(), id, strand))
    });
    crate::presentation::widgets::reactive_distinct(target, move |scope, target| {
        let Some((_, _, _, id, strand)) = target else {
            return empty();
        };
        match retained
            .get_untracked()
            .filter(|card| card.id == id && card.primary_strand_id == strand)
        {
            Some(card) => detail_surface(scope, detail.clone(), card),
            None => empty(),
        }
    })
}

fn retained_card(
    scope: &Scope,
    app: Rc<InksonContext>,
    selected: Cage<Option<KanbanCard>>,
    context: &CardDetailContext,
) -> Cage<Option<KanbanCard>> {
    let retained = scope.cage(None::<KanbanCard>);
    let authority = context.authority.clone();
    let device = context.device_id.clone();
    let realm = context.selected_realm_id.clone();
    scope.effect(move || {
        let active = app.active_account.get();
        let route = app.route.get();
        let _ = app.state_revision.get();
        let current = selected.get();
        let route_realm = match &route {
            Route::KanbanTask { realm_id, .. } | Route::KanbanBoardTask { realm_id, .. } => {
                Some(realm_id.as_str())
            }
            _ => None,
        };
        let target = route_card_strand_id(&route);
        let same_account = active
            .as_ref()
            .is_some_and(|active| active.authority == authority && active.device_id == device);
        let denied = app
            .state_store
            .read(|store| store.account_scope_read_denied(&realm));
        let next = if same_account && route_realm == Some(realm.as_str()) && !denied {
            target.and_then(|target| {
                let aliases = app
                    .state_store
                    .read(|store| event_derived_target_aliases(&store.load().raw_operations));
                let target = resolve_event_derived_target_alias(&aliases, &target);
                let matches = |card: &KanbanCard| {
                    resolve_event_derived_target_alias(&aliases, &card.id) == target
                        || resolve_event_derived_target_alias(&aliases, &card.primary_strand_id)
                            == target
                };
                current
                    .filter(|card| matches(card))
                    .or_else(|| retained.get_untracked().filter(|card| matches(card)))
            })
        } else {
            None
        };
        if retained.get_untracked() != next {
            retained.revise(|value| *value = next);
        }
    });
    retained
}

fn card_detail_target(
    scope: &Scope,
    selected: Cage<Option<KanbanCard>>,
) -> glory::Bond<Option<(String, String)>> {
    scope.bond(move || selected.get().map(|card| (card.id, card.primary_strand_id)))
}
fn discussion_suspended(
    scope: &Scope,
    selected: Cage<Option<KanbanCard>>,
    strand: String,
) -> glory::Bond<bool> {
    scope.bond(move || {
        selected.get().is_none_or(|card| {
            card.primary_strand_id != strand || !card_discussion_target_ready(&card)
        })
    })
}

fn icon(
    scope: &Scope,
    detail: &Detail,
    key: &str,
    label: &str,
    name: &str,
    handler: impl FnMut() + 'static,
) -> View {
    Box::new(
        sapid::button()
            .unstyled()
            .class(format!(
                "card-detail-header-button card-detail-icon-button {key}"
            ))
            .name(detail.app.translated(scope, label))
            .fill(crate::components::ui_icon(name))
            .on_press(handler),
    )
}
mod contents;
use contents::{detail_surface, render_body};
mod synthesis;
use synthesis::narrative;
fn sidebar_view(scope: &Scope, detail: Detail, card: KanbanCard) -> View {
    let c = detail.c;
    let displayed = detail.card;
    let app = detail.app.clone();
    let panel_detail = detail.clone();
    let data = scope.bond(move || {
        let revision = app.state_revision.get();
        let epoch = app.realm_live_epoch.get();
        let card = displayed.get().unwrap_or_else(|| card.clone());
        let (realm, rows) = panel_detail.app.state_store.read(|store| {
            let loaded = store.load();
            let projection = loaded
                .realm_tree_projections
                .get(&panel_detail.context.selected_realm_id);
            (
                member_roster_realm_context(
                    &panel_detail.context.selected_realm_id,
                    &panel_detail.context.projection_realm_id,
                    projection,
                ),
                card_member_roster(store, &panel_detail.context.selected_realm_id),
            )
        });
        (revision, epoch, card, realm, rows)
    });
    let selected = scope.bond(move || match c.card_detail_sidebar_tab.get() {
        CardDetailSidebarTab::Details => "details".to_owned(),
        CardDetailSidebarTab::Members => "members".to_owned(),
    });
    let details_label = detail.app.translated(scope, "kanban.ui.details");
    let member_context = detail.app.clone();
    let members_label = scope.bond(move || {
        let _ = member_context.locale.get();
        crate::i18n::tr_args(
            "kanban.ui.member_count",
            &[("count", data.get().4.len().to_string())],
        )
    });
    let details = detail.clone();
    let members = detail.clone();
    let content: View = Box::new(
        sapid::tabs(format!("card-sidebar-{}", scope.id().slot()))
            .unstyled()
            .class("card-detail-sidebar-content")
            .value(selected)
            .content_policy(sapid::ContentPolicy::Unmount)
            .on_value_change(move |next| {
                c.card_detail_sidebar_tab.revise(|tab| {
                    *tab = if next == "members" {
                        CardDetailSidebarTab::Members
                    } else {
                        CardDetailSidebarTab::Details
                    };
                })
            })
            .tab(sapid::tab("details").label(details_label).content(move || {
                let detail = details.clone();
                reactive(data, move |scope, (_, _, card, realm, rows)| {
                    details_fields(scope, detail.clone(), card, realm, rows)
                })
            }))
            .tab(sapid::tab("members").label(members_label).content(move || {
                let detail = members.clone();
                reactive(data, move |scope, (_, _, card, realm, rows)| {
                    member_list(scope, detail.clone(), card, realm, rows)
                })
            })),
    );
    Box::new(
        glory::prelude::view()
            .class("card-detail-sidebar")
            .style(scope.bond(move || {
                if c.card_detail_sidebar_visible.get() {
                    glory::style::Style::new()
                } else {
                    glory::style::Style::new().display(glory::style::Display::None)
                }
            }))
            .fill(content),
    )
}
fn side_field(label: &str, body: View) -> View {
    Box::new(glory::ui::group().fill(vec![
        Box::new(glory::ui::view().document_part(glory::render::DocumentPart::Term)
            .class("card-detail-field-label").fill(plain(crate::i18n::tr(label)))) as View,
        Box::new(glory::ui::view().document_part(glory::render::DocumentPart::Definition)
            .class("card-detail-field-value").fill(body)) as View,
    ]))
}

fn assignee_avatar(
    scope: &Scope,
    app: Rc<InksonContext>,
    actor: &arkret_sdk::ActorId,
    label: &str,
) -> View {
    crate::components::generated_avatar::identity_avatar_inline(
        scope,
        app,
        crate::components::IdentityAvatarProps {
            seed: actor.to_string(),
            alt_text: label.to_owned(),
            blob_ref: None,
            class: "avatar-img assignee-avatar".into(),
            test_id: None,
        },
    )
}

pub(super) fn inline_label(class: &str, value: impl Into<glory::Vary<String>>) -> View {
    Box::new(glory::ui::text().class(class.to_owned()).content(value))
}

fn strand_identity(scope: &Scope, strand: &str) -> View {
    let identity =
        match glory::render::SemanticId::new(format!("card-strand-{}", scope.id().slot())) {
            Ok(id) => id,
            Err(error) => {
                scope.report_error(error);
                return empty();
            }
        };
    Box::new(
        glory::ui::view()
            .role(glory::render::Role::Group)
            .class("card-detail-strand-identity")
            .semantics(Some(Box::new(glory::render::Semantics {
                described_by: Some(identity.clone()),
                ..Default::default()
            })))
            .fill((
                glory::ui::text()
                    .kind(glory::render::TextKind::Paragraph)
                    .class("card-detail-field-code")
                    .content(short_protocol_id(strand)),
                glory::ui::text()
                    .class("sr-only")
                    .content(strand.to_owned())
                    .semantics(Some(Box::new(glory::render::Semantics {
                        id: Some(identity),
                        ..Default::default()
                    }))),
            )),
    )
}

mod fields;
use fields::details_fields;
mod calendar;
use calendar::{calendar_editor, calendar_view};
mod members;
use members::member_list;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod production_retention_tests;
