use super::snapshot::ChatSnapshot;
use super::*;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod lifetime_tests;

pub(super) fn target(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    props: ChatPanelProps,
    account: crate::config::ActiveAccountContext,
    controller: ChatController,
    available: Cage<bool>,
) -> View {
    let demand_store = context.state_store.clone();
    let demand_account = account.authority.clone();
    let demand_realm = props.selected_realm_id.clone();
    scope.effect(move || {
        let strands = arkret_sdk::StrandId::new(controller.selected_channel.get())
            .ok()
            .into_iter()
            .collect();
        demand_store.read(|store| {
            store.set_product_current_demand(
                &demand_account,
                &demand_realm,
                Some(strands),
                Vec::new(),
            )
        });
    });
    let demand_store = context.state_store.clone();
    let demand_account = account.authority.clone();
    let demand_realm = props.selected_realm_id.clone();
    scope
        .on_cleanup(move || {
            demand_store.read(|store| {
                store.set_product_current_demand(&demand_account, &demand_realm, None, Vec::new())
            })
        })
        .unwrap_or_else(|error| scope.report_error(error));
    let basis = timeline_projection::timeline_projection_basis(
        scope,
        context.clone(),
        props.selected_realm_id.clone().into(),
    );
    let private = sidecar_projection::sidecar_timeline_projection(
        scope,
        context.state_store.clone(),
        basis,
        account.authority.clone(),
        account.device_id.clone(),
        props.selected_realm_id.clone(),
        crate::identity::device_directory::session_cache_epoch(),
    );
    let ordinary = timeline_projection::ordinary_timeline_projection(
        scope,
        context.state_store.clone(),
        basis,
        controller.messages,
        account.principal_id().to_string(),
        account.authority.clone(),
        account.device_id.clone(),
        crate::identity::device_directory::session_cache_epoch(),
    );
    let merged = scope.bond(move || {
        let mut rows = ordinary.get();
        merge_chat_messages(&mut rows, private.get().messages);
        rows
    });
    let visible_context = context.clone();
    let visible_props = props.clone();
    let visible_authority = account.authority.clone();
    let focus = context.notification_focus;
    let thread_target = scope.bond({
        let ctx = context.clone();
        move || {
            let (route, target) = ctx.notification_focus.get()?;
            if route != ctx.route.get() {
                return None;
            }
            let message = arkret_sdk::MessageId::new(target).ok()?;
            crate::navigation_notifications::message_thread_root(
                &ctx.snapshot(),
                &message.event_id(),
            )
        }
    });
    let display_clock = scope.cage(0u64);
    let projected = scope.bond(move || {
        let _ = display_clock.get();
        let _ = basis.get();
        let private = private.get();
        let projections = private.current.clone().unwrap_or_default();
        let strand = controller.selected_channel.get();
        let sidecar = super::snapshot::active_sidecar(
            &visible_context,
            &visible_props,
            &visible_authority,
            &strand,
        );
        let mut rows = project_visible_messages(
            &merged.get(),
            &strand,
            &visible_props.selected_realm_id,
            sidecar
                .as_ref()
                .map(|session| session.source_strand_id.as_str()),
            &projections,
            private.current.is_ok(),
        );
        let deadline = visible_context.state_store.read(|store| {
            timeline_projection::project_member_rows(
                store,
                &visible_authority,
                &visible_props.selected_realm_id,
                &mut rows,
                arkret_canonical::Timestamp::now(),
            )
        });
        if let Some(root) = thread_target.get() {
            let snapshot = visible_context.snapshot();
            rows.retain(|row| {
                row.matches_id_or_protocol(root.as_str())
                    || row.protocol_content.as_ref().is_some_and(|original| {
                        crate::navigation_notifications::message_thread_root(
                            &snapshot,
                            &original.source,
                        )
                        .as_ref()
                            == Some(&root)
                    })
                    || row.reply_to.as_deref() == Some(root.as_str())
            });
        }
        (rows, deadline)
    });
    let visible = scope.bond(move || projected.get().0);
    let _expiry = crate::presentation::widgets::resource(scope, move || {
        let deadline = projected.get().1;
        async move {
            if let Some(deadline) = deadline {
                while let Ok(remaining) =
                    std::time::Duration::try_from(deadline - arkret_canonical::Timestamp::now())
                {
                    crate::runtime_helpers::sleep_for(
                        remaining.min(std::time::Duration::from_secs(60)),
                    )
                    .await;
                }
                display_clock.revise(|tick| *tick = tick.wrapping_add(1));
            }
            Ok(())
        }
    });
    let send_realm = props.selected_realm_id.clone();
    let send_scope = scope.bond(move || {
        let selected = controller.selected_channel.get();
        controller
            .channels
            .get()
            .iter()
            .find(|channel| channel.strand_id == selected)
            .and_then(|channel| channel.effective_scope(&send_realm))
    });
    let probe = crate::views::secure_send::scope_send_probe(
        scope,
        context.clone(),
        send_scope.into(),
        account.device_id.clone().into(),
    );
    let snapshot_context = context.clone();
    let snapshot_props = props.clone();
    let snapshot_account = account.clone();
    let before_modes = scope.bond(move || {
        super::snapshot::snapshot(
            &snapshot_context,
            &snapshot_props,
            controller,
            &snapshot_account,
            private,
            merged,
            visible,
            probe.get(),
        )
    });
    let mode_key = scope.bond(move || before_modes.with(|projection| projection.mode_key.clone()));
    let modes = agent_modes::agent_modes(
        scope,
        context.clone(),
        mode_key.into(),
        if props.embedded {
            "embedded_chat_composer"
        } else if props.direct_mode {
            "direct_chat_composer"
        } else {
            "realm_chat_composer"
        },
    );
    let snapshot = scope.bond(move || before_modes.get().with_modes(modes.get()));
    let close_context = context.clone();
    let close_realm = props.selected_realm_id.clone();
    let close_account = account.clone();
    scope.effect(move || {
        let projection = private.get();
        if projection.closes.is_empty() {
            return;
        }
        let context = close_context.clone();
        let realm = close_realm.clone();
        let account = close_account.clone();
        let credential = context.token.get();
        let base = context.base_url.get();
        let store = context.state_store.clone();
        super::task::chat_task(context.clone(), async move {
            if drive_sidecar_completion_closes(
                context,
                base,
                credential,
                account.authority,
                account.device_id,
                realm,
                store,
                projection.closes,
                projection.close_cut,
            )
            .await
            .is_err()
            {
                tracing::warn!(
                    "Sidecar completion close is awaiting verified recovery or durable submission"
                );
            }
        });
    });
    let sidecar_pending = controller.sidecar_route_pending;
    let composer_context = context.clone();
    let composer_props = props.clone();
    let composer_account = account.clone();
    let composer = scope.bond(move || {
        let snapshot = snapshot.get();
        let selected = controller.selected_channel.get();
        let sidecar = super::snapshot::active_sidecar(
            &composer_context,
            &composer_props,
            &composer_account.authority,
            &selected,
        );
        composer::ChatComposerContext {
            sidecar_route_pending: sidecar_pending,
            selected_channel_info: snapshot.selected_channel_info,
            authority: composer_account.authority.clone(),
            did: composer_account.did().clone(),
            principal_id: composer_account.principal_id().clone(),
            account_display_label: snapshot.account_display_label,
            participants: snapshot.composer_participants,
            selected_realm_id: composer_props.selected_realm_id.clone(),
            device_id: composer_account.device_id.clone(),
            selected_channel_security_encrypted: snapshot.selected_channel_security_encrypted,
            selected_realm_pending_mls_binding: snapshot.selected_realm_pending_mls_binding,
            selected_realm_pending_mls_binding_reason: snapshot
                .selected_realm_pending_mls_binding_reason,
            send_readiness_checking: snapshot.send_readiness_checking,
            active_sidecar_session: sidecar,
            sidecar_send_block_reason: snapshot.sidecar_send_block_reason,
            public_agent_ids: snapshot.public_agent_ids,
            interaction_modes: snapshot.interaction_modes_snapshot,
            mention_insert_request: composer_props.mention_insert_request,
            mentions_enabled: composer::chat_mentions_enabled(composer_props.direct_mode),
            token: composer_context.token,
            frontier_state: composer_context.frontier_state,
        }
    });
    // Index visible aliases only. Replies must never recover a hidden row or
    // retain a plaintext copy after a grant has been withdrawn.
    let reply_lookup = scope.bond(move || {
        visible.with(|rows| {
            let mut index = std::collections::HashMap::with_capacity(rows.len());
            for (i, row) in rows.iter().enumerate() {
                index.entry(row.id.clone()).or_insert(i);
                if let Some(id) = &row.protocol_message_id {
                    index.entry(id.clone()).or_insert(i);
                }
            }
            Rc::new(index)
        })
    });
    let poll_lookup = scope.bond(move || {
        controller
            .poll_cards
            .with(|cards| Rc::new(timeline_surface::PollLookup::new(cards)))
    });
    let receipt_context = context.clone();
    let receipt_realm = props.selected_realm_id.clone();
    let receipt_authority = account.authority.clone();
    let receipt_props = props.clone();
    let receipt_policy = scope.bond(move || {
        let _ = receipt_context.state_revision.get();
        let _ = receipt_context.realm_live_epoch.get();
        let selected = controller.selected_channel.get();
        let sidecar = super::snapshot::active_sidecar(
            &receipt_context,
            &receipt_props,
            &receipt_authority,
            &selected,
        );
        let strand = sidecar.as_ref().map_or(selected.as_str(), |session| {
            session.source_strand_id.as_str()
        });
        receipt_context.state_store.read(|store| {
            let display = chat_visible_read_receipt_should_display(store, strand, &receipt_realm);
            let policy = arkret_sdk::RealmId::new(receipt_realm.clone())
                .ok()
                .and_then(|id| {
                    store
                        .current_read_receipt_policy(&arkret_sdk::ScopeRef::realm(id))
                        .ok()
                });
            (display, policy)
        })
    });
    let timeline_context = context.clone();
    let timeline_props = props.clone();
    let timeline_account = account.clone();
    let timeline = scope.bond(move || {
        let snapshot = snapshot.get();
        let private = private.get();
        let selected = controller.selected_channel.get();
        let sidecar = super::snapshot::active_sidecar(
            &timeline_context,
            &timeline_props,
            &timeline_account.authority,
            &selected,
        );
        timeline_surface::ChatTimelineContext {
            embedded: timeline_props.embedded,
            available,
            visible_messages: visible,
            reply_lookup,
            poll_lookup,
            receipt_policy,
            private_sidecar_event_ids: private.private_event_ids,
            authority: timeline_account.authority.clone(),
            principal_id: timeline_account.principal_id().clone(),
            account_display_label: snapshot.account_display_label,
            participants: snapshot.participants_for_messages,
            selected_realm_id: timeline_props.selected_realm_id.clone(),
            selected_channel_id: sidecar
                .as_ref()
                .map(|session| session.source_strand_id.clone())
                .unwrap_or(selected),
            sidecar_active: sidecar.is_some(),
            direct_mode: timeline_props.direct_mode,
            device_id: timeline_account.device_id.clone(),
            base_url: timeline_context.base_url.get(),
            focus_message_id: timeline_props.focus_message_id.clone(),
            blocked_actor_ids: timeline_context.state_store.read(|store| {
                crate::account_data::blocked_message_actor_ids(&store.client_blocklist())
            }),
            selected_channel_security_encrypted: snapshot.selected_channel_security_encrypted,
            channels_empty: snapshot.channels_empty,
            visible_message_count: visible.with(Vec::len),
            loading: snapshot.discussion_feed_loading,
            token: timeline_context.token,
            frontier_state: timeline_context.frontier_state,
        }
    });
    let right_panel = scope.cage(None::<DiscussionSidePanel>);
    if props.route_pinned && !props.embedded && !props.direct_mode {
        let route = Route::ChatThread {
            realm_id: props.selected_realm_id.clone(),
            strand_id: controller.selected_channel.get_untracked(),
        };
        context.on_navigation_panel(
            scope,
            route,
            crate::presentation::NavigationPanel::ChatSettings,
            move || {
                right_panel.revise(|value| *value = Some(DiscussionSidePanel::Settings));
            },
        );
    }
    let effect_context = context.clone();
    let effect_props = props.clone();
    let effect_account = account.clone();
    let queries =
        crate::presentation::widgets::reactive_distinct(available, move |scope, ready| {
            if !ready {
                return crate::presentation::widgets::empty();
            };
            effects::chat_effects(
                scope,
                effects::ChatEffects {
                    context: effect_context.clone(),
                    controller,
                    account: &effect_account,
                    props: &effect_props,
                    ordinary_timeline: ordinary,
                    timeline_basis: basis,
                    live_snapshot: snapshot,
                },
            );
            crate::presentation::widgets::empty()
        });
    let thread_label = context.translated(scope, "attention.full_chat");
    let thread_navigation =
        crate::presentation::widgets::reactive_distinct(thread_target, move |_, root| {
            if root.is_some() {
                Box::new(
                    sapid::button()
                        .unstyled()
                        .class("btn sm thread-return")
                        .label(thread_label)
                        .on_press(move || focus.revise(|value| *value = None)),
                )
            } else {
                crate::presentation::widgets::empty()
            }
        });
    let content = shell(
        scope,
        context,
        props,
        account,
        controller,
        snapshot,
        timeline,
        composer,
        probe,
        right_panel,
        merged,
        available,
    );
    Box::new(view().class("chat-target-regions").fill(vec![
        queries,
        thread_navigation,
        retained_surface(scope, available, content),
    ]))
}

pub(super) fn retained_surface(scope: &Scope, available: Cage<bool>, content: View) -> View {
    Box::new(
        view()
            .class("chat-retained-target")
            .semantics(scope.bond(move || {
                let suspended = !available.get();
                Some(Box::new(glory::render::Semantics {
                    hidden: suspended,
                    inert: suspended,
                    ..Default::default()
                }))
            }))
            .fill(content),
    )
}

fn shell(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    props: ChatPanelProps,
    account: crate::config::ActiveAccountContext,
    controller: ChatController,
    snapshot: Bond<ChatSnapshot>,
    timeline: Bond<timeline_surface::ChatTimelineContext>,
    composer: Bond<composer::ChatComposerContext>,
    probe: Bond<crate::views::secure_send::ScopeSendProbe>,
    right_panel: Cage<Option<DiscussionSidePanel>>,
    all_messages: Bond<Vec<ChatMessage>>,
    available: Cage<bool>,
) -> View {
    use super::native::{block, icon_button};
    use crate::presentation::widgets::{empty, line, paragraph, plain, reactive_distinct};
    let shell_props = props.clone();
    let class = scope.bond(move || {
        let sidecar = snapshot.with(|s| s.sidecar_session.is_some());
        let right = (!shell_props.embedded || sidecar) && right_panel.get().is_some();
        format!(
            "discussion-shell chat-panel{}{}{}{}{}",
            if shell_props.embedded {
                " embedded"
            } else {
                ""
            },
            if shell_props.direct_mode {
                " direct-mode"
            } else {
                ""
            },
            if sidecar { " sidecar-mode" } else { "" },
            if right { "" } else { " right-collapsed" },
            if snapshot.with(|s| s.shared_sync_finished) {
                " initial-sync-complete"
            } else {
                " initial-sync-pending"
            }
        )
    });
    let mut actions = Vec::new();
    let call_picker = if !props.embedded && crate::views::call::media_route_adapter_available() {
        super::call_entry::controls(scope, context.clone(), &props, &mut actions)
    } else {
        empty()
    };
    if !props.embedded {
        actions.push(watch_picker(
            scope,
            context.clone(),
            props.clone(),
            account.authority.clone(),
            controller,
        ));
        actions.push(icon_button(
            "settings",
            "Settings",
            "secondary icon-button discussion-settings-toggle",
            true,
            move || {
                right_panel.revise(|value| {
                    *value = if *value == Some(DiscussionSidePanel::Settings) {
                        None
                    } else {
                        Some(DiscussionSidePanel::Settings)
                    }
                })
            },
        ));
    }
    let embedded = props.embedded;
    let access_available =
        scope.bond(move || !embedded || snapshot.with(|s| s.sidecar_session.is_some()));
    actions.push(reactive_distinct(access_available, move |_, visible| {
        if !visible {
            return empty();
        }
        icon_button(
            "users",
            if embedded {
                "Private access"
            } else {
                "Members"
            },
            "secondary icon-button discussion-users-toggle",
            true,
            move || {
                right_panel.revise(|value| {
                    *value = if *value == Some(DiscussionSidePanel::Users) {
                        None
                    } else {
                        Some(DiscussionSidePanel::Users)
                    }
                })
            },
        )
    }));
    let title = reactive_distinct(
        scope.bond(move || snapshot.with(|s| s.sidecar_security_label.clone())),
        move |scope, sidecar_label| {
            let sidecar = sidecar_label.is_some();
            let mut row = Vec::new();
            if let Some(label) = sidecar_label {
                let class = if label == "E2EE" {
                    "badge success sidecar-security-state"
                } else if label == "Private but not E2EE" {
                    "badge warning sidecar-security-state"
                } else {
                    "badge amber sidecar-security-state"
                };
                row.push(paragraph(class, label));
                row.push(crate::components::ui_icon("bot"));
            }
            row.push(crate::presentation::widgets::heading(
                1,
                "discussion-title",
                scope.bond(move || snapshot.with(|s| s.selected_channel_name.clone())),
            ));
            let mut stack = vec![line("discussion-title-row", row)];
            if sidecar {
                stack.push(paragraph(
                    "muted sidecar-subtitle",
                    "Private AI sidecar · you and eligible Agents in this Realm",
                ));
            }
            block("discussion-title-stack", stack)
        },
    );
    let head = line(
        "discussion-chat-head",
        vec![title, line("discussion-head-actions", actions)],
    );
    let warning = reactive_distinct(
        scope.bond(move || {
            let snapshot = snapshot.get();
            if snapshot.selected_channel_security_encrypted && !snapshot.send_readiness_checking {
                snapshot.selected_realm_pending_mls_binding_reason
            } else {
                None
            }
        }),
        move |_, reason| {
            reason
                .map(|reason| {
                    Box::new(
                        view()
                            .class("event warning-banner epoch-update-required-banner")
                            .role(glory::render::Role::Alert)
                            .fill(plain(reason)),
                    ) as View
                })
                .unwrap_or_else(empty)
        },
    );
    let typing_context = context.clone();
    let typing = scope.bond(move || {
        let actors = controller.typing_actors.get();
        if actors.is_empty() {
            return String::new();
        }
        let names = snapshot.with(|live| {
            controller.presence_labels.with(|labels| {
                typing_context.state_store.read(|store| {
                    actors
                        .iter()
                        .filter(|actor| Some(*actor) != live.self_presence_actor.as_ref())
                        .map(|actor| {
                            display_label_for_actor(
                                store,
                                &live.participants_for_messages,
                                labels,
                                actor,
                            )
                        })
                        .collect::<Vec<_>>()
                })
            })
        });
        if names.is_empty() {
            String::new()
        } else {
            format!("{} is typing…", names.join(", "))
        }
    });
    let outbox_context = context.clone();
    let outbox = reactive_distinct(
        scope.bond(move || {
            (
                controller.is_online.get(),
                controller.queued_outbound_local_operation_ids.get().len(),
            )
        }),
        move |scope, (online, count)| {
            if online && count == 0 {
                return empty();
            };
            Box::new(
                view()
                    .class("chat-outbox-banner")
                    .role(glory::render::Role::Status)
                    .fill((
                        paragraph("chat-outbox-icon", "⏸"),
                        plain(outbox_context.translated(
                            scope,
                            if online {
                                "chat.outbox.flushing"
                            } else {
                                "chat.outbox.offline_banner"
                            },
                        )),
                        paragraph("chat-outbox-count", count.to_string()),
                    )),
            )
        },
    );
    let pinned = scope.bond(move || {
        let messages = all_messages.get();
        controller
            .shared_pins
            .get()
            .iter()
            .filter_map(|pin| {
                messages
                    .iter()
                    .find(|message| {
                        message.pin_saved_target_ref() == pin.target_ref
                            || message.id == pin.target_ref
                    })
                    .map(|message| {
                        (
                            message.id.clone(),
                            message.body.clone(),
                            pin.target_ref.clone(),
                            pin.rank.clone(),
                            SharedPinScope {
                                kind: pin.pin_scope_kind,
                                id: pin.pin_scope_id.clone(),
                            },
                        )
                    })
            })
            .collect::<Vec<_>>()
    });
    let pin_reorder_ctx = context.clone();
    let pin_reorder_realm = props.selected_realm_id.clone();
    let pin_weak = scope.downgrade();
    let pins = reactive_distinct(pinned, move |scope, pins| {
        if pins.is_empty() {
            return empty();
        };
        let ordered_ranks: Vec<String> = pins.iter().map(|(_, _, _, r, _)| r.clone()).collect();
        let count = pins.len();
        block(
            "pinned-bar",
            vec![
                line(
                    "pinned-bar-head",
                    vec![
                        crate::components::ui_icon("pin"),
                        plain(crate::i18n::tr("pinned_bar.title")),
                    ],
                ),
                line(
                    "pinned-bar-list",
                    pins.into_iter()
                        .enumerate()
                        .map(|(index, (id, body, target_ref, expected_rank, pin_scope))| {
                            let label = if body.chars().count() > 40 {
                                format!("{}...", body.chars().take(40).collect::<String>())
                            } else {
                                body
                            };
                            let mut item_children: Vec<View> = vec![Box::new(
                                sapid::button()
                                    .unstyled()
                                    .name(label.clone())
                                    .class("secondary pinned-bar-item")
                                    .fill(group().fill((
                                        crate::components::ui_icon("pin"),
                                        text().class("pinned-bar-preview").content(label),
                                    )))
                                    .on(glory::render::EventKind::Activate, move |_| {
                                        controller.status_msg.revise(|value| {
                                            *value = format!("jump to pinned message {id}")
                                        })
                                    }),
                            ) as View];
                            if count > 1 {
                                for (move_up, icon_label, key) in [
                                    (true, "↑", "pinned_bar.move_up"),
                                    (false, "↓", "pinned_bar.move_down"),
                                ] {
                                    let next_rank =
                                        crate::operation::ak_ops::compute_reordered_pin_rank(
                                            &ordered_ranks,
                                            index,
                                            move_up,
                                        );
                                    let can_move = next_rank.is_some();
                                    let ctx = pin_reorder_ctx.clone();
                                    let realm = pin_reorder_realm.clone();
                                    let pin_scope_model = pin_scope.clone();
                                    let target = target_ref.clone();
                                    let expected = expected_rank.clone();
                                    let weak = pin_weak.clone();
                                    item_children.push(Box::new(
                                        sapid::button()
                                            .unstyled()
                                            .class("btn ghost sm pinned-bar-reorder")
                                            .name(ctx.translated(scope, key))
                                            .label(icon_label)
                                            .enabled(can_move)
                                            .on_press(move || {
                                                let Some(rank) = next_rank.clone() else {
                                                    return;
                                                };
                                                let Some(owner) = weak.upgrade() else {
                                                    return;
                                                };
                                                let Ok(wire_scope) =
                                                    crate::views::chat::sdk_pin_scope(
                                                        &pin_scope_model,
                                                    )
                                                else {
                                                    return;
                                                };
                                                let ctx = ctx.clone();
                                                let realm = realm.clone();
                                                let target = target.clone();
                                                let expected = expected.clone();
                                                let generation =
                                                    ctx.session_generation.get_untracked();
                                                let account = ctx.active_account.get_untracked();
                                                let weak = owner.downgrade();
                                                let _ = owner.spawn(async move {
                                                    let actor = crate::app::principal_id_owned(
                                                        ctx.principal_id.get_untracked(),
                                                    );
                                                    let res =
                                                        crate::transport::auth::with_event_submitter(
                                                            &ctx.base_url.get_untracked(),
                                                            ctx.token.get_untracked(),
                                                            |submitter| async move {
                                                                crate::transport::realm_write::reorder_pin(
                                                                    &submitter,
                                                                    &realm,
                                                                    &actor,
                                                                    wire_scope,
                                                                    &target,
                                                                    &rank,
                                                                    Some(&expected),
                                                                )
                                                                .await
                                                            },
                                                        )
                                                        .await;
                                                    if weak.upgrade().is_none()
                                                        || !ctx.session_matches(
                                                            generation, &account,
                                                        )
                                                    {
                                                        return;
                                                    }
                                                    if let Err(err) = res {
                                                        controller.status_msg.revise(|v| {
                                                            *v = err.display()
                                                        });
                                                    }
                                                });
                                            }),
                                    ) as View);
                                }
                            }
                            line("pinned-bar-entry", item_children)
                        })
                        .collect(),
                ),
            ],
        )
    });
    let typing = block(
        "discussion-typing-slot",
        vec![reactive_distinct(typing, move |_, text| {
            if text.is_empty() {
                empty()
            } else {
                paragraph("typing-indicator", text)
            }
        })],
    );
    let bridge_realm = props.selected_realm_id.clone();
    let bridge_context = context.clone();
    let bridge_source = context.clone();
    let bridged = scope.bond(move || {
        let selected = controller.selected_channel.get();
        if all_messages.with(|rows| rows.iter().any(|row| row.strand_id == selected &&
            row.protocol_content.as_ref().is_some_and(|content| content.external_bridge &&
                matches!(&content.scope, arkret_sdk::ScopeRef::Realm {realm_id} if realm_id.as_str() == bridge_realm)))) {
            return true;
        }
        let _ = bridge_source.state_revision.get();
        bridge_source.state_store.read(|store| store.load().raw_operations.iter().any(|record| {
            if record.realm_id.as_deref() != Some(&bridge_realm) { return false; }
            let event = record.payload.get("event").unwrap_or(&record.payload);
            event.get("kind").and_then(serde_json::Value::as_str) == Some(arkret_wire::event_kind_str::STRAND_CREATE)
                && event.get("external_ref").is_some_and(serde_json::Value::is_object)
                && event.get("applet_id").and_then(serde_json::Value::as_str).is_some()
                && event.get("event_id").and_then(serde_json::Value::as_str).and_then(|id| id.parse::<arkret_sdk::EventId>().ok())
                    .is_some_and(|id| arkret_sdk::StrandId::from_event_id(&id).as_str() == selected)
                && verify_chat_envelope_proof_for_realm(&bridge_realm,event,Some(store),None) == ChatProofVerdict::Verified
        }))
    });
    let boundary = reactive_distinct(bridged, move |scope, visible| {
        if visible {
            paragraph(
                "chat-banner",
                bridge_context.translated(scope, "applets.bridge_boundary"),
            )
        } else {
            empty()
        }
    });
    let roster_context = context.clone();
    let roster_realm = props.selected_realm_id.clone();
    let roster_status = scope.bond(move || {
        let _ = roster_context.realm_live_epoch.get();
        let _ = roster_context.state_revision.get();
        arkret_sdk::RealmId::new(roster_realm.clone()).is_ok_and(|realm| {
            roster_context.state_store.read(|store| {
                store.roster_history_frozen(&arkret_sdk::ScopeRef::realm(realm), None)
            })
        })
    });
    let roster_context = context.clone();
    let roster_status = reactive_distinct(roster_status, move |scope, status| match status {
        true => paragraph(
            "event warning-banner",
            roster_context.translated(scope, "chat.roster_history.frozen"),
        ),
        _ => empty(),
    });
    let mut main = vec![
        head,
        roster_status,
        call_picker,
        outbox,
        pins,
        warning,
        boundary,
        typing,
    ];
    if props.direct_mode && !props.embedded {
        let select_context = context.clone();
        let realm = props.selected_realm_id.clone();
        main.push(direct_structure::direct_structure_panel(
            scope,
            context.clone(),
            direct_structure::DirectStructurePanelProps {
                realm: props.selected_realm_id.clone(),
                account: account.authority.clone(),
                device: account.device_id.clone(),
                token: context.token,
                selected: controller.selected_channel,
                frontier: context.frontier_state,
                live_epoch: context.realm_live_epoch,
                on_select: Rc::new(move |id| {
                    // The controller belongs to this route's Strand. The
                    // destination mounts its own controller with its draft.
                    controller.prepare_channel_switch(&id);
                    select_context.navigate(Route::DirectConversation {
                        realm_id: realm.clone(),
                        strand_id: id,
                    });
                }),
            },
        ));
    }
    main.push(timeline_surface::chat_timeline(
        scope,
        context.clone(),
        controller,
        timeline,
    ));
    let panel_context = context.clone();
    let panel_props = props.clone();
    let visible_panel = scope.bond(move || {
        if access_available.get() {
            right_panel.get()
        } else {
            None
        }
    });
    let side = reactive_distinct(visible_panel, move |scope, selected| match selected {
        Some(DiscussionSidePanel::Users) => right_panel::users_panel(
            scope,
            panel_context.clone(),
            controller,
            snapshot,
            right_panel,
        ),
        Some(DiscussionSidePanel::Settings) => right_panel::settings_panel(
            scope,
            panel_context.clone(),
            panel_props.clone(),
            controller,
            snapshot,
            right_panel,
        ),
        None => empty(),
    });
    let create = create_dialog(scope, context.clone(), props.clone(), controller);
    let composer = composer::chat_composer(
        scope,
        context.clone(),
        controller,
        composer,
        probe,
        available,
    );
    Box::new(view().class(class).fill(vec![
        block("discussion-panel discussion-main-panel", main),
        side,
        create,
        composer,
        block(
            "discussion-status-slot",
            vec![paragraph(
                "muted discussion-status chat-status",
                controller.status_msg,
            )],
        ),
    ]))
}

fn create_dialog(
    _scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    props: ChatPanelProps,
    controller: ChatController,
) -> View {
    use super::native::{block, button, field};
    use crate::presentation::widgets::{empty, heading, line, paragraph, reactive_distinct};
    reactive_distinct(controller.create_dialog_open, move |scope, open| {
        if !open || props.embedded || props.direct_mode {
            return empty();
        };
        let context = context.clone();
        let props = props.clone();
        crate::components::dismissible_popup(
            scope,
            context.clone(),
            crate::components::DismissiblePopupProps {
                overlay_class: "discussion-modal-backdrop channel-create-modal".into(),
                surface_class: "discussion-modal".into(),
                aria_label: context.tr("chat.new_chat"),
                on_dismiss: Rc::new(move |()| {
                    controller.create_dialog_open.revise(|value| *value = false)
                }),
                overlay_test_id: None,
                surface_test_id: Some("channel-create-modal".into()),
                overlay_style: None,
                surface_style: None,
                children: Rc::new(move |scope| {
                    let create_context = context.clone();
                    let realm = props.selected_realm_id.clone();
                    let create = button(
                        context.translated(scope, "chat.button.create"),
                        "primary create-channel-button",
                        scope.bond(move || !controller.new_channel_name.get().trim().is_empty()),
                        move || {
                            let title = controller
                                .new_channel_name
                                .get_untracked()
                                .trim()
                                .to_owned();
                            if title.is_empty() {
                                controller
                                    .status_msg
                                    .revise(|value| *value = "Strand title is required".into());
                                return;
                            }
                            let Some(actor) = create_context.principal_id.get_untracked() else {
                                return;
                            };
                            let summary = controller
                                .new_channel_topic
                                .get_untracked()
                                .trim()
                                .to_owned();
                            let create_card = controller.new_channel_create_card.get_untracked();
                            let operation = create_context
                                .state_store
                                .read(|store| {
                                    crate::presentation::realm_navigation::shared::append_rank(
                                        store, &realm,
                                    )
                                })
                                .and_then(|rank| {
                                    ak_ops::discussion_strand_create(
                                        &realm,
                                        actor.as_str(),
                                        &title,
                                        "general",
                                        (!summary.is_empty()).then_some(summary.as_str()),
                                        create_card,
                                        Some(rank),
                                    )
                                })
                                .and_then(|builder| builder.build_sdk_event("inkson"));
                            match operation {
                                Ok(operation) => {
                                    controller
                                        .status_msg
                                        .revise(|value| *value = "Creating Strand".into());
                                    controller.create_strand(
                                        create_context.base_url.get_untracked(),
                                        create_context.token.get_untracked(),
                                        None,
                                        realm.clone(),
                                        operation,
                                        StrandCreateDraft {
                                            title,
                                            category: "general".into(),
                                            topic: (!summary.is_empty()).then_some(summary),
                                            create_card,
                                            frontier_state: create_context.frontier_state,
                                        },
                                    );
                                }
                                Err(error) => controller.status_msg.revise(|value| {
                                    *value = format!("Could not create Strand: {error}")
                                }),
                            }
                        },
                    );
                    block(
                        "discussion-modal-content",
                        vec![
                            heading(
                                2,
                                "discussion-modal-head",
                                context.translated(scope, "chat.new_chat"),
                            ),
                            block(
                                "discussion-modal-fields",
                                vec![
                                    block(
                                        "discussion-modal-field",
                                        vec![
                                            paragraph(
                                                "discussion-field-label",
                                                context.translated(scope, "chat.label.title"),
                                            ),
                                            field(
                                                context.translated(scope, "chat.label.title"),
                                                "new-channel-name",
                                                controller.new_channel_name,
                                                false,
                                                move |value| {
                                                    controller
                                                        .new_channel_name
                                                        .revise(|name| *name = value)
                                                },
                                            ),
                                        ],
                                    ),
                                    block(
                                        "discussion-modal-field",
                                        vec![
                                            paragraph(
                                                "discussion-field-label",
                                                context.translated(scope, "chat.label.summary"),
                                            ),
                                            field(
                                                context.translated(scope, "chat.label.summary"),
                                                "new-channel-topic",
                                                controller.new_channel_topic,
                                                true,
                                                move |value| {
                                                    controller
                                                        .new_channel_topic
                                                        .revise(|topic| *topic = value)
                                                },
                                            ),
                                        ],
                                    ),
                                    Box::new(
                                        sapid::checkbox()
                                            .unstyled()
                                            .class(
                                                "discussion-checkbox-row new-channel-create-card",
                                            )
                                            .label(
                                                context
                                                    .translated(scope, "chat.create_matching_card"),
                                            )
                                            .checked(controller.new_channel_create_card)
                                            .on_checked_change(move |value| {
                                                controller
                                                    .new_channel_create_card
                                                    .revise(|checked| *checked = value)
                                            }),
                                    ),
                                ],
                            ),
                            line(
                                "discussion-modal-actions",
                                vec![
                                    button(
                                        context.translated(scope, "common.cancel"),
                                        "secondary cancel-channel-create",
                                        true,
                                        move || {
                                            controller
                                                .create_dialog_open
                                                .revise(|value| *value = false)
                                        },
                                    ),
                                    create,
                                ],
                            ),
                        ],
                    )
                }),
            },
        )
    })
}

fn watch_picker(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    props: ChatPanelProps,
    authority: arkret_sdk::AccountId,
    controller: ChatController,
) -> View {
    use super::native::button;
    use crate::presentation::widgets::{empty, reactive_distinct};
    let state_context = context.clone();
    let realm = props.selected_realm_id.clone();
    let state = scope.bond(move || {
        let selected = controller.selected_channel.get();
        let sidecar =
            super::snapshot::active_sidecar(&state_context, &props, &authority, &selected)
                .is_some();
        let channel = controller
            .channels
            .get()
            .into_iter()
            .find(|channel| channel.strand_id == selected);
        let request = if !sidecar && channel.is_some() {
            arkret_sdk::RealmId::new(realm.clone())
                .ok()
                .zip(arkret_sdk::StrandId::new(selected).ok())
                .map(
                    |(realm_id, strand_id)| crate::watch_observation::StrandWatchTarget {
                        realm_id,
                        strand_id,
                        watcher_actor_id: arkret_sdk::ActorId::account(authority.clone()),
                    },
                )
        } else {
            None
        };
        let observed = controller.strand_watch_current.get();
        let target_matches = request.as_ref().is_some_and(|request| {
            controller.strand_watch_target_is_current(
                &state_context.base_url.get(),
                &state_context.token.get(),
                request,
            )
        });
        let enabled = request
            .as_ref()
            .zip(observed.as_ref())
            .is_some_and(|(request, current)| current.validate_for_request(request).is_ok())
            && target_matches
            && !controller.strand_watch_pending.get();
        let level = observed.as_ref().and_then(|current| match current {
            crate::watch_observation::StrandWatchObservation::Current { current_state, .. } => {
                match current_state.value {
                    arkret_sdk::StrandWatchValue::Set(value) => Some(value.level),
                    arkret_sdk::StrandWatchValue::Cleared(()) => None,
                }
            }
            crate::watch_observation::StrandWatchObservation::NeverWritten { .. } => None,
        });
        (
            request,
            enabled,
            target_matches && controller.strand_watch_queued.get(),
            level,
        )
    });
    let label_context = context.clone();
    let status = scope.bond(move || {
        let (_, enabled, _, explicit) = state.get();
        let key = if controller.strand_watch_pending.get() {
            "chat.watch_level.pending_short"
        } else if enabled && explicit.is_none() {
            "chat.watch_level.default"
        } else if enabled {
            watch_level_label_key(controller.strand_watch_level.get())
        } else {
            "chat.watch_level.unavailable_short"
        };
        label_context.tr(key)
    });
    let prefix = context.translated(scope, "chat.watch_level.prefix");
    let label = scope.bond(move || format!("{}: {}", prefix.get(), status.get()));
    let mut options = Vec::new();
    for (level, key, description) in [
        (
            Some(arkret_sdk::StrandWatchLevel::MentionsOnly),
            "chat.watch_level.mentions_only",
            "chat.watch_level.mentions_only_description",
        ),
        (
            Some(arkret_sdk::StrandWatchLevel::Participating),
            "chat.watch_level.participating",
            "chat.watch_level.participating_description",
        ),
        (
            Some(arkret_sdk::StrandWatchLevel::All),
            "chat.watch_level.all",
            "chat.watch_level.all_description",
        ),
        (
            Some(arkret_sdk::StrandWatchLevel::Muted),
            "chat.watch_level.muted",
            "chat.watch_level.muted_description",
        ),
        (
            None,
            "chat.watch_level.clear",
            "chat.watch_level.clear_description",
        ),
    ] {
        let option_app = context.clone();
        let option_label = context.translated(scope, key);
        let description = context.translated(scope, description);
        let current = scope.bond(move || state.get().3 == level);
        let key = match level {
            Some(arkret_sdk::StrandWatchLevel::MentionsOnly) => "mentions-only",
            Some(arkret_sdk::StrandWatchLevel::Participating) => "participating",
            Some(arkret_sdk::StrandWatchLevel::All) => "all",
            Some(arkret_sdk::StrandWatchLevel::Muted) => "muted",
            None => "clear",
        };
        options.push(super::message_actions::FiniteMenuEntry {
            key: key.to_owned(),
            class: scope
                .bond(move || {
                    if current.get() {
                        "watch-level-option active".to_owned()
                    } else {
                        "watch-level-option".to_owned()
                    }
                })
                .into(),
            label: option_label.into(),
            enabled: scope.bond(move || state.get().1).into(),
            content: Some(Rc::new(move |scope| {
                Box::new(
                    group().fill((
                        text()
                            .class("watch-level-check")
                            .content(scope.bond(move || {
                                if current.get() {
                                    "✓".to_owned()
                                } else {
                                    String::new()
                                }
                            })),
                        text()
                            .class("watch-level-option-label")
                            .content(option_label),
                        text()
                            .class("watch-level-option-description")
                            .content(description),
                    )),
                )
            })),
            on_activate: Rc::new(move || {
                let (request, enabled, ..) = state.get_untracked();
                if enabled && let Some(request) = request {
                    controller.set_strand_watch_level(
                        option_app.base_url.get_untracked(),
                        option_app.token.get_untracked(),
                        request,
                        level,
                    );
                }
            }),
        });
    }
    let menu = super::message_actions::finite_menu(super::message_actions::FiniteMenuProps {
        key: format!("watch-level-{}", scope.id().slot()),
        label: label.into(),
        enabled: scope.bond(move || state.get().1).into(),
        open: controller.watch_level_menu_open,
        entries: options,
        on_open_change: Rc::new(move |open| {
            controller
                .watch_level_menu_open
                .revise(|value| *value = open)
        }),
        boundary: None,
        wrapper_class: "watch-level-picker",
        trigger_class: "watch-level-toggle",
        panel_class: "sapid-layer watch-level-menu",
        trigger_content: Rc::new(move |_| {
            Box::new(group().fill((
                crate::components::ui_icon("bell"),
                text().class("watch-level-status").content(status),
                crate::components::ui_icon("chevron-down"),
            )))
        }),
        gap: 4.0,
    });
    let retry_context = context.clone();
    let retry = reactive_distinct(scope.bond(move || state.get().2), move |scope, queued| {
        if !queued {
            return empty();
        };
        let context = retry_context.clone();
        button(
            context.translated(scope, "common.retry"),
            "secondary watch-level-retry",
            scope.bond(move || !controller.strand_watch_write_pending()),
            move || {
                if let Some(request) = state.get_untracked().0 {
                    controller.recover_strand_watch(
                        context.base_url.get_untracked(),
                        context.token.get_untracked(),
                        request,
                    );
                }
            },
        )
    });
    Box::new(
        view()
            .class("watch-level-controls")
            .semantics(scope.bond(move || {
                Some(Box::new(glory::render::Semantics {
                    busy: Some(controller.strand_watch_read_running()),
                    ..Default::default()
                }))
            }))
            .fill(vec![retry, menu]),
    )
}
