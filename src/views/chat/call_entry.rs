//! Chat actions retain the conversation's recipients and the selected media.
use super::native::{block, button, icon_button};
use super::*;
use crate::presentation::{InksonContext, widgets};

fn direct_peer(context: &InksonContext, realm: &str, strand: &str) -> Option<String> {
    let actor = context
        .state_store
        .read(|store| store.direct_conversation_peer(realm))
        .map(|peer| peer.contact_actor_id())
        .or_else(|| {
            crate::app::direct_conversation_actor(&context.contact_rows.get(), realm, strand)
        })?;
    let account = actor.as_account_id()?;
    (context.active_account.get()?.authority != *account).then(|| actor.to_string())
}

pub(super) fn shared_header_call_realm(props: &ChatPanelProps) -> Option<arkret_sdk::RealmId> {
    // The shared Strand header retains its explicit route even when its
    // timeline also shows authorized private Sidecar rows. A focused
    // private surface uses only its verified native parent below.
    if props.embedded || props.sidecar_session.is_some() {
        return None;
    }
    arkret_sdk::RealmId::new(props.selected_realm_id.clone()).ok()
}

pub(super) fn controls(
    scope: &Scope,
    context: Rc<InksonContext>,
    props: &ChatPanelProps,
    actions: &mut Vec<View>,
) -> View {
    let picker = live_controls(scope, context.clone(), props, actions);
    let Some(session) = &props.sidecar_session else {
        return picker;
    };
    if props.embedded
        || context
            .active_account
            .get_untracked()
            .is_none_or(|a| a.authority != session.controller_account_id)
    {
        return picker;
    }
    // A restored owner can still read accepted captures when no Agent
    // remains in the audience and this Device cannot join the live group.
    let history = crate::views::call::capture_history(
        scope,
        context,
        arkret_sdk::ScopeRef::Sidecar {
            sidecar_id: session.sidecar_id.clone(),
        },
    );
    widgets::stack("private-call-history", vec![picker, history])
}

fn live_controls(
    scope: &Scope,
    context: Rc<InksonContext>,
    props: &ChatPanelProps,
    actions: &mut Vec<View>,
) -> View {
    let private = props.sidecar_session.is_some();
    let realm = if let Some(session) = &props.sidecar_session {
        if props.embedded
            || !session.native_mls_ready
            || context
                .active_account
                .get_untracked()
                .is_none_or(|a| a.authority != session.controller_account_id)
            || context
                .state_store
                .read(|store| store.confirmed_call_audience(session.sidecar_id.as_str()))
                .is_none_or(|cut| cut.desired_agents.is_empty())
        {
            return widgets::empty();
        }
        session.sidecar_id.to_string()
    } else if let Some(realm_id) = shared_header_call_realm(props) {
        realm_id.to_string()
    } else {
        return widgets::empty();
    };
    let picker = scope.cage(None::<bool>);
    let direct = props.direct_mode && !private;
    for (video, icon, key, class) in [
        (
            false,
            "phone",
            "chat.call.voice",
            "secondary icon-button chat-call-voice-button",
        ),
        (
            true,
            "video",
            "chat.call.video",
            "secondary icon-button chat-call-video-button",
        ),
    ] {
        let context = context.clone();
        let realm = realm.clone();
        let strand = props.initial_strand_id.clone();
        actions.push(icon_button(
            icon,
            context.translated(scope, key),
            class,
            true,
            move || {
                if !private && let Some(peer) = direct_peer(&context, &realm, &strand) {
                    context.start_chat_call(realm.clone(), vec![peer], video);
                } else {
                    picker.revise(|value| *value = Some(video));
                }
            },
        ));
    }
    let strand = props.initial_strand_id.clone();
    widgets::reactive_distinct(picker, move |scope, video| {
        let Some(video) = video else {
            return widgets::empty();
        };
        let title = if video {
            "call.video_label"
        } else {
            "call.voice_label"
        };
        let context = context.clone();
        let realm = realm.clone();
        let strand = strand.clone();
        crate::components::dismissible_popup(
            scope,
            context.clone(),
            crate::components::DismissiblePopupProps {
                overlay_class: "chat-call-layer".into(),
                surface_class: "discussion-modal chat-call-picker".into(),
                aria_label: context.tr(title),
                on_dismiss: Rc::new(move |()| picker.revise(|v| *v = None)),
                overlay_test_id: None,
                surface_test_id: None,
                overlay_style: None,
                surface_style: None,
                children: Rc::new(move |scope| {
                    let ctx = context.clone();
                    let current_realm = realm.clone();
                    let current_strand = strand.clone();
                    let choices = scope.bond(move || {
                        ctx.state_revision.get();
                        ctx.realm_live_epoch.get();
                        if direct {
                            return direct_peer(&ctx, &current_realm, &current_strand)
                                .into_iter()
                                .map(|peer| (peer, String::new()))
                                .collect::<Vec<_>>();
                        }
                        let own = ctx.active_account.get().map(|account| account.authority);
                        ctx.state_store.read(|store| {
                            crate::views::call::call_member_choices(
                                store,
                                &current_realm,
                                own.as_ref(),
                            )
                        })
                    });
                    let ctx = context.clone();
                    let realm = realm.clone();
                    let selected = scope.cage(Vec::<String>::new());
                    let body = widgets::reactive_distinct(choices, move |scope, rows| {
                        selected.revise(|peers| {
                            peers.retain(|peer| rows.iter().any(|(id, _)| id == peer))
                        });
                        if rows.is_empty() {
                            return missing_members(scope, ctx.clone(), realm.clone(), direct);
                        }
                        let mut items = Vec::new();
                        for (peer, name) in rows {
                            if direct {
                                selected.revise(|v| *v = vec![peer]);
                                break;
                            }
                            let target = peer.clone();
                            items.push(Box::new(
                                sapid::checkbox()
                                    .unstyled()
                                    .class("checkbox-row call-target-choice")
                                    .label(name)
                                    .checked(scope.bond(move || selected.get().contains(&target)))
                                    .on_checked_change(move |checked| {
                                        selected.revise(|peers| {
                                            peers.retain(|id| id != &peer);
                                            if checked {
                                                peers.push(peer.clone());
                                            }
                                        })
                                    }),
                            ) as View);
                        }
                        let locale = ctx.locale;
                        let context = ctx.clone();
                        let realm = realm.clone();
                        let start = button(
                            scope.bond(move || {
                                locale.get();
                                if direct {
                                    crate::i18n::tr(if video {
                                        "chat.call.video"
                                    } else {
                                        "chat.call.voice"
                                    })
                                } else {
                                    let count = selected.get().len();
                                    if count == 0 {
                                        crate::i18n::tr("call.choose_members")
                                    } else if count == 1 {
                                        crate::i18n::tr("call.invite_one")
                                    } else {
                                        crate::i18n::tr_args(
                                            "call.invite_count",
                                            &[("count", count.to_string())],
                                        )
                                    }
                                }
                            }),
                            "primary chat-call-start",
                            scope.bond(move || !selected.get().is_empty()),
                            move || {
                                let peers = selected.get_untracked();
                                let current = choices.get_untracked();
                                if !peers.is_empty()
                                    && peers
                                        .iter()
                                        .all(|id| current.iter().any(|(peer, _)| peer == id))
                                {
                                    picker.revise(|value| *value = None);
                                    context.start_chat_call(realm.clone(), peers, video);
                                }
                            },
                        );
                        block(
                            "chat-call-selection",
                            vec![block("call-target-choices", items), start],
                        )
                    });
                    block(
                        "chat-call-content",
                        vec![
                            block(
                                "chat-call-heading",
                                vec![
                                    crate::components::ui_icon(if video {
                                        "video"
                                    } else {
                                        "phone"
                                    }),
                                    widgets::heading(
                                        2,
                                        "chat-call-title",
                                        context.translated(scope, title),
                                    ),
                                ],
                            ),
                            body,
                            button(
                                context.translated(scope, "common.cancel"),
                                "secondary chat-call-dismiss",
                                true,
                                move || picker.revise(|v| *v = None),
                            ),
                        ],
                    )
                }),
            },
        )
    })
}

fn missing_members(scope: &Scope, context: Rc<InksonContext>, realm: String, direct: bool) -> View {
    let loader = context.clone();
    let resource = widgets::resource(scope, move || {
        let context = loader.clone();
        let realm = realm.clone();
        let active = context.active_account.get();
        let generation = context.session_generation.get();
        async move {
            let account = active.as_ref().ok_or("missing account")?;
            let guard = || -> anyhow::Result<()> {
                anyhow::ensure!(
                    context.session_matches(generation, &active)
                        && context.selected_realm_id.get_untracked() == realm,
                    "conversation changed"
                );
                Ok(())
            };
            if direct {
                let contacts = crate::transport::auth::with_authed_sdk_client(
                    &context.base_url.get_untracked(),
                    context.token.get_untracked(),
                    |http| async move { crate::transport::account::contacts(&http).await },
                )
                .await
                .map_err(|error| error.display())?;
                guard().map_err(|error| error.to_string())?;
                context
                    .contact_rows
                    .revise(|rows| *rows = contacts.contacts);
            } else {
                let store = context.state_store.handle();
                let index = crate::state::CurrentIndex::open_committed(
                    &account.authority,
                    store.read(|s| s.current_index_location()),
                    || store.read(|s| Ok(s.current_generation())),
                )
                .await
                .map_err(|error| error.to_string())?;
                crate::sync_engine::publish_current_product_view(
                    &index,
                    &store,
                    &account.authority,
                    &realm,
                    &guard,
                )
                .await
                .map_err(|error| error.to_string())?;
                context.realm_live_epoch.revise(|v| *v = v.wrapping_add(1));
            }
            Ok(())
        }
    });
    widgets::reactive_distinct(resource.data, move |scope, result| {
        let loading = result.is_none();
        let key = if loading {
            "call.members_loading"
        } else if matches!(result, Some(Err(_))) {
            "call.members_failed"
        } else if direct {
            "call.peer_missing"
        } else {
            "call.members_empty"
        };
        let retry = resource.clone();
        let mut items = vec![widgets::paragraph("muted", context.translated(scope, key))];
        if !loading && (direct || matches!(result, Some(Err(_)))) {
            items.push(button(
                context.translated(scope, "common.retry"),
                "secondary chat-call-retry",
                true,
                move || retry.reload(),
            ));
        }
        block("chat-call-member-status", items)
    })
}
