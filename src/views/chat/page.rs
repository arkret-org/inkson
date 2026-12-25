use super::*;

#[derive(Clone)]
pub struct ChatPanelProps {
    pub selected_realm_id: String,
    pub initial_strand_id: String,
    /// An explicit Chat route must retain the controller for that Strand.
    pub route_pinned: bool,
    pub embedded: bool,
    pub source_suspended: Vary<bool>,
    pub direct_mode: bool,
    pub direct_peer_id: String,
    pub sidecar_session: Option<crate::sidecar::HostedSidecarState>,
    pub focus_message_id: String,
    pub mention_insert_request: Option<Cage<Option<MentionInsertRequest>>>,
}

fn probe_default_strand(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    realm: String,
) {
    let attempted = scope.cage(None);
    let owner = scope.downgrade();
    scope.effect(move || {
        let _ = context.realm_live_epoch.get();
        let _ = context.state_revision.get();
        let generation = context.session_generation.get();
        let credential = context.token.get();
        let feature = crate::conformance::StationFeature::Discussion;
        if realm.is_empty() || credential.trim().is_empty()
            || !feature.ready(context.server_description.get().as_ref())
            || attempted.get_untracked() == Some(generation)
            || !default_strand_missing(&context, &realm)
        {
            return;
        }
        let Some(scope) = owner.upgrade() else { return };
        let route = context.route.get_untracked();
        let account = context.active_account.get_untracked();
        let base = context.base_url.get_untracked();
        let context = context.clone();
        let realm = realm.clone();
        attempted.revise(|value| *value = Some(generation));
        if let Err(error) = scope.spawn(async move {
            let needed = || {
                context.session_matches(generation, &account)
                    && context.base_url.get_untracked() == base
                    && feature.ready(context.server_description.get_untracked().as_ref())
                    && context.route.get_untracked() == route
                    && context.selected_realm_id.get_untracked() == realm
                    && default_strand_missing(&context, &realm)
            };
            for attempt in 0..20u32 {
                if !needed() { return; }
                let result = crate::transport::auth::with_authed_sdk_client(
                    &base, context.token.get_untracked(), |http| {
                        let context = context.clone();
                        let realm = realm.clone();
                        async move {
                            let mut realm_default_strand_id = context.state_store.read(|store| {
                                store
                                    .realm_tree_projection(&realm)
                                    .as_ref()
                                    .and_then(default_discussion_strand_id)
                                    .and_then(|id| arkret_sdk::StrandId::new(id).ok())
                                    .or_else(|| {
                                        store
                                            .realm_current_state_entries(&realm)
                                            .iter()
                                            .find_map(|row| match row {
                                                arkret_wire::CurrentState::Value {
                                                    selector:
                                                        arkret_wire::CurrentSelector::RealmSettings,
                                                    value,
                                                    ..
                                                } => value
                                                    .get("default_strand_id")
                                                    .and_then(Value::as_str)
                                                    .and_then(|id| {
                                                        arkret_sdk::StrandId::new(id.to_owned())
                                                            .ok()
                                                    }),
                                                _ => None,
                                            })
                                    })
                            });
                            if realm_default_strand_id.is_none()
                                && let Ok(realm_id) = arkret_sdk::RealmId::new(realm.clone())
                            {
                                let stream_ref = arkret_sdk::StreamRef::Realm { realm_id };
                                if let Ok(Some(head)) =
                                    http.realm_state_snapshot_head(&stream_ref).await
                                    && let Ok(snapshot) = http
                                        .realm_state_snapshot_by_ref(&stream_ref, &head.snapshot_id)
                                        .await
                                {
                                    realm_default_strand_id = snapshot
                                        .current_state_entries
                                        .iter()
                                        .find_map(|row| match row {
                                            arkret_wire::CurrentState::Value {
                                                selector:
                                                    arkret_wire::CurrentSelector::RealmSettings,
                                                value,
                                                ..
                                            } => value
                                                .get("default_strand_id")
                                                .and_then(Value::as_str)
                                                .and_then(|id| {
                                                    arkret_sdk::StrandId::new(id.to_owned()).ok()
                                                }),
                                            _ => None,
                                        });
                                }
                            }
                            let strands =
                                crate::transport::realm_read::list_realm_strands(&http, &realm)
                                    .await?;
                            Ok((realm_default_strand_id, strands))
                        }
                    },
                ).await;
                if !needed() { return; }
                let hint = match result {
                    Ok((realm_default_strand_id, strands)) => {
                        if let Some(default) = strands.iter().find(|strand| {
                            Some(&strand.strand_id) == realm_default_strand_id.as_ref()
                        }) {
                            context.state_store.write(|store| {
                                let mut projection = store.load().realm_tree_projections.get(&realm)
                                    .and_then(Value::as_object).cloned().unwrap_or_default();
                                projection.insert("default_strand_id".into(), Value::String(default.strand_id.to_string()));
                                store.save_realm_tree_projection(realm.clone(), Value::Object(projection));
                            });
                            context.realm_live_epoch.revise(|value| *value = value.wrapping_add(1));
                            return;
                        }
                        None
                    }
                    Err(error) => {
                        tracing::warn!(realm_id=%realm, attempt, error=%error.display_diagnostic(),
                            "default Strand projection hydration failed");
                        let Some(delay) = crate::transport::auth::read_retry_hint(error.inner()) else {
                            return;
                        };
                        delay
                    }
                };
                if attempt < 19 {
                    let delay = std::time::Duration::from_millis(250 << attempt.min(3));
                    crate::runtime_helpers::sleep_for(delay.max(hint.unwrap_or_default())).await;
                }
            }
            tracing::warn!(realm_id=%realm, "default Strand projection hydration exhausted retries");
        }) {
            scope.report_error(error);
        }
    });
}

fn default_strand_missing(context: &crate::presentation::InksonContext, realm: &str) -> bool {
    context.state_store.read(|store| {
        store
            .realm_tree_projection(realm)
            .as_ref()
            .and_then(default_discussion_strand_id)
            .is_none()
    })
}

pub fn page(scope: &Scope, context: Rc<crate::presentation::InksonContext>, route: Route) -> View {
    let focus = context
        .notification_focus
        .get()
        .filter(|(target, _)| target == &route)
        .map(|(_, id)| id)
        .unwrap_or_default();
    let (realm, strand, message, direct) = match route {
        Route::ChatThread {
            realm_id,
            strand_id,
        } => (realm_id, Some(strand_id), focus.clone(), false),
        Route::Chat { realm_id, message } => (realm_id, None, message, false),
        Route::DirectConversation {
            realm_id,
            strand_id,
        } => (realm_id, Some(strand_id), focus, true),
        _ => return crate::presentation::widgets::empty(),
    };
    context
        .selected_realm_id
        .revise(|selected| *selected = realm.clone());
    let route_pinned = strand.is_some();
    if !direct && strand.is_none() {
        probe_default_strand(scope, context.clone(), realm.clone());
    }
    let current = context.clone();
    let selected_realm = realm.clone();
    let phase = scope.bond(move || {
        let _ = current.state_revision.get();
        let _ = current.realm_live_epoch.get();
        let description = current.server_description.get();
        let feature = crate::conformance::StationFeature::Discussion;
        let ready = feature.ready(description.as_ref());
        let missing = feature.missing_requirements(description.as_ref());
        let strand = strand
            .clone()
            .or_else(|| {
                current.state_store.read(|store| {
                    store
                        .load()
                        .realm_tree_projections
                        .get(&selected_realm)
                        .and_then(default_discussion_strand_id)
                })
            })
            .unwrap_or_default();
        (ready, description.is_none(), missing, strand)
    });
    crate::presentation::widgets::reactive_distinct(
        phase,
        move |scope, (ready, pending, missing, strand)| {
            if !ready {
                return crate::app::feature_gate_notice(
                    scope,
                    context.clone(),
                    crate::conformance::StationFeature::Discussion,
                    missing,
                    pending,
                );
            }
            let direct_peer_id = if direct {
                crate::app::direct_conversation_peer_id(
                    &context.contact_rows.get(),
                    &realm,
                    &strand,
                )
            } else {
                String::new()
            };
            let message = if message.is_empty() && direct {
                crate::navigation_notifications::NavigationNotifications::current(&context)
                    .chats
                    .get(&realm)
                    .and_then(|items| {
                        items
                            .iter()
                            .rev()
                            .find_map(crate::navigation_notifications::message_target)
                    })
                    .unwrap_or_default()
            } else {
                message.clone()
            };
            chat_panel(
                scope,
                context.clone(),
                ChatPanelProps {
                    selected_realm_id: realm.clone(),
                    initial_strand_id: strand,
                    route_pinned,
                    embedded: false,
                    source_suspended: false.into(),
                    direct_mode: direct,
                    direct_peer_id,
                    sidecar_session: None,
                    focus_message_id: message.clone(),
                    mention_insert_request: None,
                },
            )
        },
    )
}

pub fn chat_panel(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    props: ChatPanelProps,
) -> View {
    let suspended = props.source_suspended.clone();
    let available = scope.bond(move || !suspended.get());
    retained_discussion_host(available, move |scope, available| {
        let Some(account) = context.active_account.get_untracked() else {
            return crate::presentation::widgets::empty();
        };
        let controller = match controller::chat_controller_for_initial_target(
            scope,
            context.clone(),
            &props.selected_realm_id,
            &props.initial_strand_id,
            &account.authority,
            &account.device_id,
            props.route_pinned || props.embedded || props.direct_mode,
        ) {
            Ok(controller) => controller,
            Err(error) => {
                scope.report_error(error);
                return crate::presentation::widgets::empty();
            }
        };
        if !props.route_pinned
            && !props.embedded
            && !props.direct_mode
            && props.focus_message_id.is_empty()
        {
            let route = Route::Chat {
                realm_id: props.selected_realm_id.clone(),
                message: String::new(),
            };
            context.on_navigation_panel(
                scope,
                route,
                crate::presentation::NavigationPanel::Create,
                move || controller.open_create_dialog(),
            );
        }
        let target = controller.selected_channel;
        let context = context.clone();
        let props = props.clone();
        crate::presentation::widgets::reactive_distinct(target, move |scope, strand| {
            let controller = match controller.for_strand(
                &context,
                &account.authority,
                &account.device_id,
                &props.selected_realm_id,
                &strand,
            ) {
                Ok(controller) => controller,
                Err(error) => {
                    scope.report_error(error);
                    return crate::presentation::widgets::empty();
                }
            };
            super::panel::target(
                scope,
                context.clone(),
                props.clone(),
                account.clone(),
                controller,
                available,
            )
        })
    })
}
