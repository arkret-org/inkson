mod notification_summary;

use std::rc::Rc;

use arkret_sdk::contact_operations::ContactScope;
use glory::{Cage, Scope};

use crate::i18n::tr;
use crate::models::{RealmTreeNodeKind, projection_realm_id_for_known_node};
use crate::presentation::{InksonContext, View};
use crate::routes::Route;
use crate::state::ClientLocalState;
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;
#[derive(Clone, Debug, PartialEq)]
struct DashboardNotificationSummary {
    id: String,
    title: String,
    title_is_key: bool,
    body: String,
    body_translation: Option<(&'static str, Vec<(&'static str, String)>)>,
    kind: String,
    kind_label_key: &'static str,
    timestamp: String,
    read: bool,
    is_ghost: bool,
}

impl DashboardNotificationSummary {
    fn render_title(&self) -> String {
        if self.title_is_key {
            tr(&self.title)
        } else {
            self.title.clone()
        }
    }

    fn render_body(&self) -> String {
        match &self.body_translation {
            Some((key, args)) => crate::i18n::tr_args(key, args),
            None => self.body.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct DashboardContactsSummary {
    accepted: usize,
    pending_incoming: usize,
    pending_outgoing: usize,
    direct_ready: usize,
}

impl DashboardContactsSummary {
    fn pending(&self) -> usize {
        self.pending_incoming + self.pending_outgoing
    }
}

fn projection_object_state_label(state: &arkret_sdk::ObjectState) -> &'static str {
    match state {
        arkret_sdk::ObjectState::Active => "dashboard.object_state.active",
        arkret_sdk::ObjectState::Archived => "dashboard.object_state.archived",
        arkret_sdk::ObjectState::Redacted => "dashboard.object_state.redacted",
    }
}

fn dashboard_realm_description(description: Option<&str>) -> String {
    description
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| tr("dashboard.open_board"))
}

#[derive(Clone)]
enum DashboardHealthValue {
    Service {
        service: arkret_sdk::ServiceKind,
        version: arkret_sdk::ServiceProtocolVersion,
    },
    Profiles(usize),
    EndpointError(String),
    ApiError(Rc<crate::transport::auth::ApiCallError>),
}

impl DashboardHealthValue {
    fn render(&self) -> String {
        match self {
            Self::Service { service, version } => crate::i18n::tr_args(
                "dashboard.health.service",
                &[
                    ("service", service.to_string()),
                    ("version", version.to_string()),
                ],
            ),
            Self::Profiles(count) => {
                crate::i18n::tr_args("dashboard.health.profiles", &[("count", count.to_string())])
            }
            Self::EndpointError(error) => {
                crate::i18n::tr_args("dashboard.health.error", &[("error", error.clone())])
            }
            Self::ApiError(error) => {
                crate::i18n::tr_args("dashboard.health.error", &[("error", error.display())])
            }
        }
    }
}

#[derive(Clone)]
struct DashboardHealthCheck {
    name_key: &'static str,
    value: DashboardHealthValue,
}

impl DashboardHealthCheck {
    fn new(name_key: &'static str, value: DashboardHealthValue) -> Self {
        Self { name_key, value }
    }
}

fn dashboard_notification_kind_key(kind: &arkret_sdk::NotificationKind) -> &'static str {
    match kind {
        arkret_sdk::NotificationKind::Message => "dashboard.notification_kind.message",
        arkret_sdk::NotificationKind::Mention => "dashboard.notification_kind.mention",
        arkret_sdk::NotificationKind::Reply => "dashboard.notification_kind.reply",
        arkret_sdk::NotificationKind::Assignment => "dashboard.notification_kind.assignment",
        arkret_sdk::NotificationKind::Schedule => "dashboard.notification_kind.schedule",
        arkret_sdk::NotificationKind::Invite => "dashboard.notification_kind.invite",
        arkret_sdk::NotificationKind::Reaction => "dashboard.notification_kind.reaction",
        arkret_sdk::NotificationKind::Policy => "dashboard.notification_kind.policy",
        arkret_sdk::NotificationKind::Call => "dashboard.notification_kind.call",
        arkret_sdk::NotificationKind::Applet => "dashboard.notification_kind.applet",
        arkret_sdk::NotificationKind::Agent => "dashboard.notification_kind.agent",
        arkret_sdk::NotificationKind::Moderation => "dashboard.notification_kind.moderation",
        arkret_sdk::NotificationKind::System => "dashboard.notification_kind.system",
    }
}

fn nav_view(context: Rc<InksonContext>, route: Route, class: &str, children: Vec<View>) -> View {
    Box::new(
        crate::presentation::widgets::internal_link()
            .class(class)
            .target(route.to_string())
            .fill(children)
            .on(glory::render::EventKind::Activate, move |_| {
                if let Route::Realm { realm_id } | Route::KanbanRealm { realm_id } = &route {
                    context
                        .selected_realm_id
                        .revise(|value| *value = realm_id.clone());
                }
                context.navigate(route.clone());
            }),
    )
}

fn surface_title(value: impl Into<glory::Vary<String>>) -> View {
    Box::new(
        glory::ui::text()
            .class("dashboard-section-title")
            .style(glory::style::Style::new().font_weight(700.0))
            .content(value),
    )
}

fn notification_source_id(scope: &Scope, identity: &str) -> Option<glory::render::SemanticId> {
    use sha2::Digest;
    match glory::render::SemanticId::new(format!(
        "dashboard-notification-{}",
        hex::encode(sha2::Sha256::digest(identity.as_bytes()))
    )) {
        Ok(id) => Some(id),
        Err(error) => {
            scope.report_error(error);
            None
        }
    }
}

fn frontier_card(scope: &Scope, context: &InksonContext) -> View {
    let id = match glory::render::SemanticId::new("dashboard-event-frontier-source") {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    let frontier = context.frontier_state;
    Box::new(
        glory::ui::view()
            .class("mono f-11 event-frontier-card")
            .role(glory::render::Role::Group)
            .name(context.translated(scope, "dashboard.event_frontier"))
            .semantics(Some(Box::new(glory::render::Semantics {
                described_by: Some(id.clone()),
                ..Default::default()
            })))
            .fill(vec![
                plain(scope.bond(move || short_protocol_id(frontier.get()))),
                Box::new(
                    glory::ui::text()
                        .class("sr-only dashboard-frontier-provenance")
                        .content(frontier)
                        .semantics(Some(Box::new(glory::render::Semantics {
                            id: Some(id),
                            ..Default::default()
                        }))),
                ) as View,
            ]),
    )
}

fn dashboard_health(
    scope: &Scope,
    context: Rc<InksonContext>,
    protocol_health: Cage<Vec<DashboardHealthCheck>>,
    health_loading: Cage<bool>,
) -> View {
    let health_handler = {
        let context = context.clone();
        let token = context.token;
        let base_url = context.base_url.get_untracked();
        {
            let base = base_url.clone();
            move |_| {
                let base = base.clone();
                let api_token = token.get();
                health_loading.revise(|value| {
                    *value = true;
                });
                {
                    let task_owner = context.clone();
                    let _ = task_owner.spawn(async move {
                        // Share the authenticated API context so a connection
                        // or session failure can be reported on every row.
                        let result = crate::transport::auth::with_authed_api(
                            &base,
                            api_token,
                            |api| async move {
                                let mut rows = Vec::new();
                                match api.describe().await {
                                    Ok(describe) => {
                                        rows.push(DashboardHealthCheck::new(
                                            "dashboard.health.describe",
                                            DashboardHealthValue::Service {
                                                service: describe.service_kind,
                                                version: describe.protocol_version,
                                            },
                                        ));
                                        rows.push(DashboardHealthCheck::new(
                                            "dashboard.health.sync",
                                            DashboardHealthValue::Profiles(
                                                describe.supported_profiles.len(),
                                            ),
                                        ));
                                    }
                                    Err(error) => {
                                        let detail = error.to_string();
                                        for label in
                                            ["dashboard.health.describe", "dashboard.health.sync"]
                                        {
                                            rows.push(DashboardHealthCheck::new(
                                                label,
                                                DashboardHealthValue::EndpointError(detail.clone()),
                                            ));
                                        }
                                    }
                                }
                                match async {
                                    crate::transport::account::identity_describe(
                                        &api.sdk_http_client()?,
                                    )
                                    .await
                                }
                                .await
                                {
                                    Ok(i) => rows.push(DashboardHealthCheck::new(
                                        "dashboard.health.identity",
                                        DashboardHealthValue::Service {
                                            service: i.service_kind,
                                            version: i.protocol_version,
                                        },
                                    )),
                                    Err(e) => rows.push(DashboardHealthCheck::new(
                                        "dashboard.health.identity",
                                        DashboardHealthValue::EndpointError(e.to_string()),
                                    )),
                                }
                                Ok::<_, anyhow::Error>(rows)
                            },
                        )
                        .await;
                        let checks = match result {
                            Ok(rows) => rows,
                            Err(err) => vec![DashboardHealthCheck::new(
                                "dashboard.health.api",
                                DashboardHealthValue::ApiError(Rc::new(err)),
                            )],
                        };
                        protocol_health.revise(|value| {
                            *value = checks;
                        });
                        health_loading.revise(|value| {
                            *value = false;
                        });
                    });
                };
            }
        }
    };
    let health = reactive(protocol_health, {
        let ctx = context.clone();
        move |scope, checks| {
            if checks.is_empty() {
                paragraph("muted f-12", ctx.translated(scope, "dashboard.health_help"))
            } else {
                stack(
                    "stack-sm",
                    checks
                        .into_iter()
                        .map(|check| {
                            line(
                                "settings-row dashboard-health-row",
                                vec![
                                    paragraph(
                                        "label f-12 dashboard-health-name",
                                        tr(check.name_key),
                                    ),
                                    paragraph(
                                        "mono f-11 dashboard-health-value",
                                        check.value.render(),
                                    ),
                                ],
                            )
                        })
                        .collect(),
                )
            }
        }
    });
    let health_name = {
        let context = context.clone();
        scope.bond(move || {
            context.tr(if health_loading.get() {
                "dashboard.checking_health"
            } else {
                "dashboard.run_health_checks"
            })
        })
    };
    let health_handler: Rc<dyn Fn(())> = Rc::new(health_handler);
    let enabled = scope.bond(move || !health_loading.get());
    let make_button = move || {
        let handler = health_handler.clone();
        glory::prelude::button()
            .class("btn icon sm ghost ml-auto check-health-button")
            .name(health_name)
            .enabled(enabled)
            .fill(crate::components::ui_icon("refresh"))
            .on(glory::render::EventKind::Activate, move |_| handler(()))
    };
    #[cfg(target_arch = "wasm32")]
    let health_button: View = Box::new(
        sapid::tooltip("dashboard-health-hint")
            .label(health_name)
            .text(health_name)
            .target(move |target| target.button(make_button())),
    );
    #[cfg(not(target_arch = "wasm32"))]
    let health_button: View = Box::new(make_button());
    stack(
        "surface operations-surface",
        vec![
            line(
                "row surface-head",
                vec![
                    surface_title(context.translated(scope, "dashboard.client_status")),
                    crate::components::help_tip(
                        scope,
                        context.clone(),
                        crate::components::HelpTipProps {
                            text: tr("dashboard.client_status_help"),
                        },
                    ),
                ],
            ),
            line(
                "settings-row",
                vec![
                    stack(
                        "",
                        vec![
                            paragraph(
                                "label f-12",
                                context.translated(scope, "dashboard.sync_frontier"),
                            ),
                            paragraph("sub mono", {
                                let cage = context.sync_cursor;
                                scope.bond(move || short_protocol_id(cage.get()))
                            }),
                        ],
                    ),
                    paragraph("pill success dot", {
                        let token = context.token;
                        scope.bond(move || {
                            tr(if token.get().is_empty() {
                                "dashboard.not_connected"
                            } else {
                                "dashboard.loaded"
                            })
                        })
                    }),
                ],
            ),
            line(
                "settings-row",
                vec![
                    stack(
                        "",
                        vec![
                            paragraph(
                                "label f-12",
                                context.translated(scope, "dashboard.event_frontier"),
                            ),
                            paragraph(
                                "sub",
                                context.translated(scope, "dashboard.station_reported"),
                            ),
                        ],
                    ),
                    frontier_card(scope, &context),
                ],
            ),
            line(
                "settings-row",
                vec![
                    stack(
                        "",
                        vec![
                            paragraph(
                                "label f-12",
                                context.translated(scope, "dashboard.queued_writes"),
                            ),
                            paragraph(
                                "sub",
                                context.translated(scope, "dashboard.local_replay_queue"),
                            ),
                        ],
                    ),
                    paragraph("mono f-11", {
                        let queue = context.device_queue;
                        scope.bond(move || queue.get().to_string())
                    }),
                ],
            ),
            line("actions", vec![health_button]),
            stack("dashboard-health-results", vec![health]),
        ],
    )
}
fn recent_strands_table(rows: Vec<Vec<View>>) -> View {
    let head = sapid::table_head().row(
        sapid::table_row("head").cells(
            [
                "dashboard.strand_title",
                "dashboard.strand_state",
                "kanban.ui.due_date",
            ]
            .into_iter()
            .enumerate()
            .map(|(index, key)| sapid::table_header_cell(format!("column-{index}")).text(tr(key))),
        ),
    );
    let body = sapid::table_body().rows(rows.into_iter().enumerate().map(|(index, cells)| {
        sapid::table_row(format!("row-{index}")).cells(cells.into_iter().enumerate().map(
            |(column, view)| {
                let mut view = Some(view);
                sapid::table_cell(format!("column-{column}"))
                    .content(move || view.take().unwrap_or_else(empty))
            },
        ))
    }));
    Box::new(
        sapid::table("dashboard-recent-strands")
            .unstyled()
            .class("tbl compact")
            .head(head)
            .body(body),
    )
}

pub(super) fn client_status(scope: &Scope, context: Rc<InksonContext>) -> View {
    let protocol_health = scope.cage(Vec::<DashboardHealthCheck>::new());
    let health_loading = scope.cage(false);
    reactive(context.locale, move |scope, _| {
        dashboard_health(scope, context.clone(), protocol_health, health_loading)
    })
}

pub fn page(scope: &Scope, context: Rc<InksonContext>, _route: Route) -> View {
    let contacts = {
        let ctx = context.clone();
        crate::presentation::widgets::resource(scope, move || {
            let base = ctx.base_url.get();
            let token = ctx.token.get();
            async move {
                if token.trim().is_empty() {
                    return Ok(None);
                }
                crate::transport::auth::with_endpoint_clients(
                    &base,
                    token,
                    None,
                    |clients| async move { clients.account().contacts().await },
                )
                .await
                .map(|response| Some(dashboard_contacts_summary(&response.contacts)))
                .map_err(|_| tr("dashboard.contacts_unavailable"))
            }
        })
    };
    let source = {
        let ctx = context.clone();
        scope.bond(move || {
            let _ = ctx.state_revision.get();
            let _ = ctx.locale.get();
            let _ = ctx.selected_realm_id.get();
            let _ = ctx.realm_tree_nodes.get();
            let _ = ctx.token.get();
            contacts.data.get()
        })
    };
    let ctx = context.clone();
    let panels = reactive(source, move |scope, contact_status| {
        let snapshot = ctx.snapshot();
        let session = !ctx.token.get_untracked().trim().is_empty();
        let nodes = ctx.realm_tree_nodes.get_untracked();
        let pinned = ctx.state_store.read(|store| {
            store
                .realm_remarks()
                .into_iter()
                .filter_map(|(id, remark)| remark.pinned.unwrap_or_default().then_some(id))
                .collect()
        });
        let nodes = crate::realm_tree::realm_tree_items_with_pinned_realms(&nodes, &pinned)
            .into_iter()
            .map(|item| item.node)
            .collect::<Vec<_>>();
        let has_realms = nodes.iter().any(|n| n.kind == RealmTreeNodeKind::Realm);
        let has_spaces = nodes.iter().any(|n| n.kind == RealmTreeNodeKind::Space);
        let active = nodes
            .iter()
            .find(|n| n.id == ctx.selected_realm_id.get_untracked())
            .or_else(|| nodes.first());
        let active_id = active.map(|n| n.id.clone()).unwrap_or_default();
        let realm = projection_realm_id_for_known_node(&nodes, &active_id).unwrap_or_default();
        let strands = dashboard_recent_strands(&snapshot.raw_operations, &realm)
            .into_iter()
            .filter(|s| s.state == arkret_sdk::ObjectState::Active)
            .collect::<Vec<_>>();
        let notices = dashboard_notification_summaries(&snapshot);
        let unread = notices.iter().filter(|n| !n.read).count();
        let (contact_count, contact_delta) = match &contact_status {
            Some(Ok(Some(summary))) => {
                (summary.accepted.to_string(), contact_summary_delta(summary))
            }
            Some(Err(error)) => ("0".into(), error.clone()),
            _ if !session => ("0".into(), tr("contacts.sign_in")),
            _ => ("...".into(), tr("dashboard.contacts_loading")),
        };
        let metric = |route, label: String, value: String, delta: String, class: &str| {
            nav_view(
                ctx.clone(),
                route,
                &format!("metric {class}"),
                vec![
                    paragraph("lbl", label),
                    paragraph(
                        if class == "dashboard-contacts-card" {
                            "val dashboard-contacts-count"
                        } else {
                            "val"
                        },
                        value,
                    ),
                    paragraph("delta", delta),
                ],
            )
        };
        let mut metrics = vec![
            stack(
                "metric",
                vec![
                    paragraph("lbl", tr("dashboard.notifications_label")),
                    paragraph("val dashboard-unread-notifications", unread.to_string()),
                    paragraph(
                        "delta",
                        tr(if session {
                            "dashboard.notifications_delta_unread"
                        } else {
                            "dashboard.notifications_delta_signin"
                        }),
                    ),
                ],
            ),
            metric(
                Route::Directory,
                tr(projection_collection_label(has_realms, has_spaces)),
                nodes.len().to_string(),
                tr(if session {
                    projection_collection_browse_label(has_realms, has_spaces)
                } else {
                    projection_collection_signin_label(has_realms, has_spaces)
                }),
                "",
            ),
            metric(
                Route::Contacts,
                tr("nav.contacts"),
                contact_count,
                contact_delta,
                "dashboard-contacts-card",
            ),
        ];
        if let Some(active) = active {
            metrics.push(metric(
                Route::KanbanRealm {
                    realm_id: active.id.clone(),
                },
                tr("dashboard.active_strands"),
                strands.len().to_string(),
                tr("dashboard.open_board_view"),
                "",
            ));
        } else {
            metrics.push(metric(
                Route::Setup,
                tr("dashboard.realm_setup"),
                tr(if session {
                    "dashboard.ready"
                } else {
                    "dashboard.sign_in"
                }),
                tr("dashboard.setup_help"),
                "",
            ));
        }
        let mut realm_rows = vec![];
        for node in &nodes {
            let remark = if node.kind == RealmTreeNodeKind::Realm {
                ctx.state_store.read(|s| s.realm_remark(&node.id))
            } else {
                None
            };
            let name = remark
                .as_ref()
                .map(|r| r.display_name(&node.title).to_owned())
                .unwrap_or_else(|| node.title.clone());
            let mut children = vec![
                crate::components::identity_avatar(
                    scope,
                    ctx.clone(),
                    crate::components::IdentityAvatarProps {
                        seed: node.id.clone(),
                        alt_text: name.clone(),
                        blob_ref: None,
                        class: "avatar avatar-img".into(),
                        test_id: None,
                    },
                ),
                stack(
                    "grow",
                    vec![
                        paragraph("title", name),
                        paragraph(
                            "sub",
                            dashboard_realm_description(node.description.as_deref()),
                        ),
                    ],
                ),
            ];
            if remark.is_some_and(|r| !r.local_name.trim().is_empty()) {
                children.push(paragraph(
                    "pill muted xs dashboard-realm-tree-realm-remark-badge",
                    tr("dashboard.realm_remark"),
                ));
            }
            if let Some(status) = ctx
                .state_store
                .read(|s| s.realm_state_snapshot_sync_status(&node.id))
            {
                use crate::realm_state_snapshot::RealmStateSnapshotTrustState;
                let key = match status.trust_state {
                    RealmStateSnapshotTrustState::LowerTrust => {
                        Some("dashboard.snapshot_lower_trust")
                    }
                    RealmStateSnapshotTrustState::Degraded => Some("dashboard.snapshot_degraded"),
                    _ => None,
                };
                if let Some(key) = key {
                    children.push(paragraph(
                        "pill muted xs dashboard-realm-tree-snapshot-badge",
                        tr(key),
                    ));
                }
            }
            children.push(paragraph(
                "pill muted xs",
                tr(projection_kind_label(node.kind)),
            ));
            realm_rows.push(nav_view(
                ctx.clone(),
                Route::Realm {
                    realm_id: node.id.clone(),
                },
                "m-list-item dashboard-realm-tree-card",
                children,
            ));
        }
        let mut workspace_sections = Vec::new();
        if !realm_rows.is_empty() {
            workspace_sections.push(stack(
                "surface realm-tree-summary",
                vec![
                    line(
                        "row surface-head",
                        vec![
                            plain(tr(recent_projection_collection_label(
                                has_realms, has_spaces,
                            ))),
                            nav_view(
                                ctx.clone(),
                                Route::Directory,
                                "btn icon sm ghost ml-auto",
                                vec![crate::components::ui_icon("search")],
                            ),
                        ],
                    ),
                    stack("stack-sm dashboard-realm-list", realm_rows),
                ],
            ));
        }
        let strand_rows = strands
            .into_iter()
            .take(5)
            .map(|strand| {
                vec![
                    plain(strand.title),
                    plain(tr(projection_object_state_label(&strand.state))),
                    plain(
                        strand
                            .fields
                            .get("due_at")
                            .or_else(|| strand.fields.get("due"))
                            .and_then(|value| value.as_str())
                            .unwrap_or("-")
                            .to_owned(),
                    ),
                ]
            })
            .collect::<Vec<_>>();
        if !strand_rows.is_empty() {
            workspace_sections.push(stack(
                "surface recent-boards",
                vec![
                    line(
                        "row surface-head",
                        vec![surface_title(tr("dashboard.recent_strands"))],
                    ),
                    recent_strands_table(strand_rows),
                ],
            ));
        }
        let notice_rows = notices
            .into_iter()
            .take(3)
            .map(|notice| -> View {
                let Some(identity) = notification_source_id(scope, &notice.id) else {
                    return empty();
                };
                let Some(source) = snapshot
                    .notification_projection
                    .iter()
                    .find(|item| item.notification_id() == notice.id)
                    .cloned()
                else {
                    return empty();
                };
                let direct = source.realm_id().is_some_and(|realm| {
                    crate::navigation_notifications::is_direct(
                        &snapshot,
                        &ctx.contact_rows.get(),
                        realm,
                    )
                });
                let target = crate::app::event_route(&ctx, &source, direct);
                let visit = ctx.clone();
                Box::new(
                    crate::presentation::widgets::internal_link()
                        .target(target.to_string())
                        .name(notice.render_title())
                        .on(glory::render::EventKind::Activate, move |_| {
                            crate::app::open_event(&visit, &source, direct);
                        })
                        .class("m-list-item dashboard-notification-card")
                        .semantics(Some(Box::new(glory::render::Semantics {
                            described_by: Some(identity.clone()),
                            ..Default::default()
                        })))
                        .fill(vec![
                            Box::new(
                                glory::ui::view()
                                    .class("sr-only dashboard-notification-provenance")
                                    .semantics(Some(Box::new(glory::render::Semantics {
                                        id: Some(identity),
                                        ..Default::default()
                                    })))
                                    .fill((
                                        glory::ui::text()
                                            .class("dashboard-notification-source-id")
                                            .content(notice.id.clone()),
                                        glory::ui::text().content(" · "),
                                        glory::ui::text()
                                            .class("dashboard-notification-source-kind")
                                            .content(notice.kind.clone()),
                                    )),
                            ) as View,
                            paragraph("avatar xs", if notice.read { "✓" } else { "!" }),
                            stack(
                                "grow",
                                vec![
                                    if notice.is_ghost {
                                        line(
                                            "row dashboard-notification-head",
                                            vec![
                                                paragraph(
                                                    "title f-13 dashboard-notification-title",
                                                    notice.render_title(),
                                                ),
                                                paragraph(
                                                    "badge member-badge member-badge-ghost dashboard-notification-ghost-badge",
                                                    tr("realm_admin.roster.keyless_ghost"),
                                                ),
                                            ],
                                        )
                                    } else {
                                        paragraph(
                                            "title f-13 dashboard-notification-title",
                                            notice.render_title(),
                                        )
                                    },
                                    paragraph(
                                        "sub dashboard-notification-body",
                                        notice.render_body(),
                                    ),
                                ],
                            ),
                            paragraph(
                                "pill muted xs dashboard-notification-kind",
                                tr(notice.kind_label_key),
                            ),
                        ]),
                )
            })
            .collect::<Vec<_>>();
        let mut columns = Vec::new();
        if !workspace_sections.is_empty() {
            columns.push(stack("stack", workspace_sections));
        }
        if !notice_rows.is_empty() {
            columns.push(stack(
                "surface pinned-notifications",
                vec![
                    line(
                        "row surface-head",
                        vec![surface_title(tr("nav.notifications"))],
                    ),
                    stack("stack-sm dashboard-notification-list", notice_rows),
                ],
            ));
        }
        let mut sections = vec![stack("metric-grid dashboard-metrics", metrics)];
        if !columns.is_empty() {
            sections.push(stack("dashboard-two-col", columns));
        }
        stack("dashboard-live", sections)
    });
    stack("timeline dashboard-panel", vec![panels])
}
fn dashboard_notification_summaries(
    snapshot: &ClientLocalState,
) -> Vec<DashboardNotificationSummary> {
    let mut notifications = snapshot
        .notification_projection
        .iter()
        .filter_map(|value| {
            let id = value.notification_id();
            let client_state = snapshot
                .notification_client_state
                .get(&id)
                .cloned()
                .unwrap_or_default();
            let archived = client_state.archived;
            if archived || crate::notification_sound::notification_suppressed(value, snapshot) {
                return None;
            }
            let kind = crate::state::projection::notifications::notification_kind_wire(
                &value.notification_kind(),
            )
            .to_owned();
            // Keep presentation provenance until rendering. Locale changes must not
            // translate literal previews that happen to match dictionary keys.
            let title = notification_title(value, &kind);
            let title_is_key = notification_title_is_key(value);
            let body = notification_body(value);
            let body_translation = notification_body_translation(value);
            Some(DashboardNotificationSummary {
                id,
                title,
                title_is_key,
                body,
                body_translation,
                kind,
                kind_label_key: dashboard_notification_kind_key(&value.notification_kind()),
                timestamp: arkret_sdk::canonical::format_timestamp_canonical(value.created_at()),
                read: !crate::notification_sound::notification_unread(value, snapshot),
                is_ghost: crate::state::projection::notifications::notification_is_ghost_authored(
                    value,
                    Some(snapshot),
                ),
            })
        })
        .collect::<Vec<_>>();
    notifications.sort_by(|left, right| right.timestamp.cmp(&left.timestamp));
    notifications
}

fn dashboard_recent_strands(
    raw_operations: &[crate::state::RawOperationRecord],
    realm_id: &str,
) -> Vec<crate::state::projection_views::StrandProjectionView> {
    if realm_id.trim().is_empty() {
        return Vec::new();
    }
    crate::views::kanban::strand_views_from_ops(raw_operations)
        .into_iter()
        .filter(|strand| strand.realm_id == realm_id)
        .collect()
}

fn dashboard_contacts_summary(contacts: &[crate::models::ContactView]) -> DashboardContactsSummary {
    let mut summary = DashboardContactsSummary::default();
    for contact in contacts {
        match contact.state {
            arkret_sdk::ContactState::Accepted => {
                summary.accepted += 1;
                if contact.direct_conversation.is_some()
                    || contact
                        .bidirectional_scopes
                        .contains(&ContactScope::DirectMessage)
                {
                    summary.direct_ready += 1;
                }
            }
            arkret_sdk::ContactState::PendingIncoming => summary.pending_incoming += 1,
            arkret_sdk::ContactState::PendingOutgoing => summary.pending_outgoing += 1,
            _ => {}
        }
    }
    summary
}

fn contact_summary_delta(summary: &DashboardContactsSummary) -> String {
    crate::i18n::tr_args(
        "dashboard.contacts_delta",
        &[
            ("pending", summary.pending().to_string()),
            ("direct", summary.direct_ready.to_string()),
        ],
    )
}

// Dashboard summaries display the durable projection without a separate feed.
use notification_summary::{
    notification_body, notification_body_translation, notification_title, notification_title_is_key,
};

// The projection label helpers below return i18n KEYS; render sites pass
// them through `tr()` (model helpers stay runtime-free so unit tests can
// assert the key table without a mounted UI runtime).

fn projection_kind_label(kind: RealmTreeNodeKind) -> &'static str {
    match kind {
        RealmTreeNodeKind::Realm => "dashboard.node_kind.realm",
        RealmTreeNodeKind::Space => "dashboard.node_kind.space",
    }
}

fn projection_collection_label(has_realms: bool, has_product_spaces: bool) -> &'static str {
    match (has_realms, has_product_spaces) {
        (true, true) => "dashboard.collection.realms_and_spaces",
        (false, true) => "dashboard.collection.spaces",
        _ => "dashboard.collection.realms",
    }
}

fn recent_projection_collection_label(has_realms: bool, has_product_spaces: bool) -> &'static str {
    match (has_realms, has_product_spaces) {
        (true, true) => "dashboard.collection.recent_realms_and_spaces",
        (false, true) => "dashboard.collection.recent_spaces",
        _ => "dashboard.collection.recent_realms",
    }
}

fn projection_collection_browse_label(has_realms: bool, has_product_spaces: bool) -> &'static str {
    match (has_realms, has_product_spaces) {
        (true, true) => "dashboard.collection.browse_realm_or_space",
        (false, true) => "dashboard.collection.browse_space",
        _ => "dashboard.collection.browse_realm",
    }
}

fn projection_collection_signin_label(has_realms: bool, has_product_spaces: bool) -> &'static str {
    match (has_realms, has_product_spaces) {
        (true, true) => "dashboard.collection.signin_realms_and_spaces",
        (false, true) => "dashboard.collection.signin_spaces",
        _ => "dashboard.collection.signin_realms",
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod locale_regression_tests;
