//! Device-local operation history, access audit and session diagnostics.
use std::collections::BTreeSet;
use std::rc::Rc;

use chrono::{DateTime, Utc};
use glory::prelude::*;
use serde_json::Value;

use crate::components::WriteState;
use crate::presentation::widgets::reactive_distinct;
use crate::presentation::{InksonContext, View};
use crate::state::RawOperationRecord;
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;

const EVENT_PAGE_SIZE: usize = 50;

#[derive(Clone, Debug, PartialEq)]
struct LogEntry {
    operation_id: String,
    realm_id: Option<String>,
    kind: String,
    target: Option<String>,
    received_at: DateTime<Utc>,
    state: Option<WriteState>,
    payload: Value,
}

impl LogEntry {
    fn from_record(record: &RawOperationRecord) -> Self {
        let payload = &record.payload;
        let event = payload
            .get("event")
            .filter(|e| e.get("kind").is_some())
            .unwrap_or(payload);
        let body = event
            .get("payload")
            .or_else(|| event.get("body"))
            .unwrap_or(event);
        let kind = event
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let target = match kind {
            arkret_wire::event_kind_str::SPACE_CREATE
            | arkret_wire::event_kind_str::STRAND_CREATE => {
                // Create targets come from the Event identity, including for local records
                // whose operation_id is a submission identifier.
                event
                    .get("event_id")
                    .and_then(Value::as_str)
                    .and_then(|id| arkret_sdk::EventId::new(id).ok())
                    .map(|id| {
                        if kind == arkret_wire::event_kind_str::SPACE_CREATE {
                            arkret_sdk::SpaceId::from_event_id(&id).into_string()
                        } else {
                            arkret_sdk::StrandId::from_event_id(&id).into_string()
                        }
                    })
            }
            _ => ["target_ref", "strand_id", "space_id", "target_space_id"]
                .iter()
                .find_map(|key| body.get(key).and_then(Value::as_str))
                .map(str::to_owned),
        };
        Self {
            operation_id: record.operation_id.clone(),
            realm_id: record.realm_id.clone(),
            kind: kind.to_owned(),
            target,
            received_at: record.received_at,
            state: payload
                .get("write_state")
                .and_then(Value::as_str)
                .and_then(WriteState::from_local_state),
            payload: payload.clone(),
        }
    }
    fn is_audit(&self) -> bool {
        self.kind == arkret_wire::event_kind_str::AUDIT_ACCESSED
    }
    fn needs_attention(&self) -> bool {
        self.state
            .is_some_and(|state| !matches!(state, WriteState::Synced | WriteState::Accepted))
    }
    fn matches(&self, filter: &str, query: &str) -> bool {
        let in_filter = match filter {
            "attention" => self.needs_attention(),
            "audit" => self.is_audit(),
            _ => true,
        };
        in_filter
            && [
                Some(self.kind.as_str()),
                Some(self.operation_id.as_str()),
                self.realm_id.as_deref(),
                self.target.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|text| text.to_lowercase().contains(query))
    }
}

fn filtered_entries(records: &[RawOperationRecord], filter: &str, query: &str) -> Vec<LogEntry> {
    let query = query.trim().to_lowercase();
    let mut entries: Vec<_> = records
        .iter()
        .map(LogEntry::from_record)
        .filter(|entry| entry.matches(filter, &query))
        .collect();
    entries.sort_by(|a, b| {
        b.received_at
            .cmp(&a.received_at)
            .then_with(|| b.operation_id.cmp(&a.operation_id))
    });
    entries
}

pub fn page(scope: &Scope, context: Rc<InksonContext>, route: crate::routes::Route) -> View {
    let query = scope.cage(String::new());
    let filter = scope.cage(
        if route == crate::routes::Route::Audit {
            "audit"
        } else {
            "all"
        }
        .to_owned(),
    );
    let limit = scope.cage(EVENT_PAGE_SIZE);
    let opened = scope.cage(BTreeSet::<String>::new());
    let controls_context = context.clone();
    let controls = reactive(context.locale, move |scope, _| {
        let context = controls_context.clone();
        line(
            "diagnostics-controls",
            vec![
                choice(
                    scope,
                    context.clone(),
                    "diagnostics-filter",
                    "diagnostics.filter",
                    filter,
                    vec![
                        ("all".into(), context.tr("diagnostics.filter.all")),
                        (
                            "attention".into(),
                            context.tr("diagnostics.filter.attention"),
                        ),
                        ("audit".into(), context.tr("diagnostics.filter.audit")),
                    ],
                    true,
                    move |next| {
                        filter.revise(|value| *value = next);
                        limit.revise(|value| *value = EVENT_PAGE_SIZE);
                    },
                ),
                field(
                    scope,
                    context,
                    "diagnostics-search",
                    "diagnostics.search",
                    query,
                    true,
                    false,
                    move |next| {
                        query.revise(|value| *value = next);
                        limit.revise(|value| *value = EVENT_PAGE_SIZE);
                    },
                ),
            ],
        )
    });
    let records_context = context.clone();
    let records = scope.bond(move || {
        let _ = records_context.state_revision.get();
        records_context.snapshot().raw_operations
    });
    let locale = context.locale;
    let source = scope.bond(move || {
        (
            records.get(),
            filter.get(),
            query.get(),
            limit.get(),
            locale.get(),
        )
    });
    let render = context.clone();
    let events = reactive_distinct(
        source,
        move |scope, (records, filter, query, limit_value, _)| {
            let context = render.clone();
            let entries = filtered_entries(&records, &filter, &query);
            let total = entries.len();
            let shown = total.min(limit_value);
            let summary = context.translated_args(scope, "diagnostics.count", move || {
                vec![("shown", shown.to_string()), ("total", total.to_string())]
            });
            let mut children = vec![paragraph("muted diagnostics-count", summary)];
            if entries.is_empty() {
                children.push(crate::components::empty_state(
                    scope,
                    context.clone(),
                    crate::components::EmptyStateProps {
                        title: context.tr("diagnostics.empty"),
                        kind: crate::components::EmptyStateKind::Empty,
                        message: Some(context.tr(if records.is_empty() {
                            "diagnostics.empty_device"
                        } else {
                            "diagnostics.empty_filter"
                        })),
                        test_id: Some("diagnostics-empty".into()),
                    },
                ));
            } else {
                children.push(stack(
                    "diagnostics-event-list",
                    entries
                        .into_iter()
                        .take(limit_value)
                        .enumerate()
                        .map(|(index, entry)| event_row(scope, &context, index, entry, opened))
                        .collect(),
                ));
            }
            if total > shown {
                children.push(action(
                    scope,
                    context,
                    "diagnostics-load-more",
                    "diagnostics.more",
                    "secondary",
                    true,
                    move || limit.revise(|value| *value = value.saturating_add(EVENT_PAGE_SIZE)),
                ));
            }
            stack("diagnostics-history", children)
        },
    );
    stack(
        "diagnostics-panel",
        vec![
            paragraph(
                "muted diagnostics-intro",
                context.translated(scope, "diagnostics.intro"),
            ),
            session_diagnostics(scope, &context),
            controls,
            events,
        ],
    )
}

fn event_row(
    scope: &Scope,
    context: &InksonContext,
    index: usize,
    entry: LogEntry,
    opened: Cage<BTreeSet<String>>,
) -> View {
    let state_label = entry
        .state
        .map(WriteState::localized_label)
        .unwrap_or_else(|| context.tr("diagnostics.observed"));
    let state_class = entry
        .state
        .map(|state| state.data_state())
        .unwrap_or("observed");
    let kind = if entry.kind.is_empty() {
        context.tr("diagnostics.unknown")
    } else {
        entry.kind.clone()
    };
    let timestamp = entry
        .received_at
        .with_timezone(&chrono::Local)
        .format("%m-%d %H:%M:%S")
        .to_string();
    let target = entry
        .target
        .as_deref()
        .or(entry.realm_id.as_deref())
        .map(short_protocol_id)
        .unwrap_or_else(|| short_protocol_id(&entry.operation_id));
    let accessible_label = format!("{kind}, {target}, {state_label}, {timestamp}");
    // Button content must use passive groups and inline text, not paragraphs.
    let mut summary = Some(Box::new(group().fill(vec![
            Box::new(text().class("diagnostics-event-kind mono").content(kind)) as View,
            Box::new(text().class("muted diagnostics-event-target mono").content(target)),
            Box::new(
                text()
                    .class(format!("badge diagnostics-state is-{state_class}"))
                    .content(state_label),
            ),
            Box::new(text().class("muted diagnostics-event-time").content(timestamp)),
            crate::components::ui_icon("chevron-down"),
        ])) as View);
    let mut details = vec![detail(
        context,
        scope,
        "diagnostics.operation",
        entry.operation_id.clone(),
    )];
    if let Some(realm) = &entry.realm_id {
        details.push(detail(context, scope, "diagnostics.realm", realm.clone()));
    }
    if let Some(target) = &entry.target {
        details.push(detail(context, scope, "diagnostics.target", target.clone()));
    }
    details.push(detail(
        context,
        scope,
        "diagnostics.received",
        entry.received_at.to_rfc3339(),
    ));
    details.push(paragraph(
        "muted diagnostics-payload-label",
        context.translated(scope, "diagnostics.payload"),
    ));
    details.push(paragraph(
        "mono diagnostics-payload",
        serde_json::to_string_pretty(&entry.payload).unwrap_or_default(),
    ));
    let mut details = Some(stack("diagnostics-event-details", details));
    let identity = entry.operation_id.clone();
    let open = scope.bond({
        let identity = identity.clone();
        move || opened.with(|ids| ids.contains(&identity))
    });
    Box::new(
        sapid::collapsible(format!("diagnostic-event-{}-{index}", scope.id().slot()))
            .unstyled()
            .class("diagnostics-event-row")
            .label(accessible_label)
            .content_policy(sapid::ContentPolicy::KeepMounted)
            .open(open)
            .on_open_change(move |is_open| {
                opened.revise(|ids| {
                    if is_open {
                        ids.insert(identity.clone());
                    } else {
                        ids.remove(&identity);
                    }
                })
            })
            .trigger_content(move || summary.take().unwrap_or_else(empty))
            .content(move || details.take().unwrap_or_else(empty)),
    )
}

fn detail(context: &InksonContext, scope: &Scope, label: &str, value: String) -> View {
    line(
        "diagnostics-detail",
        vec![
            paragraph("muted", context.translated(scope, label)),
            paragraph("mono diagnostics-detail-value", value),
        ],
    )
}

fn session_diagnostics(scope: &Scope, context: &Rc<InksonContext>) -> View {
    let signer = crate::event_signer::signer_status()
        .map(|status| status.signer_did)
        .unwrap_or_else(|| context.tr("diagnostics.no_signer"));
    let mut content = Some(stack(
        "diagnostics-session-details",
        vec![
            detail(
                context,
                scope,
                "settings.server.station",
                context.base_url.get_untracked(),
            ),
            detail(
                context,
                scope,
                "settings.proof_mode.label",
                crate::operation::current_proof_mode().label_en().into(),
            ),
            detail(context, scope, "settings.signer.label", signer),
            super::dashboard::client_status(scope, context.clone()),
        ],
    ));
    Box::new(
        sapid::collapsible(format!("diagnostic-session-{}", scope.id().slot()))
            .unstyled()
            .class("diagnostics-session")
            .content_policy(sapid::ContentPolicy::KeepMounted)
            .label(context.translated(scope, "settings.session_diagnostics.title"))
            .content(move || content.take().unwrap_or_else(empty)),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    fn record(
        id: &str,
        time: &str,
        kind: &str,
        state: Option<&str>,
        body: Value,
    ) -> RawOperationRecord {
        RawOperationRecord {
            operation_id: id.into(),
            realm_id: Some("realm-a".into()),
            received_at: time.parse().unwrap(),
            payload: json!({"kind": kind, "write_state": state, "body": body}),
        }
    }
    #[test]
    fn audit_filter_preserves_registered_target_and_does_not_count_business_events() {
        let records = vec![
            record(
                "audit",
                "2026-12-01T01:00:00Z",
                "ak.audit.accessed",
                None,
                json!({"access_kind":"policy_audit_read", "target_ref":"target-a"}),
            ),
            record(
                "write",
                "2026-12-01T02:00:00Z",
                "ak.strand.create",
                Some("synced"),
                json!({"object":{"id":"target-b"}}),
            ),
        ];
        let entries = filtered_entries(&records, "audit", "TARGET-A");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].operation_id, "audit");
        assert_eq!(entries[0].state, None);
        assert!(filtered_entries(&records, "audit", "target-b").is_empty());
    }
    #[test]
    fn create_target_uses_event_identity_only() {
        let mut record = record(
            "submission",
            "2026-12-01T01:00:00Z",
            "ak.strand.create",
            None,
            json!({"object": {"id": "legacy-placeholder"}}),
        );
        assert_eq!(LogEntry::from_record(&record).target, None);
        let id = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [7; 32]);
        record.payload["event_id"] = json!(id.as_str());
        assert_eq!(
            LogEntry::from_record(&record).target,
            Some(arkret_sdk::StrandId::from_event_id(&id).into_string())
        );
    }
    #[test]
    fn attention_filter_includes_pending_and_failed_writes_only() {
        let records: Vec<_> = [
            None,
            Some("synced"),
            Some("accepted"),
            Some("queued"),
            Some("rejected"),
            Some("unconfirmed"),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, state)| {
            record(
                &index.to_string(),
                "2026-12-01T01:00:00Z",
                "ak.strand.update",
                state,
                json!({}),
            )
        })
        .collect();
        let entries = filtered_entries(&records, "attention", "");
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().all(LogEntry::needs_attention));
    }
    #[test]
    fn history_orders_by_received_time_and_searches_identifiers() {
        let records = vec![
            record(
                "newer",
                "2026-12-01T02:00:00Z",
                "ak.strand.move",
                Some("accepted"),
                json!({"strand_id":"target-a"}),
            ),
            record(
                "older",
                "2026-12-01T01:00:00Z",
                "ak.space.update",
                Some("synced"),
                json!({"space_id":"target-b"}),
            ),
        ];
        let entries = filtered_entries(&records, "all", "realm-a");
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.operation_id.as_str())
                .collect::<Vec<_>>(),
            vec!["newer", "older"]
        );
        assert_eq!(
            filtered_entries(&records, "all", "TARGET-B")[0].operation_id,
            "older"
        );
        assert_eq!(filtered_entries(&records, "all", "ak.strand").len(), 1);
    }
}
