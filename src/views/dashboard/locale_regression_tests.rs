use super::*;
use crate::i18n::UiLocale;
use crate::transport::auth::ApiCallError;

fn feedback_values(checks: &[DashboardHealthCheck]) -> Vec<String> {
    let contacts = DashboardContactsSummary {
        accepted: 2,
        pending_incoming: 1,
        pending_outgoing: 2,
        direct_ready: 2,
    };
    let contact_status = [
        "dashboard.contacts_loading",
        "dashboard.contacts_unavailable",
    ];
    let mut values = vec![
        contact_summary_delta(&contacts),
        dashboard_realm_description(None),
        dashboard_realm_description(Some("dashboard.open_board")),
        dashboard_realm_description(Some("Original {error} {version} / 原文")),
        dashboard_realm_description(Some("")),
        tr(dashboard_notification_kind_key(
            &arkret_sdk::NotificationKind::Message,
        )),
    ];
    values.extend(contact_status.iter().map(|key| tr(key)));
    for state in [
        arkret_sdk::ObjectState::Active,
        arkret_sdk::ObjectState::Archived,
        arkret_sdk::ObjectState::Redacted,
    ] {
        values.push(tr(projection_object_state_label(&state)));
    }
    for check in checks.iter() {
        values.push(tr(check.name_key));
        values.push(check.value.render());
    }
    values
}
#[test]
fn cached_dashboard_health_and_contact_status_rerender_without_replacing_results() {
    let problem: arkret_sdk::Problem = serde_json::from_value(serde_json::json!({
        "type": "https://arkret.org/problems/internal_error", "title": "Internal error",
        "status": 500, "detail": "private server detail / 原文", "code": "internal_error"
    }))
    .unwrap();
    let checks = vec![
        DashboardHealthCheck::new(
            "dashboard.health.describe",
            DashboardHealthValue::Service {
                service: arkret_sdk::ServiceKind::Station,
                version: arkret_sdk::ServiceProtocolVersion::V1,
            },
        ),
        DashboardHealthCheck::new("dashboard.health.sync", DashboardHealthValue::Profiles(9)),
        DashboardHealthCheck::new(
            "dashboard.health.identity",
            DashboardHealthValue::EndpointError(
                "Original {error} {count} / dashboard.health.error / 原文".to_owned(),
            ),
        ),
        DashboardHealthCheck::new(
            "dashboard.health.api",
            DashboardHealthValue::ApiError(Rc::new(ApiCallError::Failed(
                crate::api_error::TransportClientError {
                    status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                    error: problem,
                }
                .into(),
            ))),
        ),
        DashboardHealthCheck::new(
            "dashboard.health.api",
            DashboardHealthValue::ApiError(Rc::new(ApiCallError::Unavailable(anyhow::anyhow!(
                "private unavailable diagnostic"
            )))),
        ),
        DashboardHealthCheck::new(
            "dashboard.health.api",
            DashboardHealthValue::ApiError(Rc::new(ApiCallError::AuthExpired(anyhow::anyhow!(
                "private session diagnostic"
            )))),
        ),
        DashboardHealthCheck::new(
            "dashboard.health.api",
            DashboardHealthValue::ApiError(Rc::new(ApiCallError::Failed(anyhow::anyhow!(
                "{}",
                "Local {error} / 原文"
            )))),
        ),
    ];
    let expected = |language: UiLocale| {
        let mut values = if language == UiLocale::Zh {
            vec![
                "待处理 3 · 私聊 2",
                "打开看板",
                "消息",
                "正在加载联系人",
                "联系人暂不可用",
                "活跃",
                "已归档",
                "已删改",
                "服务说明",
                "同步",
                "9 个配置档",
                "身份",
                "错误：Original {error} {count} / dashboard.health.error / 原文",
                "错误：与服务器通信时出现问题。请重试。",
                "错误：服务器当前不可用。请检查服务器地址,或稍等片刻后重试。",
                "错误：登录已过期。请重新登录以继续。",
                "错误：Local {error} / 原文",
            ]
        } else {
            vec![
                "Pending 3 · Direct 2",
                "Open Board",
                "message",
                "Loading contacts",
                "Contacts unavailable",
                "active",
                "archived",
                "redacted",
                "Describe",
                "Sync",
                "9 profiles",
                "Identity",
                "Error: Original {error} {count} / dashboard.health.error / 原文",
                "Error: Something went wrong while talking to the server. Try again.",
                "Error: The server is unavailable right now. Check the server address, or wait a moment and try again.",
                "Error: Your session has expired. Sign in again to continue.",
                "Error: Local {error} / 原文",
            ]
        };
        values.extend([
            "dashboard.open_board",
            "Original {error} {version} / 原文",
            "",
            "station v1.0",
            "API",
            "API",
            "API",
            "API",
        ]);
        let mut values = values
            .into_iter()
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        values.sort();
        values
    };
    for language in [UiLocale::En, UiLocale::Zh, UiLocale::En] {
        crate::i18n::with_test_locale(language, || {
            let mut values = feedback_values(&checks);
            values.sort();
            assert_eq!(values, expected(language));
            assert!(values.iter().all(|value| !value.contains("private")));
        });
    }
}
