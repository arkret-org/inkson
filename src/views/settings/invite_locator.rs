//! Server-issued invite-locator URL and QR helpers.

use super::controller::SettingsSessionStamp;

#[derive(Clone, Default, PartialEq)]
pub(super) struct InviteLocatorState {
    pub entries: Vec<arkret_sdk::InviteLocatorListEntry>,
    pub next_cursor: Option<String>,
    pub session: Option<SettingsSessionStamp>,
    pub id: String,
    pub token: String,
    pub status: String,
    pub busy: bool,
    // A rotation and its definitive not-found fallback are distinct writes.
    // Retain both keys across a lost response and a user-triggered retry.
    pub pending_issue: Option<LocatorIssueKeys>,
}

#[derive(Clone, PartialEq)]
pub(super) struct LocatorIssueKeys {
    pub issue: String,
    rotate: String,
}

impl Default for LocatorIssueKeys {
    fn default() -> Self {
        Self {
            issue: crate::operation::uuid_v7(),
            rotate: crate::operation::uuid_v7(),
        }
    }
}

pub(super) fn build_invite_locator_url(base_url: &str, locator_token: &str) -> String {
    let base = base_url.trim_end_matches('/');
    format!("{base}/_arkret/open/invite-locators/resolve#token={locator_token}")
}

pub(super) async fn issue_invite_locator(
    client: arkret_sdk::http_client::Client,
    key: &str,
) -> anyhow::Result<arkret_sdk::InviteLocatorIssueResponseBody> {
    client
        .issue_invite_locator(
            &arkret_sdk::InviteLocatorIssueRequestBody {
                replaces_locator_id: None,
                ttl_ms: Some(arkret_sdk::INVITE_LOCATOR_DEFAULT_TTL_MS),
                one_time_use: Some(false),
                display_hint: None,
            },
            key,
        )
        .await
        .map_err(anyhow::Error::from)
}

pub(super) async fn rotate_invite_locator(
    client: arkret_sdk::http_client::Client,
    locator_id: String,
    keys: &LocatorIssueKeys,
) -> anyhow::Result<arkret_sdk::InviteLocatorIssueResponseBody> {
    let result = client
        .issue_invite_locator(
            &arkret_sdk::InviteLocatorIssueRequestBody {
                replaces_locator_id: Some(arkret_identifiers::InviteLocatorId::new(locator_id)?),
                ttl_ms: None,
                one_time_use: None,
                display_hint: None,
            },
            &keys.rotate,
        )
        .await;
    match result {
        // Expired/revoked locators cannot be rotated. Issue a fresh one only
        // after a definitive not_found; never retry an ambiguous write failure.
        Err(arkret_sdk::http_client::Error::Api {
            status: 404, error, ..
        }) if error.code() == arkret_sdk::error_codes::ErrorCode::NOT_FOUND => {
            issue_invite_locator(client, &keys.issue).await
        }
        other => other.map_err(anyhow::Error::from),
    }
}

pub(super) fn render_invite_locator_qr_svg(locator_url: &str) -> String {
    if locator_url.trim().is_empty() {
        return String::new();
    }
    match qrcode::QrCode::with_error_correction_level(locator_url.as_bytes(), qrcode::EcLevel::M) {
        Ok(code) => code
            .render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(192, 192)
            .quiet_zone(true)
            .build(),
        Err(_) => String::new(),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[tokio::test]
    async fn expired_invite_locator_refresh_issues_a_new_link() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let locator_id = "ak:invite_locator:0196419b-0000-7000-8000-000000000000";
        let server = std::thread::spawn(move || {
            let mut rotation_key = None;
            for (path, status, response) in [
                (arkret_sdk::INVITE_LOCATOR_ISSUE_PATH, "503 Service Unavailable",
                    serde_json::to_string(&arkret_sdk::Problem::from_code("temporarily_unavailable","retry locator issue")).unwrap()),
                (arkret_sdk::INVITE_LOCATOR_ISSUE_PATH, "404 Not Found",
                 serde_json::to_string(&arkret_sdk::Problem::from_code("not_found", "invite locator not found")).unwrap()),
                (arkret_sdk::INVITE_LOCATOR_ISSUE_PATH, "200 OK",
                 serde_json::json!({"locator_id": locator_id, "locator_token": "fresh-token", "expires_at": "2026-09-07T07:00:00.000Z", "single_use": false}).to_string()),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                let mut request = Vec::new();
                loop {
                    let mut buffer = [0; 4096];
                    let count = socket.read(&mut buffer).unwrap();
                    assert!(count > 0);
                    request.extend_from_slice(&buffer[..count]);
                    if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                        let length: usize = headers.lines().find_map(|line| line.strip_prefix("content-length:")).unwrap().trim().parse().unwrap();
                        if request.len() >= end + 4 + length {
                            assert!(headers.starts_with(&format!("post /{path} http/1.1")));
                            let key = headers.lines().find_map(|line|line.strip_prefix("idempotency-key:")).unwrap().trim().to_owned();
                            assert!(!key.is_empty());
                            match status {
                                "503 Service Unavailable" => rotation_key=Some(key),
                                "404 Not Found" => assert_eq!(rotation_key.as_ref(),Some(&key)),
                                _=>assert_ne!(rotation_key.as_ref(),Some(&key)),
                            }
                            let body: serde_json::Value = serde_json::from_slice(&request[end + 4..]).unwrap();
                            if status == "200 OK" {
                                assert!(body.get("replaces_locator_id").is_none());
                                assert_eq!(body["ttl_ms"], 900_000);
                                assert_eq!(body["single_use"], false);
                            } else {
                                assert_eq!(body["replaces_locator_id"], locator_id);
                                assert!(body.get("ttl_ms").is_none());
                                assert!(body.get("single_use").is_none());
                            }
                            break;
                        }
                    }
                }
                write!(socket, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
            }
        });
        let client = arkret_sdk::http_client::ClientBuilder::new(
            url::Url::parse(&format!("http://{address}")).unwrap(),
        )
        .allow_insecure_localhost()
        .build()
        .unwrap();
        let keys = LocatorIssueKeys::default();
        assert!(
            rotate_invite_locator(client.clone(), locator_id.to_owned(), &keys)
                .await
                .is_err()
        );
        let outcome = rotate_invite_locator(client, locator_id.to_owned(), &keys)
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(outcome.locator_token, "fresh-token");
        assert!(!outcome.one_time_use);
    }
}

pub(crate) fn page(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
) -> crate::presentation::View {
    let controller = super::controller::SettingsController::new(scope, context.clone());
    controller.clone().manage_invites(None, None);
    super::widgets::stack(
        "account-invite-page",
        vec![
            panel(context.clone(), controller),
            crate::views::realm_admin::private_admission::panel(context, None),
        ],
    )
}

pub(super) fn panel(
    context: std::rc::Rc<crate::presentation::InksonContext>,
    controller: super::controller::SettingsController,
) -> crate::presentation::View {
    use std::rc::Rc;

    use super::widgets::{action, line, paragraph, reactive, stack};
    let locator = controller.invite_locator;
    reactive(locator, move |scope, state| {
        let state = if state.session.as_ref() == Some(&controller.settings_session.capture()) {
            state
        } else {
            Default::default()
        };
        let context = context.clone();
        let issue = controller.clone();
        let revoke = controller.clone();
        let url = if state.token.is_empty() {
            String::new()
        } else {
            build_invite_locator_url(&context.base_url.get(), &state.token)
        };
        let card = invite_locator_card(
            scope,
            context.clone(),
            InviteLocatorCardProps {
                has_session: !context.token.get().is_empty(),
                url,
                status: state.status,
                busy: state.busy,
                has_locator: !state.id.is_empty(),
                onrefresh: Rc::new(move |()| issue.clone().change_invite_locator(false)),
                onrevoke: Rc::new(move |()| revoke.clone().change_invite_locator(true)),
            },
        );
        let mut items = vec![card];
        let reload = controller.clone();
        items.push(action(
            scope,
            context.clone(),
            "locator-list-refresh",
            "settings.invite_locator.reload",
            "secondary",
            !state.busy,
            move || reload.clone().manage_invites(None, None),
        ));
        for entry in state.entries {
            let label = match entry.state {
                arkret_sdk::InviteLocatorListState::Active => "settings.invite_locator.active",
                arkret_sdk::InviteLocatorListState::ConsumedRevocable => {
                    "settings.invite_locator.consumed"
                }
            };
            let id = entry.locator_id;
            let manage = controller.clone();
            items.push(line(
                "locator-list-entry",
                vec![
                    paragraph("locator-id", id.to_string()),
                    paragraph("locator-state", context.translated(scope, label)),
                    paragraph("locator-expiry", entry.expires_at.to_string()),
                    action(
                        scope,
                        context.clone(),
                        "locator-list-revoke",
                        "settings.invite_locator.revoke",
                        "secondary",
                        !state.busy,
                        move || manage.clone().manage_invites(None, Some(id.clone())),
                    ),
                ],
            ));
        }
        if let Some(cursor) = state.next_cursor {
            let next = controller.clone();
            items.push(action(
                scope,
                context.clone(),
                "locator-list-next",
                "settings.invite_locator.next",
                "secondary",
                !state.busy,
                move || next.clone().manage_invites(Some(cursor.clone()), None),
            ));
        }
        stack("locator-management", items)
    })
}

#[derive(Clone)]
pub struct InviteLocatorCardProps {
    pub has_session: bool,
    pub url: String,
    pub status: String,
    pub busy: bool,
    pub has_locator: bool,
    pub onrefresh: std::rc::Rc<dyn Fn(())>,
    pub onrevoke: std::rc::Rc<dyn Fn(())>,
}
pub fn invite_locator_card(
    scope: &glory::Scope,
    context: std::rc::Rc<crate::presentation::InksonContext>,
    props: InviteLocatorCardProps,
) -> crate::presentation::View {
    use super::widgets::*;
    let refresh = props.onrefresh;
    let revoke = props.onrevoke;
    let mut head = vec![plain(
        context.translated(scope, "settings.invite_locator.title"),
    )];
    if props.has_session {
        let refresh_label = context.translated(
            scope,
            if props.has_locator {
                "common.refresh"
            } else {
                "settings.invite_locator.generate"
            },
        );
        head.push(line(
            "invite-locator-head-actions",
            vec![
                paragraph(
                    "invite-locator-expiry",
                    context.translated(scope, "settings.invite_locator.expiry"),
                ),
                Box::new(
                    sapid::button()
                        .unstyled()
                        .class(
                            "btn secondary invite-locator-action settings-invite-locator-refresh",
                        )
                        .name(refresh_label)
                        .enabled(!props.busy)
                        .fill(glory::ui::group().fill((
                            crate::components::ui_icon("refresh"),
                            glory::ui::text().content(refresh_label),
                        )))
                        .on_press(move || refresh(())),
                ),
                action(
                    scope,
                    context.clone(),
                    "settings-invite-locator-revoke",
                    "settings.invite_locator.revoke",
                    "secondary",
                    !props.busy && props.has_locator,
                    move || revoke(()),
                ),
            ],
        ));
    }
    let mut children = vec![line("event-head invite-locator-head", head)];
    if props.has_session {
        children.push(paragraph(
            "muted",
            context.translated(scope, "settings.invite_locator.scope"),
        ));
        if !props.status.is_empty() {
            children.push(paragraph(
                "muted settings-invite-locator-status",
                props.status,
            ));
        }
        if !props.url.trim().is_empty() {
            let svg = render_invite_locator_qr_svg(&props.url);
            children.push(stack(
                "settings-invite-locator-url-pane",
                vec![crate::components::qr_share_panel(
                    scope,
                    context.clone(),
                    crate::components::QrSharePanelProps {
                        qr_svg: svg,
                        url: props.url,
                        qr_aria_label: context.tr("settings.invite_locator.qr_aria"),
                        url_aria_label: context.tr("settings.invite_locator.url_aria"),
                        qr_test_id: "settings-invite-locator-qr".into(),
                        url_test_id: "settings-invite-locator-url".into(),
                        copy_test_id: "settings-invite-locator-copy".into(),
                        url_rows: 4,
                    },
                )],
            ));
        }
    } else {
        children.push(paragraph(
            "muted settings-invite-locator-signed-out",
            context.translated(scope, "settings.invite_locator.sign_in"),
        ));
    }
    stack(
        "event settings-card-span-2 invite-locator-card settings-invite-locator-card",
        children,
    )
}
