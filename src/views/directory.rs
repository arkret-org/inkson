use std::rc::Rc;

use glory::prelude::*;

use crate::presentation::{InksonContext, View};
use crate::routes::Route;
use crate::transport::auth::{with_authed_api, with_directory_sdk_client};
use crate::views::settings::widgets::*;

// Never submit a pasted credential or a malformed object link to public search.
fn looks_like_link(candidate: &str) -> bool {
    let lower = candidate.trim().to_ascii_lowercase();
    lower.starts_with("web+arkret:") || lower.contains("#realm/") || lower.contains("://")
}

pub fn page(scope: &Scope, context: Rc<InksonContext>, _route: Route) -> View {
    let address = scope.cage(String::new());
    let query = scope.cage(String::new());
    let generation = scope.cage(0_u64);
    let next_cursor = scope.cage(None::<String>);
    let results = scope.cage(Vec::<arkret_models_discovery::PublicRealmDirectoryEntry>::new());
    let join_preview = scope.cage(
        None::<(
            arkret_models_kernel::governance::realm_invite_link::RealmInviteLinkToken,
            arkret_sdk::AccountId,
            arkret_sdk::SelfRealmJoinPreviewResponseBody,
        )>,
    );
    let busy = scope.cage(false);
    let weak = scope.downgrade();
    let search_context = context.clone();
    let rows_context = context.clone();

    let preview_card = reactive(join_preview, {
        let context = context.clone();
        let weak = weak.clone();
        move |scope, current| {
            let Some((credential, viewer, body)) = current else {
                return empty();
            };
            let preview = body.preview.clone();
            let realm = preview.realm_id.to_string();
            let title = preview
                .display_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| crate::views::helpers::short_protocol_id(&realm));
            let join_rule = serde_json::to_value(&preview.join_rule)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let history = serde_json::to_value(&preview.history_access)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let invite_action = |knock: bool| {
                let credential = credential.clone();
                let viewer = viewer.clone();
                let body = body.clone();
                let join_ctx = context.clone();
                let weak_join = weak.clone();
                let target_realm = realm.clone();
                action(
                    scope,
                    context.clone(),
                    if knock {
                        "directory-knock"
                    } else {
                        "directory-join-preview-accept"
                    },
                    if knock {
                        "setup.opt.join_rule.knock"
                    } else {
                        "directory.join_from_preview"
                    },
                    "btn sm primary",
                    scope.bond(move || !busy.get()),
                    move || {
                        let Some(owner) = weak_join.upgrade() else {
                            return;
                        };
                        let Some(active) = join_ctx.active_account.get_untracked() else {
                            return;
                        };
                        let ctx = join_ctx.clone();
                        let cred = credential.clone();
                        let viewer = viewer.clone();
                        let body = body.clone();
                        let dest = target_realm.clone();
                        let sess_gen = ctx.session_generation.get_untracked();
                        let acct_fence = Some(active.clone());
                        busy.revise(|b| *b = true);
                        spawn(&owner, async move {
                            let res = with_authed_api(
                                &ctx.base_url.get_untracked(),
                                ctx.token.get_untracked(),
                                |api| async move {
                                    if viewer != active.authority {
                                        anyhow::bail!("Invitation belongs to another account")
                                    }
                                    if knock {
                                        return api
                                            .knock_realm_invite_link(&cred, &active.authority)
                                            .await;
                                    }
                                    api.accept_realm_invite_link(
                                        &cred,
                                        &active.authority,
                                        None,
                                        Some((&viewer, &body)),
                                    )
                                    .await
                                },
                            )
                            .await;
                            busy.revise(|b| *b = false);
                            if !ctx.session_matches(sess_gen, &acct_fence) {
                                return;
                            }
                            match res {
                                Ok(progress) if progress.is_committed() => {
                                    if knock {
                                        crate::components::feedback::toast_success(
                                            "directory.knock_sent",
                                            vec![],
                                        );
                                        return;
                                    }
                                    join_preview.revise(|v| *v = None);
                                    ctx.selected_realm_id.revise(|v| *v = dest.clone());
                                    ctx.navigate(Route::Realm { realm_id: dest });
                                }
                                Ok(progress) => {
                                    join_preview.revise(|v| *v = None);
                                    crate::components::feedback::toast_error(
                                        "feedback.directory_search_failed",
                                        vec![],
                                        progress.rejection_reason_code,
                                    );
                                }
                                Err(err) => crate::components::feedback::toast_error(
                                    "feedback.directory_search_failed",
                                    vec![],
                                    Some(err.display()),
                                ),
                            }
                        });
                    },
                )
            };
            stack(
                "event content-card directory-join-preview",
                vec![
                    crate::presentation::widgets::line(
                        "event-head",
                        vec![
                            heading(3, "", title),
                            paragraph(
                                "badge",
                                context.translated(scope, "directory.preview_badge"),
                            ),
                        ],
                    ),
                    paragraph("mono muted", realm.clone()),
                    if preview.mls_activated {
                        paragraph("muted", context.translated(scope, "mls.join.grant_notice"))
                    } else {
                        empty()
                    },
                    crate::presentation::widgets::line(
                        "actions",
                        vec![paragraph("badge", join_rule), paragraph("badge", history)],
                    ),
                    crate::presentation::widgets::line(
                        "actions",
                        vec![
                            if matches!(
                                preview.join_rule,
                                arkret_wire::JoinRule::KnockRestricted
                                    | arkret_wire::JoinRule::Knock
                            ) {
                                invite_action(true)
                            } else {
                                empty()
                            },
                            invite_action(false),
                            action(
                                scope,
                                context.clone(),
                                "directory-join-preview-dismiss",
                                "common.cancel",
                                "btn sm secondary",
                                true,
                                move || join_preview.revise(|v| *v = None),
                            ),
                        ],
                    ),
                ],
            )
        }
    });

    let rows = reactive(results, move |scope, rows| {
        let context = rows_context.clone();
        let mut children = Vec::new();
        for entry in rows {
            let realm = entry.realm_id.to_string();
            let nav_ctx = context.clone();
            let target = realm.clone();
            let mut details = vec![
                heading(3, "", entry.public_metadata.display_name),
                paragraph("mono muted", realm),
            ];
            if let Some(summary) = entry.public_metadata.summary {
                details.push(paragraph("", summary));
            }
            details.push(action(
                scope,
                context.clone(),
                "directory-open-realm",
                "directory.open_realm",
                "btn sm secondary",
                true,
                move || {
                    nav_ctx
                        .selected_realm_id
                        .revise(|value| *value = target.clone());
                    nav_ctx.navigate(Route::Realm {
                        realm_id: target.clone(),
                    });
                },
            ));
            children.push(stack("event content-card directory-realm-result", details));
        }
        stack("directory-results", children)
    });

    let can_submit = scope.bond(move || {
        if busy.get() {
            return false;
        }
        let q = query.get();
        let trimmed = q.trim();
        let is_direct_link = looks_like_link(trimmed);
        is_direct_link || !address.get().trim().is_empty()
    });

    stack(
        "timeline directory-panel",
        vec![
            heading(
                2,
                "directory-title",
                context.translated(scope, "directory.title"),
            ),
            paragraph(
                "muted directory-description",
                context.translated(scope, "directory.subtitle"),
            ),
            crate::presentation::widgets::line(
                "actions",
                vec![
                    Box::new(
                        sapid::text_field()
                            .placeholder("https://directory.example")
                            .unstyled()
                            .class("input directory-address-input")
                            .name(context.translated(scope, "directory.address_label"))
                            .value(address)
                            .on_value_change(move |next| {
                                address.revise(|value| *value = next);
                                generation.revise(|value| *value = value.wrapping_add(1));
                                results.revise(|value| value.clear());
                                next_cursor.revise(|value| *value = None);
                            }),
                    ),
                    Box::new(
                        sapid::text_field()
                            .placeholder("ak:realm:... / web+arkret:... / keyword")
                            .unstyled()
                            .class("input directory-search-input")
                            .name(context.translated(scope, "directory.query_label"))
                            .value(query)
                            .on_value_change(move |next| {
                                generation.revise(|value| *value = value.wrapping_add(1));
                                query.revise(|value| *value = next);
                                join_preview.revise(|v| *v = None);
                                results.revise(Vec::clear);
                                next_cursor.revise(|v| *v = None);
                            }),
                    ),
                    action(
                        scope,
                        context.clone(),
                        "directory-search-button",
                        "common.search",
                        "btn primary",
                        can_submit,
                        move || {
                            if busy.get_untracked() {
                                return;
                            }
                            let q = query.get_untracked();
                            let trimmed = q.trim().to_owned();
                            let serial = generation.get_untracked();

                            // 1. Invite link -> pre-join preview WITHOUT triggering join (`G-17`).
                            if let Ok(credential) =
                                crate::transport::realm_invite_link::parse_realm_invite_link(
                                    &trimmed,
                                )
                            {
                                let Some(scope) = weak.upgrade() else { return };
                                let Some(active) = search_context.active_account.get_untracked()
                                else {
                                    return;
                                };
                                let ctx = search_context.clone();
                                let sess_gen = ctx.session_generation.get_untracked();
                                let acct_fence = Some(active.clone());
                                busy.revise(|v| *v = true);
                                spawn(&scope, async move {
                                    let cred_for_state = credential.clone();
                                    let viewer = active.authority.clone();
                                    let res = with_authed_api(
                                        &ctx.base_url.get_untracked(),
                                        ctx.token.get_untracked(),
                                        |api| async move {
                                            api.preview_realm_invite_link(
                                                &credential,
                                                &active.authority,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    busy.revise(|v| *v = false);
                                    if generation.get_untracked() != serial
                                        || !ctx.session_matches(sess_gen, &acct_fence)
                                    {
                                        return;
                                    }
                                    match res {
                                        Ok(body) => {
                                            join_preview.revise(|v| {
                                                *v = Some((cred_for_state, viewer, body))
                                            });
                                        }
                                        Err(err) => crate::components::feedback::toast_error(
                                            "feedback.directory_search_failed",
                                            vec![],
                                            Some(err.display()),
                                        ),
                                    }
                                });
                                return;
                            }

                            // 2. Shareable `web+arkret:` / `#realm/...` link -> local jump
                            //    (`G-26`).
                            if looks_like_link(&trimmed) {
                                if let Ok(opened) =
                                    crate::object_address::OpenedLink::parse(&trimmed)
                                    && opened.address.address_link_kind
                                        == arkret_sdk::AddressLinkKind::Reference
                                    && opened.token.is_none()
                                    && opened.route() != Route::Directory
                                {
                                    search_context.navigate(opened.route());
                                } else {
                                    crate::components::feedback::toast_error(
                                        "object_link.error.unavailable",
                                        vec![],
                                        None,
                                    );
                                }
                                return;
                            }

                            // 3. Exact `ak:realm:...` resolve (`G-26`) or keyword search.
                            let Some(scope) = weak.upgrade() else { return };
                            let base = search_context.base_url.get_untracked();
                            let token = search_context.token.get_untracked();
                            let directory = address.get_untracked();
                            busy.revise(|value| *value = true);
                            spawn(&scope, async move {
                                if let Ok(exact_id) = arkret_sdk::RealmId::new(trimmed.clone()) {
                                    let outcome = with_directory_sdk_client(
                                        &base,
                                        &directory,
                                        token,
                                        |http| async move {
                                            crate::transport::directory::resolve_realm_exact(
                                                &http, exact_id,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    busy.revise(|value| *value = false);
                                    if generation.get_untracked() != serial {
                                        return;
                                    }
                                    match outcome {
                                        Ok(entry) => {
                                            next_cursor.revise(|v| *v = None);
                                            results.revise(|v| *v = vec![entry]);
                                        }
                                        Err(error) => crate::components::feedback::toast_error(
                                            "feedback.directory_search_failed",
                                            vec![],
                                            Some(error.display()),
                                        ),
                                    }
                                } else {
                                    let outcome = with_directory_sdk_client(
                                        &base,
                                        &directory,
                                        token,
                                        |http| async move {
                                            crate::transport::directory::search_realms(
                                                &http, &trimmed, None,
                                            )
                                            .await
                                        },
                                    )
                                    .await;
                                    busy.revise(|value| *value = false);
                                    if generation.get_untracked() != serial {
                                        return;
                                    }
                                    match outcome {
                                        Ok(page) => {
                                            next_cursor.revise(|value| *value = page.next_cursor);
                                            results.revise(|value| *value = page.realms);
                                        }
                                        Err(error) => crate::components::feedback::toast_error(
                                            "feedback.directory_search_failed",
                                            vec![],
                                            Some(error.display()),
                                        ),
                                    }
                                }
                            });
                        },
                    ),
                ],
            ),
            preview_card,
            rows,
            reactive(next_cursor, {
                let context = context.clone();
                move |scope, cursor| {
                    if cursor.is_some() {
                        paragraph("muted", context.translated(scope, "directory.more_hint"))
                    } else {
                        empty()
                    }
                }
            }),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::looks_like_link;

    #[test]
    fn malformed_links_stay_out_of_public_search() {
        assert!(looks_like_link("WEB+ARKRET:realm/bad?token=private"));
        assert!(looks_like_link(
            "https://example.org/#realm/bad?token=private"
        ));
        assert!(!looks_like_link("ak:realm:example"));
        assert!(!looks_like_link("project meeting"));
    }
}
