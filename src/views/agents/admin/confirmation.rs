//! Review the frozen request and the signed response in the same view owner.
use garth::agent_runtime::{PendingRuntimeKey, ReviewedRuntimeKey};

use super::*;

pub(super) fn view(
    scope: &Scope,
    context: Rc<InksonContext>,
    pending: PendingRuntimeKey,
    busy: glory::Bond<bool>,
    cancel: impl FnMut() + 'static,
    mut submit: impl FnMut(ReviewedRuntimeKey) + 'static,
) -> View {
    let valid = pending.verified();
    let mut detail_items = vec![
        paragraph(
            "mono muted",
            format!("Agent: {}", valid.claim().agent_account_id),
        ),
        paragraph(
            "mono muted",
            format!("Controller: {}", valid.claim().controller_account_id),
        ),
        paragraph(
            "mono muted",
            format!("PCR: {}", valid.claim().principal_control_realm_id),
        ),
        paragraph(
            "mono muted",
            format!("SHA-256: {}", valid.public_key_digest()),
        ),
    ];
    if !valid.replaces_keys().is_empty() {
        detail_items.push(paragraph(
            "muted",
            format!(
                "{}: {}",
                crate::i18n::tr("agents.key.replaces"),
                valid.replaces_keys().join(", ")
            ),
        ));
    }
    let mut detail_box = Some(stack("nested-card", detail_items));

    let exchange = match serde_json::to_string(pending.request()) {
        Ok(exchange) => exchange,
        Err(error) => return paragraph("callout danger", error.to_string()),
    };
    let fingerprint = short_protocol_id(valid.public_key_digest().as_str());
    let signed_response = scope.cage(String::new());
    let reviewed = {
        scope.bond(move || {
            let raw = signed_response.get();
            if raw.trim().is_empty() {
                return None;
            }
            Some(
                pending
                    .review_response(&raw, crate::clock::now_utc_millis())
                    .map_err(|_| ()),
            )
        })
    };
    stack(
        "agent-key-verified-box",
        vec![
            paragraph(
                "muted",
                context.translated(scope, "agents.key.exchange_instructions"),
            ),
            paragraph("mono", exchange),
            Box::new(
                sapid::text_field()
                    .unstyled()
                    .class("input mono agent-key-candidate")
                    .multiline(true)
                    .value(signed_response)
                    .on_value_change(move |next| signed_response.revise(|v| *v = next)),
            ),
            reactive(reviewed, {
                let context = context.clone();
                move |scope, result| match result {
                    None => empty(),
                    Some(Err(())) => paragraph(
                        "callout danger agent-key-response-error",
                        context.translated(scope, "agents.key.response_invalid"),
                    ),
                    Some(Ok(_)) => paragraph(
                        "badge green agent-key-response-verified",
                        context.translated(scope, "agents.key.response_verified"),
                    ),
                }
            }),
            line(
                "event-head",
                vec![
                    paragraph(
                        "badge green",
                        context.translated(scope, "agents.key.verified"),
                    ),
                    paragraph("mono", fingerprint),
                ],
            ),
            Box::new(
                sapid::collapsible(format!("agent-key-details-{}", scope.id().slot()))
                    .unstyled()
                    .class("agent-key-details-collapsible")
                    .label(context.translated(scope, "agents.key.details_toggle"))
                    .default_open(false)
                    .content(move || detail_box.take().unwrap_or_else(empty)),
            ),
            line(
                "actions",
                vec![
                    action(
                        scope,
                        context.clone(),
                        "agent-key-authorize-cancel",
                        "common.cancel",
                        "secondary",
                        true,
                        cancel,
                    ),
                    action(
                        scope,
                        context.clone(),
                        "agent-key-authorize-submit",
                        "agents.key.sign_authorize",
                        "primary",
                        scope.bond(move || !busy.get() && matches!(reviewed.get(), Some(Ok(_)))),
                        move || {
                            let Some(Ok(approval)) = reviewed.get() else {
                                return;
                            };
                            submit(approval);
                        },
                    ),
                ],
            ),
        ],
    )
}

#[cfg(test)]
mod tests;
