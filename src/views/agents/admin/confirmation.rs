//! Confirm an already verified enrollment without a second runtime exchange.
use garth::agent_runtime::ReviewedRuntimeKey;

use super::*;

pub(super) fn view(
    scope: &Scope,
    context: Rc<InksonContext>,
    reviewed: ReviewedRuntimeKey,
    busy: glory::Bond<bool>,
    cancel: impl FnMut() + 'static,
    mut submit: impl FnMut(ReviewedRuntimeKey) + 'static,
) -> View {
    let valid = reviewed.verified();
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

    let private_replies = if includes_private_reply_action(valid.scope()) {
        paragraph(
            "callout agent-key-private-replies-confirm",
            context.translated(scope, "agents.private_replies.confirm"),
        )
    } else {
        empty()
    };
    let fingerprint = short_protocol_id(valid.public_key_digest().as_str());
    stack(
        "agent-key-verified-box",
        vec![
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
            private_replies,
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
                        scope.bond(move || !busy.get()),
                        move || submit(reviewed.clone()),
                    ),
                ],
            ),
        ],
    )
}
