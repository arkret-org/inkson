//! Review one exact accepted reaction source before publishing moderation.
use super::native::{block, button};
use super::*;
use crate::presentation::widgets::{empty, line, paragraph, reactive_distinct};

#[derive(Clone)]
struct Review {
    target: arkret_sdk::MessageId,
    scope: arkret_sdk::ScopeRef,
    entry: arkret_sdk::ReactionCurrentEntry,
}

impl PartialEq for Review {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
            && self.scope == other.scope
            && self.entry.actor_id == other.entry.actor_id
            && self.entry.key == other.entry.key
            && self.entry.source == other.entry.source
    }
}

fn reviews(store: &LocalStateStore, message: &ChatMessage) -> Vec<Review> {
    if message.redacted {
        return Vec::new();
    }
    let Some(view) = store.current_product_view() else {
        return Vec::new();
    };
    if view.realm_id != message.realm_id
        || store
            .current_product_cut_generation(&view.realm_id)
            .is_none()
    {
        return Vec::new();
    }
    let Some(target) = message
        .protocol_message_id
        .as_deref()
        .and_then(|id| arkret_sdk::MessageId::new(id).ok())
    else {
        return Vec::new();
    };
    let Some(scope) = message
        .protocol_content
        .as_ref()
        .map(|content| &content.scope)
        .or(message.local_scope.as_ref())
    else {
        return Vec::new();
    };
    let Ok(Some(entries)) = view.message_reactions(&target, scope) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .map(|entry| Review {
            target: target.clone(),
            scope: scope.clone(),
            entry,
        })
        .collect()
}

fn operation(
    context: &ChatCommandContext,
    review: &Review,
) -> anyhow::Result<crate::operation::LocalOperation> {
    anyhow::ensure!(
        review
            .scope
            .realm_id_opt()
            .is_some_and(|realm| realm.as_str() == context.selected_realm_id),
        "reaction review belongs to another Realm"
    );
    let payload = arkret_sdk::ReactionRemovePayload {
        target_ref: review.target.to_string(),
        key: review.entry.key.clone(),
        annotation: None,
        encrypted_payload: None,
        reaction_actor_id: Some(review.entry.actor_id.clone()),
        expected_reaction_event_id: Some(review.entry.source.event_id.clone()),
    };
    payload.validate()?;
    crate::operation::TypedOperationBuilder::new::<arkret_sdk::event_spec::ReactionRemove>(
        &context.selected_realm_id,
        context.principal_id.as_str(),
        payload,
    )
    .effective_scope(review.scope.clone())
    .target_ref(review.target.as_str())
    .build_sdk_event("inkson")
}

pub(super) fn controls(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    row: Cage<ChatMessage>,
    context: Bond<timeline_surface::ChatTimelineContext>,
    private: bool,
) -> View {
    if private {
        return empty();
    }
    reactive_distinct(scope.bond(move || row.get()), move |scope, message| {
        let options = app.state_store.read(|store| reviews(store, &message));
        if options.is_empty() {
            return empty();
        }
        let selected = scope.cage(None::<Review>);
        let pending = scope.cage(false);
        let review_app = app.clone();
        let chooser = line(
            "chat-reaction-moderation-choices",
            options
                .into_iter()
                .map(|review| {
                    button(
                        format!(
                            "{} · {} · {}",
                            app.tr("chat.reaction.review_remove"),
                            review.entry.key,
                            review.entry.actor_id
                        ),
                        "secondary",
                        true,
                        move || selected.revise(|value| *value = Some(review.clone())),
                    )
                })
                .collect(),
        );
        let confirmation =
            reactive_distinct(scope.bond(move || selected.get()), move |scope, review| {
                let Some(review) = review else { return empty() };
                let submit_app = review_app.clone();
                let actor = review.entry.actor_id.to_string();
                let source = review.entry.source.event_id.to_string();
                let confirm = button(
                    review_app.translated(scope, "chat.reaction.confirm_remove"),
                    "danger",
                    scope.bond(move || !pending.get()),
                    move || {
                        if pending.get_untracked() {
                            return;
                        }
                        let command =
                            super::message_row::command_context(&context.get_untracked(), false);
                        let frozen = review.clone();
                        let window = submit_app.clone();
                        pending.revise(|value| *value = true);
                        super::task::dispatch(async move {
                            let result = with_authed_api_with_sync(
                                &command.base_url.clone(),
                                command.token.get(),
                                None,
                                |api| async move {
                                    let operation = operation(&command, &frozen)?;
                                    api.event_submitter()?
                                        .with_authority(command.authority)
                                        .with_state_store(window.state_store.handle())
                                        .submit_sdk_event(&operation)
                                        .await
                                },
                            )
                            .await;
                            pending.revise(|value| *value = false);
                            match result {
                                Ok(_) => selected.revise(|value| *value = None),
                                Err(error) => controller
                                    .status_msg
                                    .revise(|value| *value = format!("{}", error.display())),
                            }
                        });
                    },
                );
                block(
                    "chat-reaction-moderation-review",
                    vec![
                        paragraph("", actor),
                        paragraph("", source),
                        confirm,
                        button(
                            review_app.translated(scope, "common.cancel"),
                            "secondary",
                            true,
                            move || selected.revise(|value| *value = None),
                        ),
                    ],
                )
            });
        block("chat-reaction-moderation", vec![chooser, confirmation])
    })
}
