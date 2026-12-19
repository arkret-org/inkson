//! Pin notes retain their exact accepted source and review target.
use super::native::{block, button, field};
use super::*;
use crate::presentation::widgets::{empty, paragraph, reactive_distinct};

#[derive(Clone)]
struct Draft {
    account: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    realm: String,
    strand: String,
    target: String,
    rank: String,
    session: crate::transport::auth::AuthoringSessionFence,
}

impl PartialEq for Draft {
    fn eq(&self, other: &Self) -> bool {
        self.account == other.account
            && self.device == other.device
            && self.realm == other.realm
            && self.strand == other.strand
            && self.target == other.target
            && self.rank == other.rank
            && self.session.same_session_identity(&other.session)
    }
}

fn validate_target(draft: &Draft, command: &ChatCommandContext) -> anyhow::Result<()> {
    draft.session.check_session_identity()?;
    anyhow::ensure!(
        draft.account == command.authority
            && draft.device == command.device_id
            && draft.realm == command.selected_realm_id
            && draft.strand == command.selected_channel_id
            && !command.selected_channel_security_encrypted,
        "pin review no longer belongs to the selected plaintext channel"
    );
    Ok(())
}

fn source_note(
    full: &arkret_sdk::CommittedEventFullView,
    source: &arkret_sdk::CommittedEventRef,
    realm: &str,
    scope: &SharedPinScope,
    target: &str,
) -> anyhow::Result<arkret_sdk::PinAddPayload> {
    anyhow::ensure!(
        full.event.scope_ref.effective_scope_key()? == realm
            && full.event.event_id == source.event_id
            && full.commit.commit_id == source.commit_id
            && full.commit.stream_ref == source.stream_ref
            && full.commit.stream_position == source.stream_position
            && full.event.kind == arkret_sdk::EventKind::PinAdd,
        "pin note original differs from the current reference"
    );
    use arkret_models_collaboration::objects::productivity::PinOperation;
    let PinOperation::Add(payload) = PinOperation::from_event(&full.event)? else {
        anyhow::bail!("pin note source is not an Add");
    };
    payload.validate()?;
    anyhow::ensure!(
        scope.matches_wire(&payload.pin_scope) && payload.target_ref == target,
        "pin note original belongs to another target"
    );
    Ok(*payload)
}

pub(super) fn controls(
    scope: &Scope,
    app: Rc<crate::presentation::InksonContext>,
    controller: ChatController,
    row: Cage<ChatMessage>,
    context: Bond<timeline_surface::ChatTimelineContext>,
) -> (View, Rc<dyn Fn()>) {
    let selected = scope.cage(None::<Draft>);
    let note = scope.cage(String::new());
    let pending = scope.cage(false);
    let submitted_operation = scope.cage(None::<String>);
    let progress_app = app.clone();
    scope.effect(move || {
        let Some(id) = submitted_operation.get() else {
            return;
        };
        let state = progress_app.snapshot();
        let Some(record) = state.raw_operations.iter().find(|r| r.operation_id == id) else {
            return;
        };
        let accepted = match record.payload.get("write_state").and_then(Value::as_str) {
            Some("committed" | "synced" | "effective") => true,
            Some("rejected" | "failed" | "cancelled" | "dropped") => false,
            _ => return,
        };
        if accepted {
            selected.revise(|v| *v = None);
        }
        pending.revise(|v| *v = false);
        submitted_operation.revise(|v| *v = None);
    });
    let open_app = app.clone();
    let open: Rc<dyn Fn()> = Rc::new(move || {
        if pending.get_untracked() {
            return;
        }
        let message = row.get_untracked();
        let command = super::message_row::command_context(&context.get_untracked(), false);
        let pin_scope = shared_pin_scope_for_message(&message.realm_id, &message.strand_id);
        let pins = open_app
            .state_store
            .read(|store| shared_message_pins_from_current(store, &message.realm_id, &pin_scope));
        let Some(pins) = pins else {
            controller
                .status_msg
                .revise(|v| *v = crate::i18n::tr("message.shared_pins_syncing"));
            return;
        };
        let target = message.pin_saved_target_ref().to_owned();
        if command.selected_channel_security_encrypted
            || pins.iter().any(|pin| pin.target_ref == target)
        {
            controller.toggle_shared_pin(command, message.realm_id, message.strand_id, target);
            return;
        }
        let Ok(session) = crate::transport::auth::AuthoringSessionFence::capture() else {
            return;
        };
        let draft = Draft {
            account: command.authority.clone(),
            device: command.device_id.clone(),
            realm: message.realm_id,
            strand: message.strand_id,
            target,
            rank: next_shared_pin_rank(),
            session,
        };
        if !draft.session.belongs_to_account(&draft.account)
            || validate_target(&draft, &command).is_err()
        {
            return;
        }
        note.revise(String::clear);
        selected.revise(|v| *v = Some(draft));
        controller.close_message_menu();
    });
    let reader = app.state_store.handle();
    let source_app = app.clone();
    let form = reactive_distinct(selected, move |scope, draft| {
        let Some(draft) = draft else { return empty() };
        let submit_app = app.clone();
        let confirm = button(
            app.translated(scope, "message.pin_review"),
            "primary",
            scope.bond(move || !pending.get() && note.get().chars().count() <= 2048),
            move || {
                if pending.get_untracked() {
                    return;
                }
                let command = super::message_row::command_context(&context.get_untracked(), false);
                let pin_scope = shared_pin_scope_for_message(&draft.realm, &draft.strand);
                let result = (|| {
                    validate_target(&draft, &command)?;
                    let pins = submit_app
                        .state_store
                        .read(|store| {
                            shared_message_pins_from_current(store, &draft.realm, &pin_scope)
                        })
                        .ok_or_else(|| anyhow::anyhow!("pin current is unavailable"))?;
                    anyhow::ensure!(
                        !pins.iter().any(|pin| pin.target_ref == draft.target),
                        "target was already pinned; reopen its current pin"
                    );
                    let text = note.get_untracked();
                    shared_message_pin_add_operation(
                        &draft.realm,
                        command.principal_id.as_str(),
                        &pin_scope,
                        &draft.target,
                        &draft.rank,
                        (!text.is_empty()).then_some(text),
                        command.selected_channel_security_encrypted,
                    )
                })();
                let operation = match result {
                    Ok(operation) => operation,
                    Err(error) => {
                        controller.status_msg.revise(|v| *v = error.to_string());
                        return;
                    }
                };
                let frozen = draft.clone();
                let window = submit_app.clone();
                let frontier = command.frontier_state;
                pending.revise(|v| *v = true);
                submitted_operation
                    .revise(|v| *v = Some(operation.local_operation_id().to_string()));
                super::task::dispatch(async move {
                    let result = with_authed_api_with_sync(
                        &command.base_url.clone(),
                        command.token.get(),
                        None,
                        |api| async move {
                            frozen.session.check_session_identity()?;
                            let plaintext = window.state_store.read(|store| {
                                store
                                    .current_product_cut_generation(&frozen.realm)
                                    .is_some()
                                    && store.current_product_view().is_some_and(|view| {
                                        view.scope_mls_current(operation.intent().scope_ref())
                                            .activated()
                                            == Some(false)
                                    })
                            });
                            anyhow::ensure!(
                                plaintext,
                                "pin note requires a current plaintext scope"
                            );
                            api.event_submitter()?
                                .with_authority(command.authority)
                                .with_state_store(window.state_store.handle())
                                .submit_sdk_event(&operation)
                                .await
                        },
                    )
                    .await;
                    match result {
                        Ok(submitted) => {
                            let _ = selected.try_revise(|v| *v = None);
                            let _ = pending.try_revise(|v| *v = false);
                            let _ = submitted_operation.try_revise(|v| *v = None);
                            let _ = frontier.try_revise(|v| *v = submitted.event_id);
                        }
                        Err(error) => {
                            if !crate::event_submit::is_durably_queued_error(error.inner()) {
                                let _ = pending.try_revise(|v| *v = false);
                                let _ = submitted_operation.try_revise(|v| *v = None);
                            }
                            let _ = controller.status_msg.try_revise(|v| *v = error.display());
                        }
                    }
                });
            },
        );
        block(
            "chat-pin-note-review",
            vec![
                field(
                    app.translated(scope, "message.pin_note"),
                    "chat-pin-note",
                    note,
                    true,
                    move |text| {
                        if !pending.get_untracked() {
                            note.revise(|v| *v = text);
                        }
                    },
                ),
                confirm,
                button(
                    app.translated(scope, "common.cancel"),
                    "secondary",
                    scope.bond(move || !pending.get()),
                    move || selected.revise(|v| *v = None),
                ),
            ],
        )
    });
    let note_source = scope.bond(move || {
        let _ = source_app.state_revision.get();
        let message = row.get();
        let pin_scope = shared_pin_scope_for_message(&message.realm_id, &message.strand_id);
        let pins = source_app
            .state_store
            .read(|store| shared_message_pins_from_current(store, &message.realm_id, &pin_scope))?;
        let source = pins
            .iter()
            .find(|p| p.target_ref == message.pin_saved_target_ref())?
            .note_source
            .clone()?;
        let target = message.pin_saved_target_ref().to_owned();
        Some((message.realm_id, pin_scope, target, source))
    });
    let displayed = reactive_distinct(note_source, move |scope, target| {
        let reader = reader.clone();
        let Some((realm, pin_scope, target, source)) = target else {
            return empty();
        };
        let value = scope.cage(crate::i18n::tr("message.pin_note_loading"));
        let command = super::message_row::command_context(&context.get_untracked(), false);
        super::task::dispatch(async move {
            let result = async {
                let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
                anyhow::ensure!(
                    fence.belongs_to_account(&command.authority),
                    "pin reader changed"
                );
                let api = crate::transport::auth::authed_api_ready(
                    &command.base_url,
                    command.token.get(),
                )
                .await?;
                let own =
                    crate::transport::own_station_results::client_for_http(&api.sdk_http_client()?)
                        .await?;
                let original = garth::own_station_results::read_window_dependency_by_event_id(
                    &own,
                    &source.event_id,
                )
                .await?;
                fence.check_session_identity()?;
                let full = original.full()?;
                let payload = source_note(full, &source, &realm, &pin_scope, &target)?;
                let Some(envelope) = payload.encrypted_note else {
                    return Ok::<_, anyhow::Error>(payload.note);
                };
                let signed = serde_json::to_value(&full.event)?;
                let bytes = reader.read(|store| {
                    let domain = crate::identity::committed_sender::verified_chat_sender_domain_for_realm(
                        &realm, &signed, Some(store),
                        Some((&command.authority, command.principal_id.as_str(), &command.device_id)),
                    )?;
                    super::model::decrypt_verified_chat_content(
                        store, &realm, &command.authority, &command.device_id,
                        &full.event, &envelope, Some(&domain),
                    )
                }).ok_or_else(|| anyhow::anyhow!("pin note is unavailable"))?;
                fence.check_session_identity()?;
                Ok(Some(arkret_sdk::PinAddPayload::decode_note_text(&bytes)?.to_owned()))
            }
            .await;
            let text = match result {
                Ok(note) => note.unwrap_or_default(),
                Err(_) => crate::i18n::tr("message.pin_note_unavailable"),
            };
            let _ = value.try_revise(|v| *v = text);
        });
        paragraph("chat-pin-note", value)
    });
    (block("chat-pin-notes", vec![form, displayed]), open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_read_requires_the_current_exact_commit_scope_and_target() {
        let event = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [63; 32]);
        let realm = arkret_sdk::RealmId::from_event_id(&event);
        let strand = arkret_sdk::StrandId::from_event_id(&event);
        let target = arkret_sdk::MessageId::from_event_id(&event).to_string();
        let scope = SharedPinScope::strand(strand.to_string());
        let full = crate::test_support::committed_event::verified_realm_item(
            realm.clone(),
            "ak.pin.add",
            json!({
                "pin_scope": {"kind":"strand", "id":strand},
                "target_ref":target, "rank":"r100", "note":"<plain note>"
            }),
        );
        let realm = full.event.require_realm_id().unwrap().clone();
        let source = arkret_sdk::CommittedEventRef {
            event_id: full.event.event_id.clone(),
            commit_id: full.commit.commit_id.clone(),
            stream_ref: full.commit.stream_ref.clone(),
            stream_position: full.commit.stream_position,
        };
        assert_eq!(
            source_note(&full, &source, realm.as_str(), &scope, &target)
                .unwrap()
                .note,
            Some("<plain note>".into())
        );
        let mut stale = source.clone();
        stale.commit_id = arkret_sdk::StreamCommitId::from_digest([64; 32]);
        assert!(source_note(&full, &stale, realm.as_str(), &scope, &target).is_err());
        let other_scope = SharedPinScope {
            kind: SharedPinScopeKind::Realm,
            id: realm.to_string(),
        };
        assert!(source_note(&full, &source, realm.as_str(), &other_scope, &target).is_err());
        assert!(source_note(&full, &source, realm.as_str(), &scope, "another target").is_err());
    }
}
