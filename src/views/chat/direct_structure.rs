//! Shared private conversation structure over the standard SDK writers.
use std::rc::Rc;

use glory::prelude::*;
use serde_json::{Value, json};

use crate::operation::ak_ops;
use crate::presentation::widgets::{empty, paragraph, reactive_distinct};
use crate::presentation::{InksonContext, View};
use crate::state::LocalStateStore;
use crate::transport::auth::authed_api_with_sync;
use crate::views::helpers::short_protocol_id;

fn owned_direct_agent(
    peer: &arkret_sdk::contact_operations::ContactPeer,
    account: &arkret_sdk::AccountId,
) -> Option<arkret_sdk::AccountId> {
    match peer {
        arkret_sdk::contact_operations::ContactPeer::Agent {
            actor_id,
            controller_account_id,
        } if controller_account_id == account => actor_id.as_account_id().cloned(),
        _ => None,
    }
}

pub(super) fn metadata_title(
    store: &LocalStateStore,
    realm: &str,
    id: &str,
    envelope: Option<&arkret_sdk::EncryptedEnvelope>,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
) -> String {
    envelope
        .and_then(|envelope| {
            crate::identity::metadata::open_metadata(store, realm, id, envelope, account, device)
        })
        .and_then(|metadata| {
            metadata
                .get("title")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("Encrypted · {}", short_protocol_id(id)))
}

#[cfg(test)]
mod tests;

#[derive(Clone)]
struct StructureWrite {
    action: String,
    title: String,
    chat: String,
    topic: String,
    topic_target: String,
    view: garth::direct_structure::DirectStructureView,
    space_revisions: std::collections::BTreeMap<arkret_sdk::SpaceId, arkret_sdk::StreamCommitId>,
}

fn builder_for(
    write: &StructureWrite,
    realm: &str,
    actor: &str,
) -> anyhow::Result<crate::operation::TypedOperationBuilder> {
    use arkret_sdk::event_spec;

    use crate::operation::TypedOperationBuilder;
    let space_id = |id: &str| arkret_sdk::SpaceId::new(id).map_err(anyhow::Error::from);
    let chat_id = arkret_sdk::StrandId::new(&write.chat).ok();
    Ok(match write.action.as_str() {
        "new_chat" => {
            let mut object = arkret_sdk::StrandCreateObject::new(
                arkret_sdk::RealmId::new(realm)?,
                crate::mls_api_helpers::local_account_actor_id(actor)?,
            )
            .with_track("discussion", arkret_sdk::StrandTrack::discussion_primary());
            object.metadata = Some(arkret_sdk::StrandMetadata::with_title(write.title.trim()));
            let at = object.created_at;
            TypedOperationBuilder::new::<event_spec::StrandCreate>(
                realm,
                actor,
                ak_ops::strand_create_payload(object)?,
            )
            .created_at(at)
        }
        "new_topic" => {
            let mut space = arkret_sdk::Space::create_object(
                arkret_sdk::RealmId::new(realm)?,
                "topic",
                "",
                crate::mls_api_helpers::local_account_actor_id(actor)?,
            );
            space.title = Some(write.title.trim().to_owned());
            let at = space
                .created_at
                .ok_or_else(|| anyhow::anyhow!("new Space has no creation time"))?;
            TypedOperationBuilder::new::<event_spec::SpaceCreate>(
                realm,
                actor,
                arkret_sdk::SpaceCreatePayload::new(space),
            )
            .created_at(at)
        }
        "rename_chat" => {
            let chat = chat_id.ok_or_else(|| anyhow::anyhow!("Select a Chat"))?;
            let expected = write
                .view
                .chat_revisions
                .get(&chat)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Chat revision is unavailable"))?;
            ak_ops::strand_update_patch(
                realm,
                actor,
                &write.chat,
                json!({"metadata.title":{"$op":"set","value":write.title.trim()}}),
                expected,
            )?
        }
        "reorder_topic" => {
            let id = space_id(&write.topic_target)?;
            anyhow::ensure!(write.view.spaces.contains_key(&id), "Select a Topic");
            let expected = write
                .space_revisions
                .get(&id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Topic revision is unavailable"))?;
            let tail = write
                .view
                .spaces
                .iter()
                .filter(|(other, _)| *other != &id)
                .filter_map(|(_, s)| s.rank.as_deref())
                .max();
            let rank = arkret_sdk::rank_between(tail, None)?;
            ak_ops::space_update_patch(
                realm,
                actor,
                &write.topic_target,
                json!({"rank":{"$op":"set","value":rank}}),
                expected,
            )?
        }
        "rename_topic_target" => {
            let id = space_id(&write.topic_target)?;
            let expected = write
                .space_revisions
                .get(&id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Topic revision is unavailable"))?;
            ak_ops::space_update_patch(
                realm,
                actor,
                &write.topic_target,
                json!({"title":{"$op":"set","value":write.title.trim()}}),
                expected,
            )?
        }
        "archive_chat" | "restore_chat" => {
            let chat = chat_id.ok_or_else(|| anyhow::anyhow!("Select a Chat"))?;
            let expected = write
                .view
                .chat_revisions
                .get(&chat)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Chat revision is unavailable"))?;
            if write.action == "archive_chat" {
                ak_ops::strand_archive(realm, actor, &write.chat, expected)?
            } else {
                ak_ops::strand_restore(realm, actor, &write.chat, expected)?
            }
        }
        "place" | "unplace" | "reorder" => {
            let chat = chat_id.ok_or_else(|| anyhow::anyhow!("Select a Chat"))?;
            let current = write
                .view
                .chats
                .get(&chat)
                .ok_or_else(|| anyhow::anyhow!("Chat current is unavailable"))?;
            let expected = write
                .view
                .chat_revisions
                .get(&chat)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Chat revision is unavailable"))?;
            let classification = if write.action == "unplace" {
                anyhow::ensure!(current.topic.is_some(), "This Chat is already unclassified");
                None
            } else {
                let topic = space_id(&write.topic)?;
                anyhow::ensure!(
                    write
                        .view
                        .spaces
                        .get(&topic)
                        .is_some_and(|s| s.state == Some(arkret_sdk::SpaceState::Active)),
                    "Select an active Topic"
                );
                if write.action == "reorder" {
                    anyhow::ensure!(
                        current.topic.as_ref().is_some_and(|p| p.space_id == topic),
                        "Reorder must retain the current Topic"
                    );
                }
                let tail = write
                    .view
                    .chats
                    .iter()
                    .filter_map(|(id, s)| {
                        s.topic
                            .as_ref()
                            .filter(|p| *id != chat && p.space_id == topic)
                            .map(|p| p.rank.as_str())
                    })
                    .max();
                Some(arkret_sdk::StrandTopic {
                    space_id: topic,
                    rank: arkret_sdk::rank_between(tail, None)?,
                })
            };
            let payload =
                arkret_sdk::StrandPatchPayload::for_topic(chat, classification, expected)?;
            TypedOperationBuilder::new::<event_spec::StrandUpdate>(realm, actor, payload)
                .target_ref(&write.chat)
        }
        "archive_topic_target" | "restore_topic_target" => {
            let id = space_id(&write.topic_target)?;
            let expected_commit_id = write
                .space_revisions
                .get(&id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Topic revision is unavailable"))?;
            let payload = arkret_sdk::SpaceStateTransitionPayload {
                space_id: id,
                expected_commit_id,
                reason: None,
                effective_at: None,
            };
            if write.action == "archive_topic_target" {
                TypedOperationBuilder::new::<event_spec::SpaceArchive>(realm, actor, payload)
                    .target_ref(&write.topic_target)
            } else {
                TypedOperationBuilder::new::<event_spec::SpaceRestore>(realm, actor, payload)
                    .target_ref(&write.topic_target)
            }
        }
        "delete_topic_target" => {
            let id = space_id(&write.topic_target)?;
            let expected_commit_id = write
                .space_revisions
                .get(&id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("Topic revision is unavailable"))?;
            TypedOperationBuilder::new::<event_spec::SpaceTombstone>(
                realm,
                actor,
                arkret_sdk::SpaceObjectTombstonePayload {
                    space_id: id,
                    expected_commit_id,
                    reason: None,
                    replacement_space_id: None,
                    replacement_event_id: None,
                    effective_at: None,
                },
            )
            .target_ref(&write.topic_target)
        }
        _ => anyhow::bail!("Unknown structure action"),
    })
}

async fn submit_structure(
    write: StructureWrite,
    realm: String,
    base: String,
    token: String,
    account: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    store: crate::presentation::SharedStateStore,
) -> anyhow::Result<(crate::models::EventSubmissionProgress, Option<String>)> {
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    tracing::warn!(action = %write.action, stage = "starting", "Direct structure write diagnostic");
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    anyhow::ensure!(
        crate::secure_key_store::active_device_seed_scope()
            .is_some_and(|s| s.authority == account && s.device_id == device),
        "Structure write belongs to another account or device"
    );
    let actor = account.principal_id.as_str();
    let context = store
        .read(|value| {
            value.direct_structure_context(&realm, &arkret_sdk::ActorId::account(account.clone()))
        })
        .ok_or_else(|| anyhow::anyhow!("Conversation authority is pending"))?;
    anyhow::ensure!(
        context.authority_source == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
        "Shared structure requires a stable conversation binding"
    );
    let needs_metadata = matches!(
        write.action.as_str(),
        "new_chat" | "new_topic" | "rename_chat" | "rename_topic_target"
    );
    let state_store = store.handle();
    if needs_metadata {
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: arkret_sdk::RealmId::new(&realm)?,
        };
        let input = crate::mls::send_gate::MlsSendGateInput::capture(&state_store, &scope);
        let gate = crate::mls::send_gate::resolve_restorable_mls_send_gate(&input, &scope, &device)
            .await?;
        anyhow::ensure!(
            matches!(gate, crate::mls::send_gate::MlsSendGate::Encrypted(_)),
            "Conversation encryption is not ready"
        );
        fence.check()?;
    }
    let draft = builder_for(&write, &realm, actor)?;
    let intent = crate::mls::direct_binding::participant_authoring_intent(
        draft.intent()?,
        context.authority_source,
        &context.authority_event_ref,
    )?;
    let operation = crate::operation::LocalOperation::new(intent);
    let barrier = store.read(|value| value.begin_durable_flush())?;
    barrier.wait().await?;
    fence.check()?;
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    tracing::warn!(action = %write.action, stage = "durable", "Direct structure write diagnostic");
    let api = authed_api_with_sync(&base, token, None)?;
    let accepted = api
        .event_submitter()?
        .with_state_store(state_store)
        .with_authority(account.clone())
        .submit_sdk_event(&operation)
        .await?;
    fence.check()?;
    let event_id = arkret_sdk::EventId::new(&accepted.event_id)?;
    let created_chat = (write.action == "new_chat")
        .then(|| arkret_sdk::StrandId::from_event_id(&event_id).to_string());

    Ok((accepted, created_chat))
}

const DIRECT_ACTIONS: [&str; 13] = [
    "new_chat",
    "new_topic",
    "rename_chat",
    "archive_chat",
    "restore_chat",
    "place",
    "unplace",
    "reorder",
    "rename_topic_target",
    "reorder_topic",
    "archive_topic_target",
    "restore_topic_target",
    "delete_topic_target",
];

fn direct_action_options(locale: crate::i18n::UiLocale) -> Vec<(String, String)> {
    DIRECT_ACTIONS
        .into_iter()
        .map(|value| {
            (
                value.to_owned(),
                crate::i18n::tr_for_locale(locale, &format!("chat.direct_structure.{value}")),
            )
        })
        .collect()
}

fn direct_chat_option_label(
    locale: crate::i18n::UiLocale,
    name: &str,
    unread: Option<&usize>,
    state: &Option<arkret_sdk::ObjectState>,
    topic: Option<&str>,
) -> String {
    let mut label = name.to_owned();
    if let Some(count) = unread {
        label.push_str(&crate::i18n::substitute_args(
            crate::i18n::tr_for_locale(locale, "chat.direct_structure.unread_suffix"),
            &[("count", count.to_string())],
        ));
    }
    if *state == Some(arkret_sdk::ObjectState::Archived) {
        label.push_str(&crate::i18n::tr_for_locale(
            locale,
            "chat.direct_structure.archived_suffix",
        ));
    }
    if let Some(topic) = topic {
        label.push_str(" · ");
        label.push_str(topic);
    }
    label
}

/// Protocol values can be longer than semantic keys. Keep the mapping explicit
/// and preserve the original values presented by the native HTML select.
fn structure_select(
    scope: &Scope,
    key: &str,
    label: impl Into<Vary<String>>,
    selected: Cage<String>,
    options: Vec<(String, String)>,
    changed: Rc<dyn Fn(String)>,
) -> View {
    let label = label.into();
    #[cfg(not(target_arch = "wasm32"))]
    {
        use crate::presentation::native_choice::{
            NativeChoiceOption, NativeChoiceProps, native_choice,
        };
        let value = scope.bond(move || Some(selected.get()));
        native_choice(
            scope,
            NativeChoiceProps::new(
                key.to_owned(),
                label,
                value,
                options
                    .into_iter()
                    .map(|(value, label)| NativeChoiceOption::new(value, label))
                    .collect(),
                move |next| {
                    if let Some(value) = next {
                        changed(value);
                    }
                },
            )
            .class("select"),
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        web_structure_select(scope, key, label, selected, options, changed)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn web_structure_select(
    scope: &Scope,
    key: &str,
    label: impl Into<Vary<String>>,
    selected: Cage<String>,
    options: Vec<(String, String)>,
    changed: Rc<dyn Fn(String)>,
) -> View {
    let options = Rc::new(options);
    let values = options.clone();
    let selected_key = scope.bond(move || {
        let current = selected.get();
        values
            .iter()
            .position(|(value, _)| *value == current)
            .map(|index| format!("opt-{index}"))
    });
    let entries = options
        .iter()
        .enumerate()
        .map(|(index, (value, label))| {
            sapid::select_option(format!("opt-{index}"), label.clone()).value(value.clone())
        })
        .collect::<Vec<_>>();
    Box::new(
        sapid::native_select(key)
            .unstyled()
            .label(label)
            .value(selected_key)
            .options(entries)
            .on_value_change(move |key| {
                if let Some(index) = key.and_then(|key| {
                    key.strip_prefix("opt-")
                        .and_then(|index| index.parse::<usize>().ok())
                }) && let Some((value, _)) = options.get(index)
                {
                    changed(value.clone());
                }
            }),
    )
}

async fn save_agent_reply(
    context: Rc<InksonContext>,
    realm: String,
    chat: String,
    account: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    agent: arkret_sdk::AccountId,
    credential: String,
) -> anyhow::Result<()> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    anyhow::ensure!(
        crate::secure_key_store::active_device_seed_scope()
            .is_some_and(|scope| scope.authority == account && scope.device_id == device),
        "Reply preference belongs to another account or device"
    );
    let target = arkret_sdk::ParticipationScope::Strand {
        realm_id: arkret_sdk::RealmId::new(&realm)?,
        strand_id: arkret_sdk::StrandId::new(&chat)?,
    };
    let base = context.base_url.get_untracked();
    crate::transport::auth::with_event_submitter(&base, credential, |submitter| async move {
        fence.check()?;
        anyhow::ensure!(
            submitter.authority()? == &account,
            "Reply preference controller changed"
        );
        crate::transport::account::set_agent_participation(
            &submitter,
            agent.principal_id.as_str(),
            target,
            garth::agent_participation::Change::EnableReplies,
            || {
                fence.check()?;
                let permitted = context.state_store.read(|state| {
                    let direct = state.direct_message_context(
                        &realm,
                        &arkret_sdk::ActorId::account(account.clone()),
                    );
                    direct.is_some_and(|direct| {
                        direct.authority_source
                            == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
                    }) && state
                        .direct_conversation_peer(&realm)
                        .as_ref()
                        .and_then(|peer| owned_direct_agent(peer, &account))
                        .as_ref()
                        == Some(&agent)
                });
                anyhow::ensure!(permitted, "Direct Conversation ownership is pending");
                Ok(())
            },
        )
        .await?;
        Ok(())
    })
    .await
    .map_err(|error| anyhow::anyhow!(error.display()))
}

fn agent_reply_preference(
    scope: &Scope,
    context: Rc<InksonContext>,
    realm: String,
    chat: String,
    account: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    agent: arkret_sdk::AccountId,
    token: Cage<String>,
    live_epoch: Cage<u64>,
) -> View {
    let pending = scope.cage(false);
    let status = scope.cage(String::new());
    let weak = scope.downgrade();
    let hint = context.translated(scope, "chat.direct_structure.reply_hint");
    let label = context.translated(scope, "chat.direct_structure.allow_agent_reply");
    Box::new(
        view().class("direct-agent-reply-preference").fill((
            paragraph("", hint),
            sapid::button()
                .unstyled()
                .class("secondary")
                .label(label)
                .enabled(scope.bond(move || !pending.get()))
                .on_press(move || {
                    if pending.get_untracked() {
                        return;
                    }
                    let Some(scope) = weak.upgrade() else {
                        return;
                    };
                    {
                        let next_value = true;
                        pending.revise(|current| *current = next_value)
                    };
                    {
                        let next_value = "Saving reply preference…".into();
                        status.revise(|current| *current = next_value)
                    };
                    let realm = realm.clone();
                    let chat = chat.clone();
                    let account = account.clone();
                    let device = device.clone();
                    let agent = agent.clone();
                    let context = context.clone();
                    let generation = context.session_generation.get_untracked();
                    let accepted_account = context.active_account.get_untracked();
                    let credential = token.get_untracked();
                    if let Err(error) = scope.spawn(async move {
                        let result = save_agent_reply(
                            context.clone(),
                            realm,
                            chat,
                            account,
                            device,
                            agent,
                            credential,
                        )
                        .await;
                        if !context.session_matches(generation, &accepted_account) {
                            return;
                        }
                        match result {
                            Ok(()) => {
                                {
                                    let next_value = "Reply preference saved for this Chat".into();
                                    status.revise(|current| *current = next_value)
                                };
                                context
                                    .participation_revision
                                    .revise(|value| *value = value.wrapping_add(1));
                                live_epoch.revise(|value| *value = value.wrapping_add(1));
                            }
                            Err(error) => {
                                let next_value = format!("{error:#}");
                                status.revise(|current| *current = next_value)
                            }
                        }
                        {
                            let next_value = false;
                            pending.revise(|current| *current = next_value)
                        };
                    }) {
                        {
                            let next_value = false;
                            pending.revise(|current| *current = next_value)
                        };
                        scope.report_error(error);
                    }
                }),
            view()
                .role(glory::render::Role::Status)
                .fill(text().kind(TextKind::Paragraph).content(status)),
        )),
    )
}

pub(super) struct DirectStructurePanelProps {
    pub realm: String,
    pub account: arkret_sdk::AccountId,
    pub device: arkret_sdk::DeviceId,
    pub token: Cage<String>,
    pub selected: Cage<String>,
    pub frontier: Cage<String>,
    pub live_epoch: Cage<u64>,
    pub on_select: Rc<dyn Fn(String)>,
}

pub(super) fn direct_structure_panel(
    scope: &Scope,
    context: Rc<InksonContext>,
    props: DirectStructurePanelProps,
) -> View {
    let props = Rc::new(props);
    let expanded = scope.cage(false);
    let action = scope.cage("new_chat".to_owned());
    let title = scope.cage(String::new());
    let topic = scope.cage(String::new());
    let topic_target = scope.cage(String::new());
    let status = scope.cage(String::new());
    let pending = scope.cage(false);
    let target = arkret_sdk::RealmId::new(&props.realm)
        .ok()
        .map(|realm_id| arkret_sdk::ScopeRef::Realm { realm_id });
    let probe = crate::views::secure_send::scope_send_probe(
        scope,
        context.clone(),
        target.into(),
        props.device.clone().into(),
    );
    let main = scope.bond({
        let context = context.clone();
        let props = props.clone();
        move || {
            let _ = context.state_revision.get();
            context.state_store.read(|store| {
                store
                    .direct_structure_context(
                        &props.realm,
                        &arkret_sdk::ActorId::account(props.account.clone()),
                    )
                    .map(|binding| binding.main_strand_id.to_string())
            })
        }
    });
    let reply_source = scope.bond({
        let context = context.clone();
        let props = props.clone();
        move || {
            let _ = context.state_revision.get();
            let agent = context.state_store.read(|store| {
                let binding = store.direct_structure_context(
                    &props.realm,
                    &arkret_sdk::ActorId::account(props.account.clone()),
                );
                binding
                    .filter(|binding| {
                        binding.authority_source
                            == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
                    })
                    .and_then(|_| store.direct_conversation_peer(&props.realm))
                    .as_ref()
                    .and_then(|peer| owned_direct_agent(peer, &props.account))
            });
            (agent, props.selected.get())
        }
    });
    let reply = reactive_distinct(reply_source, {
        let context = context.clone();
        let props = props.clone();
        move |scope, (agent, chat)| match agent {
            Some(agent) => agent_reply_preference(
                scope,
                context.clone(),
                props.realm.clone(),
                chat,
                props.account.clone(),
                props.device.clone(),
                agent,
                props.token,
                props.live_epoch,
            ),
            None => empty(),
        }
    });
    let command_scope = scope.downgrade();
    let source = scope.bond({
        let context = context.clone();
        let props = props.clone();
        move || {
            let _ = context.state_revision.get();
            let _ = props.live_epoch.get();
            (
                structure_projection_stamp(&context, &props),
                props.selected.get(),
                expanded.get(),
                action.get(),
                main.get(),
                context.locale.get(),
                probe.get().gate,
            )
        }
    });
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    let observed_gate = Rc::new(std::cell::Cell::new(None));
    let controls = reactive_distinct(
        source,
        move |scope, (_, selected, is_expanded, chosen_action, main_chat, locale, gate)| {
            structure_surface(
                scope,
                command_scope.clone(),
                context.clone(),
                props.clone(),
                expanded,
                action,
                title,
                topic,
                topic_target,
                status,
                pending,
                selected,
                is_expanded,
                chosen_action,
                main_chat,
                locale,
                matches!(gate, Some(crate::mls::send_gate::MlsSendGate::Encrypted(_))),
                #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
                observed_gate.clone(),
            )
        },
    );
    Box::new(
        view()
            .class("discussion-direct-structure direct-structure")
            .fill((reply, controls)),
    )
}

#[allow(clippy::too_many_arguments)]
fn structure_surface(
    scope: &Scope,
    command_scope: glory::ui::WeakScope,
    context: Rc<InksonContext>,
    props: Rc<DirectStructurePanelProps>,
    expanded: Cage<bool>,
    action: Cage<String>,
    title: Cage<String>,
    topic: Cage<String>,
    topic_target: Cage<String>,
    status: Cage<String>,
    pending: Cage<bool>,
    selected: String,
    is_expanded: bool,
    chosen_action: String,
    main_chat: Option<String>,
    locale: crate::i18n::UiLocale,
    encryption_ready: bool,
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    observed_gate: Rc<std::cell::Cell<Option<[bool; 6]>>>,
) -> View {
    let realm = &props.realm;
    let actor = arkret_sdk::ActorId::account(props.account.clone());
    let store = &context.state_store;
    let binding = store.read(|store| store.direct_structure_context(realm, &actor));
    let stable = binding.as_ref().is_some_and(|binding| {
        binding.authority_source == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
    });
    let (projection, space_revisions) = store.read(|state| {
        let entries = state
            .current_product_view()
            .and_then(|projection| projection.entries_for(realm).map(<[_]>::to_vec));
        let mut space_revisions = std::collections::BTreeMap::new();
        if let Some(entries) = &entries {
            for entry in entries {
                let arkret_sdk::CurrentState::Value {
                    selector, revision, ..
                } = entry;
                if let arkret_sdk::CurrentSelector::Space { space_id } = selector {
                    space_revisions.insert(space_id.clone(), revision.commit_id.clone());
                }
            }
        }
        let view = arkret_sdk::RealmId::new(realm)
            .ok()
            .and_then(|id| {
                entries.and_then(|entries| {
                    garth::direct_structure::DirectStructureView::from_current(&id, &entries).ok()
                })
            })
            .unwrap_or_default();
        (view, space_revisions)
    });
    let mut chats = projection
        .chats
        .iter()
        .map(|(id, chat)| {
            (
                id.to_string(),
                store.read(|state| {
                    metadata_title(
                        state,
                        realm,
                        id.as_str(),
                        chat.encrypted_metadata.as_ref(),
                        &props.account,
                        &props.device,
                    )
                }),
                chat.state.clone(),
                chat.topic.as_ref().map(|topic| topic.space_id.to_string()),
            )
        })
        .collect::<Vec<_>>();
    let unread = arkret_sdk::RealmId::new(realm)
        .ok()
        .map(|realm| {
            store.read(|state| {
                state.direct_chat_unread_counts(
                    &realm,
                    &actor,
                    &projection.chats.keys().cloned().collect(),
                )
            })
        })
        .unwrap_or_default();
    let mut spaces = projection
        .spaces
        .iter()
        .map(|(id, space)| {
            (
                id.to_string(),
                store.read(|state| {
                    metadata_title(
                        state,
                        realm,
                        id.as_str(),
                        space.encrypted_metadata.as_ref(),
                        &props.account,
                        &props.device,
                    )
                }),
                space.kind.clone(),
                space.parent_space_id.as_ref().map(ToString::to_string),
            )
        })
        .collect::<Vec<_>>();
    spaces.sort_by(|a, b| {
        let rank = |id: &str| {
            arkret_sdk::SpaceId::new(id)
                .ok()
                .and_then(|id| projection.spaces.get(&id))
                .and_then(|space| space.rank.as_deref())
        };
        rank(&a.0).cmp(&rank(&b.0)).then_with(|| a.0.cmp(&b.0))
    });
    chats.sort_by(|a, b| {
        let rank = |id: &str| {
            arkret_sdk::StrandId::new(id)
                .ok()
                .and_then(|id| projection.chats.get(&id))
                .and_then(|chat| chat.topic.as_ref())
                .map(|topic| topic.rank.as_str())
        };
        a.3.cmp(&b.3)
            .then_with(|| rank(&a.0).cmp(&rank(&b.0)))
            .then_with(|| a.0.cmp(&b.0))
    });
    let mut children = Vec::<View>::new();
    if chats.len() > 1 {
        let options = chats
            .iter()
            .map(|(id, name, state, classification)| {
                let topic = classification.as_ref().map(|topic| {
                    spaces
                        .iter()
                        .find(|(id, ..)| id == topic)
                        .map(|(_, name, ..)| name.as_str())
                        .unwrap_or(topic.as_str())
                });
                (
                    id.clone(),
                    direct_chat_option_label(locale, name, unread.get(id), state, topic),
                )
            })
            .collect();
        children.push(structure_select(
            scope,
            "direct-chat",
            context.translated(scope, "chat.direct_structure.chat"),
            props.selected,
            options,
            props.on_select.clone(),
        ));
    }
    children.push(Box::new(
        sapid::button()
            .unstyled()
            .class("secondary")
            .label(context.translated(scope, "chat.direct_structure.manage"))
            .on_press(move || expanded.revise(|value| *value = !*value)),
    ));
    if is_expanded {
        children.push(structure_select(
            scope,
            "direct-action",
            context.translated(scope, "chat.direct_structure.action"),
            action,
            direct_action_options(locale),
            Rc::new(move |value| {
                let next_value = value;
                action.revise(|current| *current = next_value)
            }),
        ));
        let metadata_action = matches!(
            chosen_action.as_str(),
            "new_chat" | "new_topic" | "rename_chat" | "rename_topic_target"
        );
        if metadata_action {
            children.push(Box::new(
                sapid::field("direct-structure-title")
                    .unstyled()
                    .class(scope.bond(move || {
                        if title.get().is_empty() {
                            "direct-title-field".to_owned()
                        } else {
                            "direct-title-field has-value".to_owned()
                        }
                    }))
                    .label(context.translated(scope, "chat.label.title"))
                    .control(move |field| {
                        sapid::text_field()
                            .unstyled()
                            .field(field)
                            .value(title)
                            .on_value_change(move |value| title.revise(|current| *current = value))
                    }),
            ));
        }
        if matches!(chosen_action.as_str(), "place" | "reorder") {
            let options = std::iter::once((
                String::new(),
                crate::i18n::tr_for_locale(locale, "chat.direct_structure.select_topic"),
            ))
            .chain(
                spaces
                    .iter()
                    .filter(|(id, _, kind, parent)| {
                        kind == "topic"
                            && parent.is_none()
                            && arkret_sdk::SpaceId::new(id)
                                .ok()
                                .and_then(|id| projection.spaces.get(&id))
                                .is_some_and(|space| {
                                    space.state.as_ref().is_none_or(|state| {
                                        state == &arkret_sdk::SpaceState::Active
                                    })
                                })
                    })
                    .map(|(id, name, ..)| (id.clone(), name.clone())),
            )
            .collect();
            children.push(structure_select(
                scope,
                "direct-place-topic",
                context.translated(scope, "chat.direct_structure.topic"),
                topic,
                options,
                Rc::new(move |value| {
                    let next_value = value;
                    topic.revise(|current| *current = next_value)
                }),
            ));
        }
        if matches!(
            chosen_action.as_str(),
            "rename_topic_target"
                | "reorder_topic"
                | "archive_topic_target"
                | "restore_topic_target"
                | "delete_topic_target"
        ) {
            let options = std::iter::once((
                String::new(),
                crate::i18n::tr_for_locale(locale, "chat.direct_structure.select_topic"),
            ))
            .chain(
                spaces
                    .iter()
                    .map(|(id, name, ..)| (id.clone(), name.clone())),
            )
            .collect();
            children.push(structure_select(
                scope,
                "direct-target-topic",
                context.translated(scope, "chat.direct_structure.topic"),
                topic_target,
                options,
                Rc::new(move |value| {
                    let next_value = value;
                    topic_target.revise(|current| *current = next_value)
                }),
            ));
        }
        let disable_main = main_chat.is_none()
            || main_chat.as_deref() == Some(selected.as_str())
                && matches!(chosen_action.as_str(), "archive_chat" | "restore_chat");
        let weak = command_scope;
        let on_select = props.on_select.clone();
        let enabled = scope.bond(move || {
            let enabled =
                stable && !pending.get() && !disable_main && (!metadata_action || encryption_ready);
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            {
                let coordinates = [
                    stable,
                    pending.get_untracked(),
                    disable_main,
                    metadata_action,
                    encryption_ready,
                    enabled,
                ];
                if observed_gate.replace(Some(coordinates)) != Some(coordinates) {
                    tracing::warn!(
                        phase = "direct_structure_gate",
                        stable,
                        pending = coordinates[1],
                        main_action_blocked = disable_main,
                        metadata_action,
                        encryption_ready,
                        enabled,
                        "public UI readiness"
                    );
                }
            }
            enabled
        });
        children.push(Box::new(
            sapid::button()
                .unstyled()
                .class("primary")
                .label(context.translated(scope, "common.save"))
                .enabled(enabled)
                .on_press(move || {
                    if pending.get_untracked() || !enabled.get_untracked() {
                        return;
                    }
                    let Some(scope) = weak.upgrade() else {
                        return;
                    };
                    let write = StructureWrite {
                        action: action.get_untracked(),
                        title: title.get_untracked(),
                        chat: props.selected.get_untracked(),
                        topic: topic.get_untracked(),
                        topic_target: topic_target.get_untracked(),
                        view: projection.clone(),
                        space_revisions: space_revisions.clone(),
                    };
                    let context = context.clone();
                    let props = props.clone();
                    let on_select = on_select.clone();
                    let generation = context.session_generation.get_untracked();
                    let account = context.active_account.get_untracked();
                    let base = context.base_url.get_untracked();
                    let credential = props.token.get_untracked();
                    let store = context.state_store.clone();
                    {
                        let next_value = true;
                        pending.revise(|current| *current = next_value)
                    };
                    {
                        let next_value = "Saving".into();
                        status.revise(|current| *current = next_value)
                    };
                    if let Err(error) = scope.spawn(async move {
                        let result = submit_structure(
                            write,
                            props.realm.clone(),
                            base,
                            credential,
                            props.account.clone(),
                            props.device.clone(),
                            store,
                        )
                        .await;
                        if !context.session_matches(generation, &account) {
                            return;
                        }
                        let selected_chat = match result {
                            Ok((accepted, chat)) => {
                                {
                                    let next_value = accepted.event_id;
                                    props.frontier.revise(|current| *current = next_value)
                                };
                                props
                                    .live_epoch
                                    .revise(|value| *value = value.wrapping_add(1));
                                {
                                    let next_value = "Saved".into();
                                    let _ = status.try_revise(|current| *current = next_value);
                                };
                                {
                                    let next_value = String::new();
                                    let _ = title.try_revise(|current| *current = next_value);
                                };
                                chat
                            }
                            Err(error) => {
                                let next_value = format!("{error:#}");
                                let _ = status.try_revise(|current| *current = next_value);
                                None
                            }
                        };
                        {
                            let next_value = false;
                            let _ = pending.try_revise(|current| *current = next_value);
                        };
                        if let Some(chat) = selected_chat {
                            on_select(chat);
                        }
                    }) {
                        {
                            let next_value = false;
                            pending.revise(|current| *current = next_value)
                        };
                        scope.report_error(error);
                    }
                }),
        ));
        children.push(Box::new(
            view()
                .role(glory::render::Role::Status)
                .class("direct-structure-status")
                .fill(text().kind(TextKind::Paragraph).content(status)),
        ));
    }
    Box::new(view().class("direct-structure-controls").fill(children))
}

fn structure_projection_stamp(
    context: &InksonContext,
    props: &DirectStructurePanelProps,
) -> String {
    context.state_store.read(|state| {
        let entries = state
            .current_product_view()
            .and_then(|view| view.entries_for(&props.realm).map(<[_]>::to_vec));
        let projection = arkret_sdk::RealmId::new(&props.realm)
            .ok()
            .and_then(|id| {
                entries.and_then(|entries| {
                    garth::direct_structure::DirectStructureView::from_current(&id, &entries).ok()
                })
            })
            .unwrap_or_default();
        let chats = projection
            .chats
            .iter()
            .map(|(id, chat)| {
                (
                    id.to_string(),
                    metadata_title(
                        state,
                        &props.realm,
                        id.as_str(),
                        chat.encrypted_metadata.as_ref(),
                        &props.account,
                        &props.device,
                    ),
                )
            })
            .collect::<Vec<_>>();
        let topics = projection
            .spaces
            .iter()
            .map(|(id, space)| {
                (
                    id.to_string(),
                    metadata_title(
                        state,
                        &props.realm,
                        id.as_str(),
                        space.encrypted_metadata.as_ref(),
                        &props.account,
                        &props.device,
                    ),
                )
            })
            .collect::<Vec<_>>();
        let actor = arkret_sdk::ActorId::account(props.account.clone());
        let unread = arkret_sdk::RealmId::new(&props.realm)
            .ok()
            .map(|realm| {
                state.direct_chat_unread_counts(
                    &realm,
                    &actor,
                    &projection.chats.keys().cloned().collect(),
                )
            })
            .unwrap_or_default();
        let binding = state
            .direct_structure_context(&props.realm, &actor)
            .map(|binding| {
                (
                    binding.authority_source
                        == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
                    binding.authority_event_ref.to_string(),
                )
            });
        match serde_json::to_vec(&(
            projection.chats,
            projection.spaces,
            projection.chat_revisions,
            chats,
            topics,
            unread,
            binding,
        )) {
            Ok(bytes) => arkret_sdk::canonical::sha256_hex(&bytes),
            Err(error) => format!("invalid-direct-projection:{error}"),
        }
    })
}

#[cfg(test)]
mod locale_tests;
