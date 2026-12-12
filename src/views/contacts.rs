use std::rc::Rc;

use arkret_sdk::contact_operations::ContactScope;
use glory::prelude::{Cage, Scope};

use crate::i18n::tr;
use crate::models::ContactView;
use crate::presentation::{InksonContext, View};
use crate::routes::Route;
use crate::transport::auth::{with_authed_api, with_authed_sdk_client};
use crate::views::helpers::short_protocol_id;
use crate::views::settings::widgets::*;
pub(crate) mod device_comparison;
const CONTACT_MESSAGE_MAX: usize = 2000;

/// Retain UI copy and opaque values until rendering, so in-flight and completed
/// feedback follows the active locale without rerunning the Contact operation.
#[derive(Clone, Debug, Default)]
pub(crate) struct ContactFeedback {
    key: &'static str,
    literal: Option<(&'static str, String)>,
    api_error: Option<std::rc::Rc<crate::transport::auth::ApiCallError>>,
}

impl ContactFeedback {
    pub(crate) fn new(key: &'static str) -> Self {
        Self {
            key,
            ..Self::default()
        }
    }

    fn with_literal(mut self, name: &'static str, value: impl ToString) -> Self {
        self.literal = Some((name, value.to_string()));
        self
    }

    fn with_api_error(mut self, error: crate::transport::auth::ApiCallError) -> Self {
        self.api_error = Some(std::rc::Rc::new(error));
        self
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.key.is_empty()
    }

    pub(crate) fn render(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        // Only one opaque argument is inserted. Its own braces are never
        // interpreted as placeholders, and API diagnostics stay undisclosed.
        if let Some(error) = &self.api_error {
            crate::i18n::tr_args(self.key, &[("error", error.display())])
        } else if let Some((name, value)) = &self.literal {
            crate::i18n::tr_args(self.key, &[(*name, value.clone())])
        } else {
            tr(self.key)
        }
    }
}

fn save_contact_remark(
    context: Rc<InksonContext>,
    state_store: crate::presentation::SharedStateStore,
    busy: Cage<bool>,
    row_status: Cage<ContactFeedback>,
    base_url: String,
    api_token: String,
    principal_id: arkret_sdk::DidCoreId,
    edit: crate::account_data::ContactRemarkEdit,
    success_key: &'static str,
) {
    let Some(authority) = state_store.read(|store| store.active_authority()) else {
        return;
    };
    busy.revise(|value| {
        *value = true;
    });
    row_status.revise(|value| {
        *value = ContactFeedback::new("contacts.remark.saving");
    });
    {
        let generation = context.session_generation.get_untracked();
        let account = context.active_account.get_untracked();
        let task_owner = context.clone();
        let _ = task_owner.spawn(async move {
            let result = crate::views::settings::save_contact_remark_edit(
                base_url,
                api_token,
                authority.clone(),
                principal_id,
                edit,
            )
            .await;
            if state_store.read(|store| store.active_authority()).as_ref() != Some(&authority) {
                return;
            }
            if !context.session_matches(generation, &account) {
                return;
            }
            match result {
                Ok(remark) => {
                    let principal = remark.subject.principal_id.to_string();
                    state_store.write(|store| store.set_contact_remark(principal, remark));
                    let _ = row_status.try_revise(|value| {
                        *value = ContactFeedback::new(success_key);
                    });
                }
                Err(error) => {
                    let _ = row_status.try_revise(|value| {
                        *value =
                            ContactFeedback::new("contacts.action_failed").with_api_error(error);
                    });
                }
            }
            let _ = busy.try_revise(|value| {
                *value = false;
            });
        });
    };
}

fn scope_label(scope: &ContactScope) -> String {
    let key = match scope {
        ContactScope::DirectMessage => "contacts.scope.direct_message",
        ContactScope::Invite => "contacts.scope.invite",
        ContactScope::VoiceCall => "contacts.scope.voice_call",
        ContactScope::VideoCall => "contacts.scope.video_call",
        ContactScope::Presence => "contacts.scope.presence",
    };
    tr(key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContactSessionStamp {
    account: Option<(String, arkret_sdk::AccountId, arkret_sdk::DeviceId, String)>,
    base: String,
    credential_available: bool,
    generation: u64,
}

impl ContactSessionStamp {
    pub(crate) fn capture(context: &Rc<InksonContext>) -> Self {
        glory::core::untracked(|| Self::read(context))
    }

    fn read(context: &InksonContext) -> Self {
        Self {
            account: context.active_account.get().map(|account| {
                (
                    account.profile_id,
                    account.authority,
                    account.device_id,
                    account.server_url.to_string(),
                )
            }),
            base: context.base_url.get(),
            credential_available: !context.token.get().trim().is_empty(),
            generation: context.session_generation.get(),
        }
    }

    pub(crate) fn observe(scope: &Scope, context: Rc<InksonContext>) -> Cage<Self> {
        let stamp = scope.cage(Self::capture(&context));
        scope.effect(move || {
            let current = Self::read(&context);
            if stamp.get_untracked() != current {
                stamp.revise(|value| *value = current);
            }
        });
        stamp
    }

    pub(crate) fn is_current(&self, context: &Rc<InksonContext>) -> bool {
        &Self::capture(context) == self
    }

    pub(crate) fn require_current(&self, context: &Rc<InksonContext>) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.account.is_some() && self.credential_available && self.is_current(context),
            "contact action belongs to a replaced session"
        );
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) enum ContactRowAction {
    Respond {
        requester: String,
        request_event_ref: Option<String>,
        verb: String,
    },
    Tombstone {
        peer: String,
        block: bool,
    },
    ScopeUpdate {
        peer: String,
        scopes: Vec<ContactScope>,
    },
}

/// Run a Contact write for a row, then refresh the parent list on success.
/// Signals are `Copy`, so this is a free function the per-row onclick handlers
/// can call without fighting closure-capture rules.
/// A first identity confirmation to record if the action succeeds.
///
/// Only a surface that was already displaying verified Profile evidence for the
/// peer may set this. A later background read must never fill it in, because
/// that would dress a silent fetch up as the holder confirming an identity
/// (`client-preferences.md` section 3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContactAcceptConfirmation {
    pub principal_id: arkret_sdk::DidCoreId,
    pub display_name: String,
}

pub(crate) fn run_contact_action(
    context: Rc<InksonContext>,
    base: String,
    api_token: String,
    action: ContactRowAction,
    pending_key: &'static str,
    busy: Cage<bool>,
    row_status: Cage<ContactFeedback>,
    on_changed: Rc<dyn Fn(())>,
    confirmation: Option<ContactAcceptConfirmation>,
) {
    busy.revise(|value| {
        *value = true;
    });
    row_status.revise(|value| {
        *value = ContactFeedback::new(pending_key);
    });
    let confirmation_base = base.clone();
    let confirmation_token = api_token.clone();
    {
        let stamp = ContactSessionStamp::capture(&context);
        let task_owner = context.clone();
        let _ = task_owner.spawn(async move {
            let result = match action {
                ContactRowAction::Respond {
                    requester,
                    request_event_ref,
                    verb,
                } => {
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    with_authed_sdk_client(&base, api_token, |http| async move {
                        request_stamp.require_current(&request_context)?;
                        match request_event_ref {
                            Some(request_event_ref) => {
                                crate::transport::account::respond_contact_with_request_id(
                                    &http,
                                    &requester,
                                    &request_event_ref,
                                    &verb,
                                )
                                .await
                            }
                            None => {
                                crate::transport::account::respond_contact(&http, &requester, &verb)
                                    .await
                            }
                        }
                    })
                    .await
                    .map(|_| ())
                }
                ContactRowAction::Tombstone { peer, block } => {
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    with_authed_sdk_client(&base, api_token, |http| async move {
                        request_stamp.require_current(&request_context)?;
                        crate::transport::account::tombstone_contact(&http, &peer, block).await
                    })
                    .await
                    .map(|_| ())
                }
                ContactRowAction::ScopeUpdate { peer, scopes } => {
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    with_authed_sdk_client(&base, api_token, |http| async move {
                        request_stamp.require_current(&request_context)?;
                        crate::transport::account::update_contact_scopes(&http, &peer, scopes).await
                    })
                    .await
                    .map(|_| ())
                }
            };
            if stamp.is_current(&context) && result.is_ok() {
                context
                    .contact_refresh
                    .revise(|revision| *revision = revision.wrapping_add(1));
            }
            if !stamp.is_current(&context) || !busy.is_alive() || !row_status.is_alive() {
                return;
            }
            match result {
                Ok(()) => {
                    row_status.revise(|value| {
                        *value = ContactFeedback::default();
                    });
                    if let Some(confirmation) = confirmation {
                        crate::views::settings::push_contact_remark_edit(
                            context.clone(),
                            confirmation_base,
                            confirmation_token,
                            confirmation.principal_id,
                            crate::account_data::ContactRemarkEdit::ConfirmDisplayName(
                                confirmation.display_name,
                            ),
                        );
                    }
                    on_changed(());
                }
                Err(err) => row_status.revise(|value| {
                    *value = ContactFeedback::new("contacts.action_failed").with_api_error(err);
                }),
            }
            busy.revise(|value| {
                *value = false;
            });
        });
    };
}

#[derive(Clone)]
struct ContactRowState {
    context: Rc<InksonContext>,
    contact: ContactView,
    busy: Cage<bool>,
    status: Cage<ContactFeedback>,
    confirm: Cage<bool>,
    petname: Cage<String>,
    confirmed_name: Option<String>,
    accept_confirmation: Option<ContactAcceptConfirmation>,
    on_changed: Rc<dyn Fn(())>,
}
#[allow(unused_variables)]
impl ContactRowState {
    fn confirm_changed(self) {
        let context = self.context.clone();
        let state_store = context.state_store.clone();
        let base_url = context.base_url.get_untracked();
        let token = context.token;
        let busy = self.busy;
        let row_status = self.status;
        let confirm_block = self.confirm;
        let petname_input = self.petname;
        let contact = self.contact.clone();
        let peer = contact.peer.contact_actor_id().to_string();
        let peer_principal = crate::models::contact_peer_id(&contact).to_string();
        let current = self.confirmed_name.clone().unwrap_or_default();
        let on_changed = self.on_changed.clone();
        let confirmation_at_accept = self.accept_confirmation.clone();
        let handler = {
            let base = base_url.clone();
            let peer_principal = peer_principal.clone();
            let current = current.clone();
            move |_| {
                let Ok(principal_id) = arkret_sdk::DidCoreId::new(peer_principal.clone()) else {
                    row_status.revise(|value| {
                        *value = ContactFeedback::new("contacts.petname.invalid_principal");
                    });
                    return;
                };
                let edit =
                    crate::account_data::ContactRemarkEdit::ConfirmDisplayName(current.clone());
                save_contact_remark(
                    context.clone(),
                    state_store,
                    busy,
                    row_status,
                    base.clone(),
                    token.get(),
                    principal_id,
                    edit,
                    "contacts.confirmed_name.confirmed",
                );
            }
        };
        handler(());
    }
    fn save_petname(self) {
        let context = self.context.clone();
        let state_store = context.state_store.clone();
        let base_url = context.base_url.get_untracked();
        let token = context.token;
        let busy = self.busy;
        let row_status = self.status;
        let confirm_block = self.confirm;
        let petname_input = self.petname;
        let contact = self.contact.clone();
        let peer = contact.peer.contact_actor_id().to_string();
        let peer_principal = crate::models::contact_peer_id(&contact).to_string();
        let current = self.confirmed_name.clone().unwrap_or_default();
        let on_changed = self.on_changed.clone();
        let confirmation_at_accept = self.accept_confirmation.clone();
        let handler = {
            let peer = peer_principal.clone();
            let base = base_url.clone();
            move |_| {
                let petname = petname_input.get().trim().to_owned();
                if !petname.is_empty()
                    && let Err(error) = arkret_sdk::validate_single_line_display_text(&petname, 128)
                {
                    row_status.revise(|value| {
                        *value = ContactFeedback::new("contacts.petname.invalid")
                            .with_literal("error", error);
                    });
                    return;
                }
                let Ok(principal_id) = arkret_sdk::DidCoreId::new(peer.clone()) else {
                    row_status.revise(|value| {
                        *value = ContactFeedback::new("contacts.petname.invalid_principal");
                    });
                    return;
                };
                let edit = crate::account_data::ContactRemarkEdit::Petname(petname.clone());
                save_contact_remark(
                    context.clone(),
                    state_store,
                    busy,
                    row_status,
                    base.clone(),
                    token.get(),
                    principal_id,
                    edit,
                    if petname.is_empty() {
                        "contacts.petname.cleared"
                    } else {
                        "contacts.petname.saved"
                    },
                );
            }
        };
        handler(());
    }
    fn accept(self) {
        let context = self.context.clone();
        let state_store = context.state_store.clone();
        let base_url = context.base_url.get_untracked();
        let token = context.token;
        let busy = self.busy;
        let row_status = self.status;
        let confirm_block = self.confirm;
        let petname_input = self.petname;
        let contact = self.contact.clone();
        let peer = contact.peer.contact_actor_id().to_string();
        let peer_principal = crate::models::contact_peer_id(&contact).to_string();
        let current = self.confirmed_name.clone().unwrap_or_default();
        let on_changed = self.on_changed.clone();
        let confirmation_at_accept = self.accept_confirmation.clone();
        let handler = {
            let base = base_url.clone();
            let peer = peer.clone();
            let request_event_ref = contact.request_event_ref.as_ref().map(ToString::to_string);
            // Accept counts as the holder's first identity
            // confirmation only when this surface already held
            // verified Profile evidence and no record exists
            // yet. A first-time Contact has no shared Realm to
            // read through, so both fields stay absent and the
            // accept still succeeds.
            let confirmation = confirmation_at_accept.clone();
            move |_| {
                run_contact_action(
                    context.clone(),
                    base.clone(),
                    token.get(),
                    ContactRowAction::Respond {
                        requester: peer.clone(),
                        request_event_ref: request_event_ref.clone(),
                        verb: "accept".to_owned(),
                    },
                    "contacts.action.accepting",
                    busy,
                    row_status,
                    on_changed,
                    confirmation.clone(),
                );
            }
        };
        handler(());
    }
    fn reject(self) {
        let context = self.context.clone();
        let state_store = context.state_store.clone();
        let base_url = context.base_url.get_untracked();
        let token = context.token;
        let busy = self.busy;
        let row_status = self.status;
        let confirm_block = self.confirm;
        let petname_input = self.petname;
        let contact = self.contact.clone();
        let peer = contact.peer.contact_actor_id().to_string();
        let peer_principal = crate::models::contact_peer_id(&contact).to_string();
        let current = self.confirmed_name.clone().unwrap_or_default();
        let on_changed = self.on_changed.clone();
        let confirmation_at_accept = self.accept_confirmation.clone();
        let handler = {
            let base = base_url.clone();
            let peer = peer.clone();
            let request_event_ref = contact.request_event_ref.as_ref().map(ToString::to_string);
            move |_| {
                run_contact_action(
                    context.clone(),
                    base.clone(),
                    token.get(),
                    ContactRowAction::Respond {
                        requester: peer.clone(),
                        request_event_ref: request_event_ref.clone(),
                        verb: "reject".to_owned(),
                    },
                    "contacts.action.rejecting",
                    busy,
                    row_status,
                    on_changed,
                    None,
                );
            }
        };
        handler(());
    }
    fn message(self) {
        let context = self.context.clone();
        let state_store = context.state_store.clone();
        let base_url = context.base_url.get_untracked();
        let token = context.token;
        let busy = self.busy;
        let row_status = self.status;
        let confirm_block = self.confirm;
        let petname_input = self.petname;
        let contact = self.contact.clone();
        let peer = contact.peer.contact_actor_id().to_string();
        let peer_principal = crate::models::contact_peer_id(&contact).to_string();
        let current = self.confirmed_name.clone().unwrap_or_default();
        let on_changed = self.on_changed.clone();
        let confirmation_at_accept = self.accept_confirmation.clone();
        let handler = {
            let base = base_url.clone();
            let peer = peer.clone();
            move |_| {
                let base = base.clone();
                let peer = peer.clone();
                let api_token = token.get();
                busy.revise(|value| {
                    *value = true;
                });
                row_status.revise(|value| {
                    *value = ContactFeedback::new("contacts.dm.opening");
                });
                let initiating_account = context.active_account.get();
                let fence = crate::transport::auth::AuthoringSessionFence::capture();
                {
                    let task_owner = context.clone();
                    let _=task_owner.spawn(async move {
                                    let Ok(fence) = fence else {
                                        let _ = busy.try_revise(|value| *value = false);
                                        return;
                                    };
                                    let completion_fence = fence.clone();
                                    let feedback_fence = fence.clone();
                                    let set_status = move |message: ContactFeedback| {
                                        if feedback_fence.check().is_err() { return; }
                                        let _ = row_status.try_revise(|value| *value = message);
                                    };
                                    let resolve_peer = peer.clone();
                                    let state_store =
                                        state_store.handle();
                                    let resolve_store = state_store.clone();
                                    let resolve_fence = fence.clone();
                                    match with_authed_api(&base, api_token.clone(), |api| async move {
                                        resolve_fence.check()?;
                                        crate::transport::account::direct_conversation_resolve(
                                            &api,
                                            &resolve_store,
                                            &resolve_peer,
                                            None,
                                            false,
                                        ).await
                                    })
                                    .await
                                    {
                                        Ok(outcome) => {
                                            if fence.check().is_err() { return; }
                                            use crate::transport::account::DirectConversationEntry;
                                            let local_blockers = state_store.read(|store| {
                                                crate::transport::account::direct_conversation_client_local_blockers(
                                                    store,
                                                    &peer,
                                                )
                                            });
                                            match crate::transport::account::direct_conversation_entry_with_local_blockers(
                                                &outcome,
                                                &local_blockers,
                                            ) {
                                                // Coordinates exist: open the conversation.
                                                DirectConversationEntry::Openable => {
                                                    match crate::transport::account::direct_conversation_coordinates(&outcome) {
                                                        Some(coordinates) => {
                                                            set_status(ContactFeedback::default());
                                                            if busy.is_alive(){context.navigate(Route::DirectConversation {
                                                                realm_id: coordinates.realm_id.to_string(),
                                                                strand_id: coordinates.main_strand_id.to_string(),
                                                            });};
                                                        }
                                                        None => set_status(ContactFeedback::new("contacts.dm.not_ready")),
                                                    }
                                                }
                                                DirectConversationEntry::Suspended => {
                                                    if local_blockers.is_empty() {
                                                        if let Some(coordinates) = crate::transport::account::direct_conversation_coordinates(&outcome) {
                                                            let realm_id = coordinates.realm_id.clone();
                                                            let actor = initiating_account.as_ref()
                                                                .map(|account| account.did().clone());
                                                            match actor {
                                                                Some(actor) => match with_authed_api(
                                                                    &base,
                                                                    api_token.clone(),
                                                                    |api| async move {
                                                                        crate::transport::realm_write::rejoin_direct_conversation(
                                                                            &api.event_submitter()?,
                                                                            &realm_id,
                                                                            &actor,
                                                                        ).await
                                                                    },
                                                                ).await {
                                                                    Ok(_) => set_status(ContactFeedback::new("contacts.dm.rejoin_pending")),
                                                                    Err(error) => set_status(ContactFeedback::new("contacts.dm.rejoin_failed").with_api_error(error)),
                                                                },
                                                                None => set_status(ContactFeedback::new("contacts.dm.not_ready")),
                                                            }
                                                        } else {
                                                            set_status(ContactFeedback::new("contacts.dm.not_ready"));
                                                        }
                                                    } else {
                                                        set_status(ContactFeedback::new("contacts.dm.locally_blocked").with_literal(
                                                            "blockers",
                                                            local_blockers
                                                                .iter()
                                                                .map(|blocker| blocker.as_str())
                                                                .collect::<Vec<_>>()
                                                                .join(", ")
                                                        ));
                                                    }
                                                }
                                                // This user is the founder: the conversation is
                                                // theirs to create.
                                                DirectConversationEntry::ReadyToCreate => {
                                                    let actor = initiating_account.as_ref()
                                                        .map(|account| account.authority.clone());
                                                    let peer_did = serde_json::from_str::<arkret_sdk::ActorId>(&peer).ok().and_then(|actor| actor.as_account_id().cloned());
                                                    match (actor, peer_did) {
                                                        (Some(actor), Some(peer_did)) => {
                                                            set_status(ContactFeedback::new("contacts.dm.creating"));
                                                            let resolve_for_create = outcome.clone();
                                                            let resolve_store = state_store.clone();
                                                            let resolve_peer = peer.clone();
                                                            match with_authed_api(
                                                                &base,
                                                                api_token.clone(),
                                                                |api| async move {
                                                                    let accepted = crate::transport::account::create_direct_conversation_from_resolve(
                                                                        &api.event_submitter()?,
                                                                        &resolve_for_create,
                                                                        &actor,
                                                                        &peer_did,
                                                                    )
                                                                    .await?;
                                                                    fence.check()?;
                                                                    if busy.is_alive(){context.navigate(Route::DirectConversation { realm_id:accepted.realm_id.to_string(), strand_id:accepted.main_strand_id.to_string() });};
                                                                    let resolved = crate::transport::account::direct_conversation_resolve(
                                                                        &api,
                                                                        &resolve_store,
                                                                        &resolve_peer,
                                                                        None,
                                                                        false,
                                                                    ).await?;
                                                                    fence.check()?;
                                                                    crate::app::direct_open::start_founder_genesis(&api, &resolve_store, &actor, &resolved, initiating_account.as_ref()).await;
                                                                    Ok(resolved)
                                                                },
                                                            )
                                                            .await
                                                            {
                                                                Ok(resolved) => {
                                                                    if crate::transport::account::direct_conversation_coordinates(&resolved).is_some() {
                                                                        set_status(ContactFeedback::default());

                                                                    } else {
                                                                        set_status(ContactFeedback::new("contacts.dm.not_ready"));
                                                                    }
                                                                }
                                                                Err(error) => set_status(ContactFeedback::new("contacts.dm.create_failed").with_api_error(error)),
                                                            }
                                                        }
                                                        _ => set_status(ContactFeedback::new("contacts.dm.not_ready")),
                                                    }
                                                }
                                                // The other participant is the founder. Waiting never
                                                // grants create authority, so we show a waiting state
                                                // instead of offering a create action.
                                                DirectConversationEntry::AwaitingFounder => {
                                                    set_status(ContactFeedback::new("contacts.dm.awaiting_founder"));
                                                }
                                                DirectConversationEntry::Unavailable => {
                                                    set_status(ContactFeedback::new("contacts.dm.not_ready"));
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            set_status(
                                                ContactFeedback::new("contacts.dm.open_failed").with_api_error(err),
                                            )
                                        }
                                    }
                                    if completion_fence.check().is_ok()
                                        { let _ = busy.try_revise(|value| *value = false); }
                                });
                };
            }
        };
        handler(());
    }
    fn block(self) {
        let context = self.context.clone();
        let state_store = context.state_store.clone();
        let base_url = context.base_url.get_untracked();
        let token = context.token;
        let busy = self.busy;
        let row_status = self.status;
        let confirm_block = self.confirm;
        let petname_input = self.petname;
        let contact = self.contact.clone();
        let peer = contact.peer.contact_actor_id().to_string();
        let peer_principal = crate::models::contact_peer_id(&contact).to_string();
        let current = self.confirmed_name.clone().unwrap_or_default();
        let on_changed = self.on_changed.clone();
        let confirmation_at_accept = self.accept_confirmation.clone();
        let handler = {
            let base = base_url.clone();
            let peer = peer.clone();
            move |_| {
                confirm_block.revise(|value| {
                    *value = false;
                });
                run_contact_action(
                    context.clone(),
                    base.clone(),
                    token.get(),
                    ContactRowAction::Tombstone {
                        peer: peer.clone(),
                        block: true,
                    },
                    "contacts.action.blocking",
                    busy,
                    row_status,
                    on_changed,
                    None,
                );
            }
        };
        handler(());
    }
}

pub fn contact_new_panel(
    scope: &Scope,
    context: Rc<InksonContext>,
    on_submitted: Option<Rc<dyn Fn(())>>,
) -> View {
    let target = scope.cage(String::new());
    let message = scope.cage(String::new());
    let sending = scope.cage(false);
    let status = scope.cage(ContactFeedback::default());
    let token = context.token;
    let base_url = context.base_url.get_untracked();
    let enabled = scope.bond(move || {
        !sending.get()
            && !target.get().trim().is_empty()
            && message.get().chars().count() <= CONTACT_MESSAGE_MAX
    });
    let request = {
        let context = context.clone();
        let owner = scope.downgrade();
        let base = base_url.clone();
        move |_| {
            let api_token = token.get();
            let base = base.clone();
            let target_did = target.get().trim().to_owned();
            let scopes = crate::transport::DEFAULT_CONTACT_SCOPE_NAMES
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect::<Vec<_>>();
            let greeting = message.get();
            sending.revise(|value| {
                *value = true;
            });
            status.revise(|value| {
                *value = ContactFeedback::new("contacts.new.sending");
            });
            {
                let Some(scope) = owner.upgrade() else {
                    return;
                };
                let context = context.clone();
                let stamp = ContactSessionStamp::capture(&context);
                let on_submitted = on_submitted.clone();
                let _ = scope.owner().spawn(async move {
                    let greeting_opt = if greeting.is_empty() {
                        None
                    } else {
                        Some(greeting.as_str())
                    };
                    let request_stamp = stamp.clone();
                    let request_context = context.clone();
                    let result = with_authed_api(&base, api_token, |api| async move {
                        request_stamp.require_current(&request_context)?;
                        api.request_contact_with_message(&target_did, &scopes, greeting_opt)
                            .await
                    })
                    .await;
                    if !stamp.is_current(&context) {
                        return;
                    }
                    match result {
                        Ok(_) => {
                            context
                                .contact_refresh
                                .revise(|revision| *revision = revision.wrapping_add(1));
                            status.revise(|value| {
                                *value = ContactFeedback::new("contacts.new.sent");
                            });
                            message.revise(|value| {
                                *value = String::new();
                            });
                            if let Some(cb) = on_submitted.as_ref() {
                                cb(());
                            }
                        }
                        Err(err) => status.revise(|value| {
                            *value = ContactFeedback::new("contacts.new.send_failed")
                                .with_api_error(err);
                        }),
                    }
                    sending.revise(|value| {
                        *value = false;
                    });
                });
            };
        }
    };
    stack(
        "event contact-request-panel",
        vec![
            line(
                "event-head",
                vec![
                    plain(context.translated(scope, "contacts.new.title")),
                    plain(context.translated(scope, "contacts.new.subtitle")),
                ],
            ),
            paragraph("muted", context.translated(scope, "contacts.new.intro")),
            input(
                scope,
                context.clone(),
                "contact-target-input",
                "contacts.new.target_label",
                target,
                scope.bond(move || !sending.get()),
            ),
            field(
                scope,
                context.clone(),
                "contact-message-input",
                "contacts.new.message_label",
                message,
                true,
                true,
                move |next| message.revise(|value| *value = next),
            ),
            paragraph(
                "muted contact-message-counter",
                scope.bond(move || {
                    format!(
                        "{} / {}",
                        message.get().chars().count(),
                        CONTACT_MESSAGE_MAX
                    )
                }),
            ),
            action(
                scope,
                context.clone(),
                "send-contact-request-button",
                "contacts.new.submit",
                "primary",
                enabled,
                {
                    let request = request;
                    move || request(())
                },
            ),
            paragraph(
                "muted contact-request-status",
                scope.bond(move || status.get().render()),
            ),
        ],
    )
}
fn contact_petname_draft(scope: &Scope, saved: glory::Bond<String>) -> Cage<String> {
    let initial = saved.get_untracked();
    let draft = scope.cage(initial.clone());
    let baseline = scope.cage(initial);
    scope.effect(move || {
        let next = saved.get();
        let previous = baseline.get_untracked();
        if next == previous {
            return;
        }
        if draft.get_untracked() == previous {
            draft.revise(|value| *value = next.clone());
        }
        baseline.revise(|value| *value = next);
    });
    draft
}

fn contact_row(
    scope: &Scope,
    context: Rc<InksonContext>,
    contact: ContactView,
    advanced: bool,
    on_changed: Rc<dyn Fn(())>,
) -> View {
    let peer = contact.peer.contact_actor_id();
    let principal = crate::models::contact_peer_id(&contact).to_string();
    let busy = scope.cage(false);
    let status = scope.cage(ContactFeedback::default());
    let confirm = scope.cage(false);
    let petname_context = context.clone();
    let petname_principal = principal.clone();
    let saved_petname = scope.bond(move || {
        let _ = petname_context.state_revision.get();
        petname_context.state_store.read(|store| {
            store
                .contact_remark(&petname_principal)
                .map(|remark| remark.petname)
                .unwrap_or_default()
        })
    });
    let petname = contact_petname_draft(scope, saved_petname);
    let label_context = context.clone();
    let label_contact = contact.clone();
    let label = scope.bond(move || {
        let _ = label_context.state_revision.get();
        label_context
            .state_store
            .read(|store| crate::views::helpers::contact_peer_label(store, &label_contact))
    });
    let shared = contact
        .direct_conversation
        .as_ref()
        .map(|c| c.realm_id.clone());
    let resolve = {
        let ctx = context.clone();
        let shared = shared.clone();
        let peer = peer.clone();
        crate::presentation::widgets::resource(scope, move || {
            let base = ctx.base_url.get();
            let token = ctx.token.get();
            let shared = shared.clone();
            let peer = peer.clone();
            async move {
                if let Some(realm) = shared {
                    crate::identity::contact_profile::refresh(&base, token, realm, vec![peer])
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        })
    };
    let state = ContactRowState {
        context: context.clone(),
        contact: contact.clone(),
        busy,
        status,
        confirm,
        petname,
        confirmed_name: None,
        accept_confirmation: None,
        on_changed,
    };
    let enabled = scope.bond(move || !busy.get());
    let accepted = contact.state == arkret_sdk::ContactState::Accepted;
    let human = matches!(
        &contact.peer,
        arkret_sdk::contact_operations::ContactPeer::Human { .. }
    );
    let state_key = match contact.state {
        arkret_sdk::ContactState::PendingIncoming => "pending_incoming",
        arkret_sdk::ContactState::PendingOutgoing => "pending_outgoing",
        arkret_sdk::ContactState::Accepted => "accepted",
        arkret_sdk::ContactState::Rejected => "rejected",
        arkret_sdk::ContactState::Tombstoned => "tombstoned",
        arkret_sdk::ContactState::Expired => "expired",
    };
    let identity = match peer.as_account_id() {
        Some(account) => format!(
            "Principal: {} · Station: {}",
            account.principal_id, account.station_id
        ),
        None => peer.to_string(),
    };
    use sha2::Digest;
    let identity_id = match glory::render::SemanticId::new(format!(
        "contact-recipient-{}",
        hex::encode(sha2::Sha256::digest(peer.to_string().as_bytes())),
    )) {
        Ok(id) => id,
        Err(error) => {
            scope.report_error(error);
            return empty();
        }
    };
    let description_id = identity_id.clone();
    let row_name = label;
    let mut nodes = vec![Box::new(
        glory::ui::text()
            .class("sr-only contact-row-identity")
            .content(identity)
            .semantics(Some(Box::new(glory::render::Semantics {
                id: Some(identity_id),
                ..Default::default()
            }))),
    ) as View];
    if contact.state == arkret_sdk::ContactState::PendingIncoming
        && contact.request_event_ref.is_some()
        && let Some(message) = &contact.request_message
    {
        nodes.push(paragraph("contact-request-message", message.clone()));
    }
    nodes.push(line(
        "event-head",
        vec![
            plain(context.translated(scope, format!("contacts.state.{state_key}"))),
            paragraph("mono", label),
        ],
    ));
    {
        let ctx = context.clone();
        let shared = shared.clone();
        let peer = peer.clone();
        let st = state.clone();
        let identity_context = ctx.clone();
        let identity_principal = principal.clone();
        let identity = scope.bond(move || {
            let _ = identity_context.state_revision.get();
            if !matches!(resolve.data.get(), Some(Ok(()))) {
                return None;
            }
            let realm = shared.as_ref()?;
            let remark = identity_context
                .state_store
                .read(|store| store.contact_remark(&identity_principal));
            Some((
                crate::identity::contact_profile::current_display_name(realm, &peer),
                crate::identity::contact_profile::current_verified_display_name(realm, &peer),
                crate::identity::contact_profile::confirmed_display_name_state(
                    realm,
                    &peer,
                    remark.as_ref(),
                ),
            ))
        });
        nodes.push(crate::presentation::widgets::reactive_distinct(identity, move |scope, identity| {
            let Some((current, verified, confirmation)) = identity else {
                return empty();
            };
            let mut children = vec![];
            if let Some(current) = current {
                children.push(paragraph("muted contact-profile-display", current));
            }
            use arkret_models_collaboration::actor_profile_resolution::ConfirmedDisplayNameState;
            match confirmation {
                ConfirmedDisplayNameState::Changed { confirmed, current } => {
                    let mut st = st.clone();
                    st.confirmed_name = Some(current.clone());
                    children.push(stack(
                        "event contact-display-name-changed",
                        vec![
                            plain(ctx.translated(scope, "contacts.confirmed_name.changed_title")),
                            paragraph(
                                "muted",
                                crate::i18n::tr_args(
                                    "contacts.confirmed_name.changed_body",
                                    &[("confirmed", confirmed), ("current", current)],
                                ),
                            ),
                            action(
                                scope,
                                ctx.clone(),
                                "contact-confirm-name",
                                "contacts.confirmed_name.confirm",
                                "secondary",
                                enabled,
                                move || st.clone().confirm_changed(),
                            ),
                        ],
                    ));
                }
                ConfirmedDisplayNameState::Unconfirmed if accepted && human => {
                    if let Some(name) = verified {
                        let mut st = st.clone();
                        st.confirmed_name = Some(name);
                        children.push(action(
                            scope,
                            ctx.clone(),
                            "contact-confirm-identity",
                            "contacts.confirmed_name.confirm",
                            "secondary",
                            enabled,
                            move || st.clone().confirm_changed(),
                        ));
                    }
                }
                _ => {}
            }
            stack("contact-identity", children)
        }));
    }
    if advanced && !contact.bidirectional_scopes.is_empty() {
        nodes.push(paragraph(
            "muted",
            format!(
                "{} {}",
                tr("contacts.shared_scopes"),
                contact
                    .bidirectional_scopes
                    .iter()
                    .map(scope_label)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    if advanced && accepted {
        let scopes = scope.cage(contact.granted_to_peer_scopes.clone());
        let mut fields = vec![];
        for (index, kind) in [
            ContactScope::DirectMessage,
            ContactScope::Invite,
            ContactScope::VoiceCall,
            ContactScope::VideoCall,
            ContactScope::Presence,
        ]
        .into_iter()
        .enumerate()
        {
            let k = kind;
            let selected = scope.bond(move || scopes.get().contains(&k));
            let k = kind;
            fields.push(Box::new(
                sapid::checkbox()
                    .unstyled()
                    .class("metric")
                    .label(scope_label(&kind))
                    .checked(selected)
                    .enabled(enabled)
                    .on_checked_change(move |on| {
                        scopes.revise(|scopes| {
                            scopes.retain(|s| s != &k);
                            if on {
                                scopes.push(k);
                            }
                            scopes.sort();
                            scopes.dedup();
                        })
                    }),
            ) as View);
            let _ = index;
        }
        let ctx = context.clone();
        let st = state.clone();
        let original = contact.granted_to_peer_scopes.clone();
        let changed = scope.bond(move || {
            let mut old = original.clone();
            old.sort();
            old.dedup();
            let mut selected = scopes.get();
            selected.sort();
            selected.dedup();
            !busy.get() && selected != old
        });
        let save_control = action(
            scope,
            context.clone(),
            "contact-scope-save",
            "contacts.scope_update.save",
            "secondary",
            changed,
            move || {
                run_contact_action(
                    ctx.clone(),
                    ctx.base_url.get_untracked(),
                    ctx.token.get_untracked(),
                    ContactRowAction::ScopeUpdate {
                        peer: st.contact.peer.contact_actor_id().to_string(),
                        scopes: scopes.get_untracked(),
                    },
                    "contacts.scope_update.saving",
                    busy,
                    status,
                    st.on_changed.clone(),
                    None,
                )
            },
        );
        nodes.push(stack(
            "contact-scope-editor",
            vec![
                paragraph(
                    "muted",
                    context.translated(scope, "contacts.scope_update.label"),
                ),
                stack("settings-list", fields),
                line("actions", vec![save_control]),
                reactive(scope.bond(move || scopes.get().is_empty()), {
                    let context = context.clone();
                    move |scope, is_empty| {
                        if is_empty {
                            paragraph(
                                "muted",
                                context.translated(scope, "contacts.scope_update.empty_hint"),
                            )
                        } else {
                            empty()
                        }
                    }
                }),
            ],
        ));
    }
    if advanced && let Some(summary) = &contact.direct_conversation {
        nodes.push(paragraph(
            "muted mono contact-direct-summary",
            format!(
                "{} / {}",
                short_protocol_id(&summary.realm_id),
                short_protocol_id(&summary.main_strand_id)
            ),
        ));
    }
    let mut actions: Vec<View> = vec![];
    if advanced && accepted && human {
        actions.push(Box::new(
            sapid::text_field()
                .placeholder(context.translated(scope, "contacts.petname.placeholder"))
                .unstyled()
                .class("input contact-petname")
                .name(context.translated(scope, "contacts.petname.placeholder"))
                .value(petname)
                .enabled(enabled)
                .on_value_change(move |next| petname.revise(|value| *value = next)),
        ));
        let st = state.clone();
        actions.push(action(
            scope,
            context.clone(),
            "contact-petname-save",
            "contacts.petname.save",
            "secondary",
            enabled,
            move || st.clone().save_petname(),
        ));
        actions.push(paragraph(
            "pill muted xs",
            context.translated(scope, "contacts.petname.badge"),
        ));
    }
    if human
        && accepted
        && advanced
        && contact.direct_conversation.as_ref().is_some_and(|direct| {
            direct.state == arkret_sdk::contact_operations::DirectConversationSummaryState::Found
        })
    {
        nodes.push(device_comparison::panel(
            scope,
            context.clone(),
            contact.clone(),
        ));
    }
    if contact.state == arkret_sdk::ContactState::PendingIncoming {
        for (key, label, accept) in [
            ("contact-accept", "contacts.action.accept", true),
            ("contact-reject", "contacts.action.reject", false),
        ] {
            let st = state.clone();
            actions.push(action(
                scope,
                context.clone(),
                key,
                label,
                if accept { "primary" } else { "secondary" },
                enabled,
                move || {
                    if accept {
                        st.clone().accept()
                    } else {
                        st.clone().reject()
                    }
                },
            ));
        }
    }
    if contact.state == arkret_sdk::ContactState::PendingOutgoing {
        actions.push(paragraph(
            "muted contact-pending-outgoing",
            context.translated(scope, "contacts.state.pending_outgoing"),
        ));
        actions.push(action(
            scope,
            context.clone(),
            // Withdraw remains closed until accepted contact lineage is available.
            "contact-withdraw",
            "contacts.action.withdraw",
            "ghost",
            false,
            || {},
        ));
    }
    if accepted {
        let st = state.clone();
        actions.push(action(
            scope,
            context.clone(),
            "contact-message",
            "contacts.action.message",
            "primary",
            enabled,
            move || st.clone().message(),
        ));
        if crate::views::call::media_route_adapter_available() {
            for (video, label) in [
                (false, "contacts.action.call_voice"),
                (true, "contacts.action.call_video"),
            ] {
                let ctx = context.clone();
                let call_peer = peer.to_string();
                let call_realm = shared.as_ref().map(ToString::to_string).unwrap_or_default();
                actions.push(action(
                    scope,
                    context.clone(),
                    if video {
                        "contact-call-video"
                    } else {
                        "contact-call-voice"
                    },
                    label,
                    "secondary",
                    enabled,
                    move || {
                        ctx.navigate(Route::Call {
                            call_id: String::new(),
                            peer: call_peer.clone(),
                            realm_id: call_realm.clone(),
                            video: if video { "1" } else { "0" }.into(),
                            incoming: "0".into(),
                        })
                    },
                ));
            }
        }
        actions.push(action(
            scope,
            context.clone(),
            "contact-block",
            "contacts.action.block",
            "destructive",
            false,
            move || confirm.revise(|v| *v = true),
        ));
    }
    nodes.push(line("actions", actions));
    {
        let st = state.clone();
        let ctx = context.clone();
        nodes.push(reactive(confirm, move |scope, open| {
            if open {
                let st = st.clone();
                stack(
                    "event contact-block-confirm",
                    vec![
                        plain(ctx.translated(scope, "contacts.block.confirm_title")),
                        paragraph(
                            "muted",
                            ctx.translated(scope, "contacts.block.confirm_body"),
                        ),
                        action(
                            scope,
                            ctx.clone(),
                            "contact-block-confirm-button",
                            "contacts.block.confirm_button",
                            "destructive",
                            enabled,
                            move || st.clone().block(),
                        ),
                        action(
                            scope,
                            ctx.clone(),
                            "contact-block-cancel-button",
                            "contacts.block.cancel",
                            "secondary",
                            true,
                            move || confirm.revise(|v| *v = false),
                        ),
                    ],
                )
            } else {
                empty()
            }
        }));
    }
    nodes.push(paragraph(
        "muted contact-row-status",
        scope.bond(move || status.get().render()),
    ));
    Box::new(
        glory::ui::view()
            .role(glory::render::Role::Group)
            .name(row_name)
            .semantics(Some(Box::new(glory::render::Semantics {
                described_by: Some(description_id),
                ..Default::default()
            })))
            .class(
                if matches!(
                    contact.state,
                    arkret_sdk::ContactState::Rejected | arkret_sdk::ContactState::Tombstoned
                ) {
                    "event contact-row weak"
                } else {
                    "event contact-row"
                },
            )
            .fill(nodes),
    )
}
#[derive(Clone)]
struct ContactListAgent {
    key: String,
    label: String,
    identity: String,
    own: bool,
    target: crate::app::direct_open::DirectConversationTarget,
}

fn contact_list_text(class: &str, label: impl Into<glory::Vary<String>>) -> View {
    Box::new(glory::ui::text().class(class.to_owned()).content(label))
}

fn contact_list_rows(
    scope: &Scope,
    list_context: Rc<InksonContext>,
    list_rows: &[ContactView],
    list_agents: &[ContactListAgent],
    current: &str,
    query: &str,
    selected: Cage<String>,
) -> Vec<View> {
    let query = query.trim().to_lowercase();
    let mut items = Vec::new();
    for row in list_rows {
        let id = row.peer.contact_actor_id().to_string();
        let label = list_context
            .state_store
            .read(|store| crate::views::helpers::contact_peer_label(store, row));
        if !query.is_empty()
            && !label.to_lowercase().contains(&query)
            && !id.to_lowercase().contains(&query)
        {
            continue;
        }
        let pending = row.state == arkret_sdk::ContactState::PendingIncoming;
        let name = if pending {
            format!(
                "{} · {label}",
                list_context.tr("contacts.state.pending_incoming")
            )
        } else {
            label.clone()
        };
        items.push(Box::new(
            sapid::button()
                .unstyled()
                .class(if current == id {
                    "contact-list-item is-active"
                } else {
                    "contact-list-item"
                })
                .name(name)
                .pressed(current == id)
                .fill(vec![
                    contact_list_text(
                        "contact-list-avatar",
                        label
                            .chars()
                            .next()
                            .unwrap_or('?')
                            .to_uppercase()
                            .to_string(),
                    ),
                    contact_list_text("contact-list-name", label),
                    if pending {
                        crate::components::ui_icon("user-plus")
                    } else {
                        empty()
                    },
                ])
                .on_press({
                    let navigation = list_context.workspace_navigation.clone();
                    move || {
                        selected.revise(|value| *value = id.clone());
                        navigation.open_detail();
                    }
                }),
        ) as View);
    }
    for agent in list_agents {
        if !query.is_empty()
            && !agent.label.to_lowercase().contains(&query)
            && !agent.identity.to_lowercase().contains(&query)
        {
            continue;
        }
        let id = agent.key.clone();
        items.push(Box::new(
            sapid::button()
                .unstyled()
                .class(if current == id {
                    "contact-list-item contact-agent-list-item is-active"
                } else {
                    "contact-list-item contact-agent-list-item"
                })
                .name(agent.label.clone())
                .pressed(current == id)
                .fill(vec![
                    crate::components::ui_icon("bot"),
                    contact_list_text("contact-list-name", agent.label.clone()),
                    contact_list_text(
                        "pill muted xs",
                        list_context.translated(
                            scope,
                            if agent.own {
                                "contacts.my_agent"
                            } else {
                                "app.sidebar.agent_badge"
                            },
                        ),
                    ),
                ])
                .on_press({
                    let navigation = list_context.workspace_navigation.clone();
                    move || {
                        selected.revise(|value| *value = id.clone());
                        navigation.open_detail();
                    }
                }),
        ) as View);
    }
    items
}

fn filtered_contacts(scope: &Scope, list_context: Rc<InksonContext>, filter: Cage<String>) -> View {
    stack(
        "contacts-filtered-state",
        vec![
            crate::components::empty_state::symbol("search"),
            contact_list_text("muted", list_context.translated(scope, "search.no_results")),
            action(
                scope,
                list_context,
                "contacts-clear-filter",
                "contacts.clear_filter",
                "secondary",
                true,
                move || filter.revise(String::clear),
            ),
        ],
    )
}

pub fn page(scope: &Scope, context: Rc<InksonContext>, route: Route) -> View {
    page_with_header(scope, context, route, Rc::new(|_| empty()))
}

pub(crate) fn page_with_header(
    scope: &Scope,
    context: Rc<InksonContext>,
    route: Route,
    header: crate::presentation::widgets::WorkspaceHeader,
) -> View {
    let advanced = matches!(route, Route::SettingsSection { .. });
    contacts_panel_with_header(scope, context, advanced, header)
}
pub fn contacts_panel(scope: &Scope, context: Rc<InksonContext>, advanced: bool) -> View {
    contacts_panel_with_header(scope, context, advanced, Rc::new(|_| empty()))
}

type ContactPanelLoad = Option<Result<Vec<arkret_sdk::AgentProjection>, String>>;

fn live_contact_view(
    load: Cage<ContactPanelLoad>,
    contacts: Cage<Vec<ContactView>>,
    render: impl Fn(&Scope, ContactPanelLoad, Vec<ContactView>) -> View + 'static,
) -> View {
    let render = Rc::new(render);
    reactive(load, move |_, result| {
        let render = render.clone();
        // The authenticated inbox refresh owns the live projection. Equal
        // refreshes must not remount the Contact form or discard its draft.
        crate::presentation::widgets::reactive_distinct(contacts, move |scope, rows| {
            render(scope, result.clone(), rows)
        })
    })
}

// Keep the list action reachable when the detail pane is the only visible pane.
fn contact_status(scope: &Scope, context: &InksonContext, in_detail: bool, content: View) -> View {
    if !in_detail {
        return content;
    }
    let navigation = context.workspace_navigation.clone();
    let hidden = scope.bond(move || navigation.pane_visible(false));
    Box::new(
        glory::ui::view()
            .class(scope.bond(move || {
                if hidden.get() {
                    "contact-status-hidden"
                } else {
                    "contact-status"
                }
                .to_owned()
            }))
            .semantics(scope.bond(move || {
                Some(Box::new(glory::render::Semantics {
                    hidden: hidden.get(),
                    ..Default::default()
                }))
            }))
            .fill(content),
    )
}

fn contacts_panel_with_header(
    scope: &Scope,
    context: Rc<InksonContext>,
    advanced: bool,
    header: crate::presentation::widgets::WorkspaceHeader,
) -> View {
    let reload = scope.cage(0_u64);
    let all_requests = scope.cage(false);
    let refresh = context.contact_refresh;
    let selected = scope.cage(String::new());
    let query = scope.cage(String::new());
    let modal = scope.cage(false);
    let layout = {
        let context = context.clone();
        move |scope: &Scope, list: View, detail: View| {
            stack(
                "contacts-layout",
                vec![
                    crate::presentation::widgets::workspace_list_pane(
                        scope,
                        &context,
                        "contacts",
                        stack(
                            "contacts-list-pane",
                            vec![
                                crate::presentation::widgets::navigation_heading(
                                    scope,
                                    context.clone(),
                                    "contacts-navigation-search",
                                    heading(
                                        2,
                                        "workspace-list-title",
                                        context.translated(scope, "contacts.title"),
                                    ),
                                    "sidebar.search_contacts",
                                    query,
                                    vec![Box::new(
                                        sapid::button().unstyled()
                                            .class("btn icon contacts-refresh-button")
                                            .name(context.translated(scope, "common.refresh"))
                                            .fill(crate::components::ui_icon("refresh"))
                                            .on_press(move || refresh.revise(|value| *value = value.wrapping_add(1))),
                                    ), Box::new(
                                        sapid::button()
                                            .unstyled()
                                            .class(
                                                "btn icon add-contact-button workspace-add-button",
                                            )
                                            .name(context.translated(scope, "contacts.add_button"))
                                            .fill(crate::components::ui_icon("plus"))
                                            .on_press(move || modal.revise(|value| *value = true)),
                                    )],
                                ),
                                list,
                            ],
                        ),
                    ),
                    crate::presentation::widgets::workspace_detail(
                        scope,
                        &context,
                        &header,
                        "contacts-detail-pane",
                        detail,
                    ),
                ],
            )
        }
    };
    let session = ContactSessionStamp::observe(scope, context.clone());
    let ctx = context.clone();
    let agents =
        crate::presentation::widgets::resource(scope, move || {
            let _ = reload.get();
            let stamp = session.get();
            let ctx = ctx.clone();
            async move {
                if advanced {
                    return Ok(Vec::new());
                }
                let token = ctx.token.get_untracked();
                let base = ctx.base_url.get_untracked();
                let agents = with_authed_sdk_client(&base, token, |http| async move {
                    Ok(http.agent_list().await?)
                })
                .await
                .map_err(|error| error.display())?;
                stamp
                    .require_current(&ctx)
                    .map_err(|_| tr("contacts.load_error"))?;
                Ok(agents)
            }
        });
    let status = context.contact_status;
    let combined_load = scope.cage(None);
    scope.effect(move || {
        let agents = agents.data.get();
        let combined = match status.get() {
            Some(Ok(())) => agents,
            Some(Err(error)) => Some(Err(error)),
            None => None,
        };
        combined_load.revise(|value| *value = combined);
    });
    let render = {
        let ctx = context.clone();
        Rc::new(move |scope: &Scope, result, rows, detail_side: bool| {
            let owned_agents: Vec<arkret_sdk::AgentProjection> = match result {
                None => {
                    let loading = paragraph(
                        "muted contacts-loading",
                        ctx.translated(scope, "contacts.loading"),
                    );
                    return contact_status(scope, &ctx, !advanced && detail_side, loading);
                }
                Some(Err(error)) => {
                    let error = stack(
                        "event error-banner contacts-error",
                        vec![
                            paragraph("muted", error),
                            action(
                                scope,
                                ctx.clone(),
                                "contacts-retry-button",
                                "contacts.retry",
                                "secondary",
                                true,
                                move || {
                                    refresh.revise(|v| *v = v.wrapping_add(1));
                                    reload.revise(|v| *v += 1);
                                },
                            ),
                        ],
                    );
                    return contact_status(scope, &ctx, !advanced && detail_side, error);
                }
                Some(Ok(agents)) => agents,
            };
            let blocklist = ctx.state_store.read(|s| s.client_blocklist());
            let rows: Vec<ContactView> = rows;
            let rows = rows
                .into_iter()
                .filter(|row| !advanced || row.state == arkret_sdk::ContactState::Accepted)
                .filter(|row| {
                    row.state != arkret_sdk::ContactState::PendingIncoming
                        || !crate::account_data::hides_contact_request(
                            &blocklist,
                            &row.peer.contact_actor_id(),
                        )
                })
                .collect::<Vec<_>>();
            let mut agents = Vec::new();
            for agent in crate::app::active_agents_only(owned_agents) {
                let id = agent.agent_id.to_string();
                agents.push(ContactListAgent {
                    key: format!("agent:{id}"),
                    label: agent.display_name.unwrap_or(agent.slug),
                    identity: id.clone(),
                    own: true,
                    target: crate::app::direct_open::DirectConversationTarget::OwnedAgent {
                        agent_id: id,
                        controller_principal_id: ctx
                            .principal_id
                            .get()
                            .map(|id| id.to_string())
                            .unwrap_or_default(),
                    },
                });
            }
            for contact in &rows {
                for agent in &contact.contact_agent_projections {
                    let id = agent.actor_id.to_string();
                    agents.push(ContactListAgent {
                        key: format!("agent:{id}"),
                        identity: agent.actor_id.signing_principal_id().to_string(),
                        label: agent
                            .display_name
                            .clone()
                            .or_else(|| agent.agent_slug.clone())
                            .unwrap_or_else(|| short_protocol_id(&id)),
                        own: false,
                        target: crate::app::direct_open::DirectConversationTarget::ContactAgent {
                            agent_id: id,
                            controller: serde_json::to_string(&agent.controller_account_id)
                                .unwrap_or_default(),
                        },
                    });
                }
            }
            if rows.is_empty() && agents.is_empty() {
                if !advanced && detail_side {
                    return stack(
                        "contacts-first-use-detail",
                        vec![
                            crate::components::empty_state::symbol("users"),
                            heading(2, "", ctx.translated(scope, "contacts.first_title")),
                            paragraph("muted", ctx.translated(scope, "contacts.first_hint")),
                            action(
                                scope,
                                ctx.clone(),
                                "contacts-detail-add-button",
                                "contacts.empty_add",
                                "primary",
                                true,
                                move || modal.revise(|value| *value = true),
                            ),
                        ],
                    );
                }
                let empty_state = stack(
                    "members-empty contacts-empty-state",
                    vec![
                        crate::components::empty_state::symbol("users"),
                        paragraph(
                            "members-empty-title",
                            ctx.translated(scope, "contacts.empty_title"),
                        ),
                        if !advanced {
                            action(
                                scope,
                                ctx.clone(),
                                "contacts-empty-add-button",
                                "contacts.empty_add",
                                "primary",
                                true,
                                move || modal.revise(|v| *v = true),
                            )
                        } else {
                            paragraph(
                                "muted members-empty-hint",
                                ctx.translated(scope, "contacts.settings.empty"),
                            )
                        },
                    ],
                );
                return contact_status(scope, &ctx, !advanced && detail_side, empty_state);
            }
            if advanced {
                return stack(
                    "settings-list",
                    rows.into_iter()
                        .map(|row| {
                            contact_row(
                                scope,
                                ctx.clone(),
                                row,
                                true,
                                Rc::new(move |_| reload.revise(|v| *v += 1)),
                            )
                        })
                        .collect(),
                );
            }
            let current = selected.get_untracked();
            if !rows
                .iter()
                .any(|row| row.peer.contact_actor_id().to_string() == current)
                && !agents.iter().any(|agent| agent.key == current)
            {
                selected.revise(|id| {
                    *id = rows
                        .first()
                        .map(|row| row.peer.contact_actor_id().to_string())
                        .unwrap_or_else(|| agents[0].key.clone())
                });
            }
            let list_agents = agents.clone();
            let outgoing: Vec<_> = rows
                .iter()
                .filter(|r| r.state == arkret_sdk::ContactState::PendingOutgoing)
                .cloned()
                .collect();
            let list_rows: Vec<_> = rows
                .iter()
                .filter(|r| {
                    !matches!(
                        r.state,
                        arkret_sdk::ContactState::PendingIncoming
                            | arkret_sdk::ContactState::PendingOutgoing
                    )
                })
                .cloned()
                .collect();
            let pending: Vec<_> = rows
                .iter()
                .filter(|r| r.state == arkret_sdk::ContactState::PendingIncoming)
                .cloned()
                .collect();
            let regular_empty = list_rows.is_empty() && list_agents.is_empty();
            let list_rows_empty = regular_empty && outgoing.is_empty();
            let list_context = ctx.clone();
            let filter = query;
            let list = reactive(
                scope.bond({
                    let ctx = ctx.clone();
                    move || {
                        (
                            selected.get(),
                            query.get(),
                            ctx.state_revision.get(),
                            ctx.locale.get(),
                        )
                    }
                }),
                move |scope, (current, query, ..)| {
                    let ordinary = contact_list_rows(
                        scope,
                        list_context.clone(),
                        &list_rows,
                        &list_agents,
                        &current,
                        &query,
                        selected,
                    );
                    let requests = contact_list_rows(
                        scope,
                        list_context.clone(),
                        &outgoing,
                        &[],
                        &current,
                        &query,
                        selected,
                    );
                    if requests.is_empty() && ordinary.is_empty() {
                        return filtered_contacts(scope, list_context.clone(), filter);
                    }
                    if requests.is_empty() {
                        return stack("contact-list-items", ordinary);
                    }
                    let mut groups = vec![
                        heading(
                            3,
                            "notice-heading",
                            list_context.translated(scope, "contacts.state.pending_outgoing"),
                        ),
                        stack("contact-list-items", requests),
                    ];
                    if !ordinary.is_empty() {
                        groups.push(stack("contact-list-items", ordinary));
                    }
                    stack("contact-list-groups", groups)
                },
            );
            if !detail_side {
                if pending.is_empty() {
                    return list;
                }
                let section_context = ctx.clone();
                let requests = crate::presentation::widgets::reactive_distinct(
                    all_requests,
                    move |scope, expanded| {
                        let mut cards = vec![heading(
                            3,
                            "notice-heading",
                            section_context.translated(scope, "attention.requests"),
                        )];
                        for row in pending
                            .iter()
                            .take(if expanded { pending.len() } else { 3 })
                        {
                            cards.push(contact_row(
                                scope,
                                section_context.clone(),
                                row.clone(),
                                false,
                                Rc::new(move |_| reload.revise(|v| *v += 1)),
                            ));
                        }
                        if !expanded && pending.len() > 3 {
                            cards.push(action(
                                scope,
                                section_context.clone(),
                                "more-contact-requests",
                                "attention.show_all",
                                "secondary",
                                true,
                                move || all_requests.revise(|v| *v = true),
                            ));
                        }
                        stack("navigation-notices contact-requests", cards)
                    },
                );
                return stack(
                    "contacts-list-groups",
                    vec![requests, if list_rows_empty { empty() } else { list }],
                );
            }
            let detail_context = ctx.clone();
            crate::presentation::widgets::reactive_distinct(selected, move |scope, id| {
                match rows
                    .iter()
                    .find(|row| row.peer.contact_actor_id().to_string() == id)
                {
                    Some(row) if row.state == arkret_sdk::ContactState::PendingIncoming => empty(),
                    Some(row) => contact_row(
                        scope,
                        detail_context.clone(),
                        row.clone(),
                        false,
                        Rc::new(move |_| reload.revise(|v| *v += 1)),
                    ),
                    None => {
                        let Some(agent) = agents.iter().find(|agent| agent.key == id) else {
                            return empty();
                        };
                        let opening = scope.cage(None::<String>);
                        let ctx = detail_context.clone();
                        let target = agent.target.clone();
                        let key = agent.key.clone();
                        stack(
                            "event contact-row contact-agent-detail",
                            vec![
                                line(
                                    "event-head",
                                    vec![
                                        heading(2, "", agent.label.clone()),
                                        plain(ctx.translated(
                                            scope,
                                            if agent.own {
                                                "contacts.my_agent"
                                            } else {
                                                "app.sidebar.agent_badge"
                                            },
                                        )),
                                    ],
                                ),
                                paragraph("muted", agent.identity.clone()),
                                line(
                                    "actions contact-agent-actions",
                                    vec![action(
                                        scope,
                                        ctx.clone(),
                                        "contact-agent-message",
                                        "contacts.action.message",
                                        "primary",
                                        scope.bond(move || opening.get().is_none()),
                                        move || {
                                            opening.revise(|value| *value = Some(key.clone()));
                                            crate::app::direct_open::open_direct_conversation(
                                                ctx.clone(),
                                                ctx.base_url.get(),
                                                ctx.token.get(),
                                                ctx.state_store.clone(),
                                                opening,
                                                target.clone(),
                                            );
                                        },
                                    )],
                                ),
                            ],
                        )
                    }
                }
            })
        })
    };
    let body = if advanced {
        live_contact_view(
            combined_load,
            context.contact_rows,
            move |scope, result, rows| render(scope, result, rows, true),
        )
    } else {
        let list_render = render.clone();
        layout(
            scope,
            live_contact_view(
                combined_load,
                context.contact_rows,
                move |scope, result, rows| list_render(scope, result, rows, false),
            ),
            live_contact_view(
                combined_load,
                context.contact_rows,
                move |scope, result, rows| render(scope, result, rows, true),
            ),
        )
    };

    let ctx = context.clone();
    let popup = reactive(modal, move |scope, open| {
        if !open {
            return empty();
        }
        let ctx = ctx.clone();
        confirmation(
            scope,
            ctx.clone(),
            "add-contact-modal",
            ctx.translated(scope, "contacts.new.title"),
            contact_new_panel(
                scope,
                ctx,
                Some(Rc::new(move |_| {
                    modal.revise(|v| *v = false);
                    reload.revise(|v| *v += 1);
                })),
            ),
            move || modal.revise(|v| *v = false),
        )
    });
    stack(
        if advanced {
            "settings contacts-panel"
        } else {
            "contacts-page contacts-panel"
        },
        vec![body, popup],
    )
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod feedback_tests {
    use super::*;
    use crate::transport::auth::ApiCallError;

    #[test]
    fn contact_reader_survives_grant_rotation_and_restarts_for_a_new_session() {
        let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
        context.token.revise(|token| *token = "first".into());
        let stamp = ContactSessionStamp::observe(app.scope(), context.clone());
        let wakes = Rc::new(std::cell::Cell::new(0));
        let observed = wakes.clone();
        app.scope().effect(move || {
            let _ = stamp.get();
            observed.set(observed.get() + 1);
        });
        app.flush().unwrap();
        let initial = wakes.get();
        context.token.revise(|token| *token = "rotated".into());
        app.flush().unwrap();
        assert_eq!(wakes.get(), initial);
        context.session_generation.revise(|value| *value += 1);
        app.flush().unwrap();
        assert_eq!(wakes.get(), initial + 1);
    }

    #[test]
    fn open_contact_detail_observes_acceptance_and_keeps_equal_refresh_mounted() {
        let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
        let contact = ContactView {
            peer: arkret_sdk::contact_operations::ContactPeer::Human {
                account_id: crate::test_support::authority("did:web:bob.example"),
            },
            state: arkret_sdk::ContactState::PendingIncoming,
            request_event_ref: Some(arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [8; 32],
            )),
            request_message: Some("  欢迎👋  ".to_owned()),
            response_event_ref: None,
            tombstone_event_ref: None,
            next_prepare_input: None,
            granted_to_peer_scopes: vec![],
            granted_by_peer_scopes: vec![],
            bidirectional_scopes: vec![],
            effective_scopes: None,
            direct_conversation: None,
            contact_agent_projections: vec![],
            peer_endpoint: None,
        };
        let scope = app.scope();
        let contacts = scope.cage(vec![contact.clone()]);
        let load = scope.cage(Some(Ok(Vec::new())));
        app.mount(live_contact_view(
            load,
            contacts,
            move |scope, _, mut rows| {
                contact_row(
                    scope,
                    context.clone(),
                    rows.remove(0),
                    false,
                    Rc::new(|_| {}),
                )
            },
        ))
        .unwrap();
        let class_node = |name: &str| {
            let tree = app.tree();
            let mut nodes = tree.roots().to_vec();
            while let Some(id) = nodes.pop() {
                let node = tree.node(id).unwrap();
                if node
                    .descriptor
                    .view()
                    .classes
                    .iter()
                    .any(|class| class == name)
                {
                    return Some(id);
                }
                nodes.extend(node.children.iter().copied());
            }
            None
        };
        app.flush().unwrap();
        assert!(class_node("contact-message").is_none());
        assert!(class_node("contact-request-message").is_some());
        let accepted = ContactView {
            state: arkret_sdk::ContactState::Accepted,
            ..contact
        };
        contacts.revise(|rows| *rows = vec![accepted.clone()]);
        app.flush().unwrap();
        let first = class_node("contact-message")
            .expect("the open Contact detail exposes Message on acceptance");
        contacts.revise(|rows| *rows = vec![accepted]);
        app.flush().unwrap();
        assert_eq!(
            class_node("contact-message"),
            Some(first),
            "an identical inbox read preserves the mounted controls"
        );
    }

    #[test]
    fn actual_contact_list_selects_an_agent_without_opening_a_conversation() {
        let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
        let selected = app.scope().cage(String::new());
        let agent = ContactListAgent {
            key: "agent:one".into(),
            label: "Test Agent".into(),
            identity: "one".into(),
            own: true,
            target: crate::app::direct_open::DirectConversationTarget::OwnedAgent {
                agent_id: "one".into(),
                controller_principal_id: "controller".into(),
            },
        };
        app.mount(stack(
            "contact-list-items",
            contact_list_rows(
                app.scope(),
                context.clone(),
                &[],
                &[agent],
                "",
                "",
                selected,
            ),
        ))
        .unwrap();
        app.flush().unwrap();
        let tree = app.tree();
        let root = tree.roots()[0];
        let button = tree.node(root).unwrap().children[0];
        drop(tree);
        app.dispatch(button, glory::render::Event::Activate)
            .unwrap();
        app.flush().unwrap();
        assert_eq!(selected.get_untracked(), "agent:one");
        assert_eq!(
            context.route.get_untracked().settings_section(),
            Some("theme")
        );
    }

    #[test]
    fn contact_petname_hydrates_late_and_preserves_unsaved_edits() {
        let app = glory::App::memory();
        let scope = app.scope();
        let saved = scope.cage(String::new());
        let draft = contact_petname_draft(scope, scope.bond(move || saved.get()));
        app.flush().unwrap();
        assert!(draft.get_untracked().is_empty());
        saved.revise(|value| *value = "Bee".into());
        app.flush().unwrap();
        assert_eq!(draft.get_untracked(), "Bee");

        draft.revise(|value| *value = "unsaved local edit".into());
        saved.revise(|value| *value = "new saved petname".into());
        app.flush().unwrap();
        assert_eq!(draft.get_untracked(), "unsaved local edit");

        draft.revise(String::clear);
        saved.revise(|value| *value = "another saved petname".into());
        app.flush().unwrap();
        assert!(draft.get_untracked().is_empty());

        draft.revise(|value| *value = "another saved petname".into());
        saved.revise(String::clear);
        app.flush().unwrap();
        assert!(draft.get_untracked().is_empty());
    }

    #[test]
    fn retained_contact_feedback_rerenders_with_locale_and_keeps_opaque_values() {
        let problem: arkret_sdk::Problem = serde_json::from_value(serde_json::json!({
            "type": "https://arkret.org/problems/internal_error", "title": "Internal error",
            "status": 500, "detail": "private server detail / 原文", "code": "internal_error"
        }))
        .unwrap();
        let feedback = [
            ContactFeedback::new("contacts.action.accepting"),
            ContactFeedback::new("contacts.petname.saved"),
            ContactFeedback::new("contacts.petname.invalid")
                .with_literal("error", "{error} / contacts.title / 原文"),
            ContactFeedback::new("contacts.dm.locally_blocked")
                .with_literal("blockers", "{blockers}, local_block, consent_withdrawn"),
            ContactFeedback::new("contacts.action_failed").with_api_error(ApiCallError::Failed(
                crate::api_error::TransportClientError {
                    status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                    error: problem,
                }
                .into(),
            )),
            ContactFeedback::new("contacts.action_failed").with_api_error(
                ApiCallError::Unavailable(anyhow::anyhow!("private unavailable diagnostic")),
            ),
            ContactFeedback::new("contacts.action_failed").with_api_error(
                ApiCallError::AuthExpired(anyhow::anyhow!("private session diagnostic")),
            ),
            ContactFeedback::new("contacts.new.send_failed").with_api_error(ApiCallError::Failed(
                anyhow::anyhow!("{}", "local validation {error} / contacts.title / 原文"),
            )),
        ];
        let english = [
            "Accepting…",
            "Petname saved",
            "Invalid petname: {error} / contacts.title / 原文",
            "This direct chat is blocked on this device: {blockers}, local_block, consent_withdrawn",
            "Action failed: Something went wrong while talking to the server. Try again.",
            "Action failed: The server is unavailable right now. Check the server address, or wait a moment and try again.",
            "Action failed: Your session has expired. Sign in again to continue.",
            "Failed to send: local validation {error} / contacts.title / 原文",
        ];
        let chinese = [
            "正在接受…",
            "备注名已保存",
            "备注名无效：{error} / contacts.title / 原文",
            "此私聊在本机被阻止：{blockers}, local_block, consent_withdrawn",
            "操作失败:与服务器通信时出现问题。请重试。",
            "操作失败:服务器当前不可用。请检查服务器地址,或稍等片刻后重试。",
            "操作失败:登录已过期。请重新登录以继续。",
            "发送失败:local validation {error} / contacts.title / 原文",
        ];
        let expected = |values: &[&str]| {
            let mut values = values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>();
            values.sort();
            values
        };
        for (locale, copy) in [
            (crate::i18n::UiLocale::En, &english),
            (crate::i18n::UiLocale::Zh, &chinese),
            (crate::i18n::UiLocale::En, &english),
        ] {
            crate::i18n::with_test_locale(locale, || {
                let mut actual = feedback
                    .iter()
                    .map(ContactFeedback::render)
                    .collect::<Vec<_>>();
                actual.sort();
                assert_eq!(actual, expected(copy));
                assert!(actual.iter().all(|value| !value.contains("private")));
            });
        }
    }
}
