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

#[derive(Clone)]
struct ContactRowState {
    context: Rc<InksonContext>,
    contact: ContactView,
    selected: Option<Cage<String>>,
    busy: Cage<bool>,
    status: Cage<ContactFeedback>,
    confirm: Cage<bool>,
    petname: Cage<String>,
    confirmed_name: Option<String>,
    accept_confirmation: Option<ContactAcceptConfirmation>,
    on_changed: Rc<dyn Fn(())>,
}
// The accepted Contact projection may acquire Direct coordinates while its
// signed founding submission is in flight. That refresh replaces the detail
// row, but the page still owns the selected peer and the navigation intent.
struct ContactOpenFence {
    session: ContactSessionStamp,
    route: Route,
    selected: Option<Cage<String>>,
    peer: String,
    request: Option<arkret_sdk::EventId>,
    response: Option<arkret_sdk::EventId>,
    busy: Cage<bool>,
}

impl ContactOpenFence {
    fn current(&self, context: &Rc<InksonContext>) -> bool {
        if !self.session.is_current(context) || context.route.get_untracked() != self.route {
            return false;
        }
        let Some(selected) = self.selected else {
            return self.busy.is_alive();
        };
        selected.is_alive()
            && selected.get_untracked() == self.peer
            && context.contact_rows.get_untracked().iter().any(|contact| {
                contact.state == arkret_sdk::ContactState::Accepted
                    && contact.peer.contact_actor_id().to_string() == self.peer
                    && contact.request_event_ref == self.request
                    && contact.response_event_ref == self.response
            })
    }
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
                let navigation = ContactOpenFence {
                    session: ContactSessionStamp::capture(&context),
                    route: context.route.get_untracked(),
                    selected: self.selected,
                    peer: peer.clone(),
                    request: contact.request_event_ref.clone(),
                    response: contact.response_event_ref.clone(),
                    busy,
                };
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
                                                            if navigation.current(&context) { context.navigate(Route::DirectConversation {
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
                                                                    if navigation.current(&context) { context.navigate(Route::DirectConversation { realm_id:accepted.realm_id.to_string(), strand_id:accepted.main_strand_id.to_string() });};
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

#[derive(Clone)]
struct ContactListAgent {
    key: String,
    label: String,
    identity: String,
    own: bool,
    target: crate::app::direct_open::DirectConversationTarget,
}

type ContactPanelLoad = Option<Result<Vec<arkret_sdk::AgentProjection>, String>>;

// Keep the list action reachable when the detail pane is the only visible pane.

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
    let agents = crate::presentation::widgets::resource(scope, move || {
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
                Ok(garth::agent_runtime::owned_agents(&http).await?)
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
                for agent in &contact.contact_agents {
                    let id = agent.actor_id.to_string();
                    agents.push(ContactListAgent {
                        key: format!("agent:{id}"),
                        identity: crate::models::actor_presentation_id(&agent.actor_id),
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
                                None,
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
                                None,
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
                        Some(selected),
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
mod feedback_tests;

mod rows;
pub(crate) use rows::page_with_header;
use rows::{contact_list_rows, contact_status, filtered_contacts, live_contact_view};
pub use rows::{contacts_panel, page};

mod editor;
pub use editor::contact_new_panel;
#[cfg(all(test, not(target_arch = "wasm32")))]
use editor::contact_petname_draft;
use editor::{contact_list_text, contact_row};

mod actions;
pub(crate) use actions::run_contact_action;
use actions::{save_contact_remark, scope_label};
