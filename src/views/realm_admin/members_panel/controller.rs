//! Network commands for the Realm members panel.
//!
//! The panel's writes (invite, cancel, revoke, kick, ban, leave, agent add,
//! agent remove and agent behavior) all follow the same shape: build a request from plain data,
//! submit it, then fold the outcome back into local state and one status
//! line. Keeping them here means the component only decides *when* a command
//! runs, never how it is issued or how its failure is reported.

use super::*;
use crate::presentation::revise_if_mounted;
use crate::runtime_helpers::boxed_future;

/// Local projection only. The private introduction and route never enter it.
#[derive(serde::Serialize)]
struct PendingInviteReceipt<'a> {
    kind: arkret_sdk::EventKind,
    invite_id: arkret_sdk::InviteId,
    invitee_account_id: &'a arkret_sdk::AccountId,
    invitee_label: &'a str,
    state: &'static str,
    event_id: &'a arkret_sdk::EventId,
}

fn invite_delivery_summary(outcome: &arkret_sdk::InviteDeliveryResponseBody) -> &'static str {
    use arkret_sdk::{DisclosedInviteDeliveryOutcome, InviteDeliveryOutcomeStatus};
    if outcome.status == InviteDeliveryOutcomeStatus::Deferred {
        return "private delivery is deferred; retry later";
    }
    match outcome.disclosed_outcome {
        Some(DisclosedInviteDeliveryOutcome::Blocked) => {
            "recipient reports private delivery blocked"
        }
        Some(DisclosedInviteDeliveryOutcome::Delivered) => {
            "recipient reports private delivery delivered"
        }
        None if outcome.status == InviteDeliveryOutcomeStatus::Duplicate => {
            "private delivery was already accepted"
        }
        None => "private delivery was accepted",
    }
}

pub(super) fn local_realm_member_capabilities(
    store: &crate::state::LocalStateStore,
    actor: &arkret_sdk::ActorId,
    target: &arkret_sdk::WireResourceSelector,
) -> RealmMemberPermissionChecks {
    let preview = |action| {
        store
            .local_authorization_preview(actor, action, target)
            .map(|_| true)
            .ok_or_else(|| anyhow::anyhow!("local authorization is unknown"))
    };
    let [invite, cancel_invite, revoke_invite, remove] = MEMBER_PERMISSION_ACTIONS;
    RealmMemberPermissionChecks {
        invite: preview(invite),
        cancel_invite: preview(cancel_invite),
        revoke_invite: preview(revoke_invite),
        remove: preview(remove),
    }
}

pub(super) async fn fetch_owned_agent_rows(
    http: &arkret_sdk::http_client::Client,
    realm: &str,
    controller: &arkret_sdk::AccountId,
    session: u64,
) -> anyhow::Result<Vec<MemberAgentRow>> {
    let list = garth::agent_runtime::owned_agents(http).await?;
    let mut rows = Vec::<MemberAgentRow>::new();
    for value in list {
        let Some(mut row) = member_agent_row_from_value(value, controller.principal_id.as_str())
        else {
            continue;
        };
        // Runtime authorization and Realm membership are independent.
        if row.status == "deactivated" {
            continue;
        }
        match crate::identity::agent_participation::view(http, &row.agent_id, session).await {
            Some(outcome) => {
                let (policy, selection, replace_input) =
                    mention_state_from_view(controller, &outcome, realm);
                row.mention_policy = policy;
                row.selection = selection;
                row.replace_input = replace_input;
            }
            None => {
                row.mention_policy = AgentMentionPolicy::Unknown;
            }
        }
        rows.push(row);
    }
    rows.sort_by(|left, right| {
        left.display_name
            .cmp(&right.display_name)
            .then_with(|| left.agent_id.cmp(&right.agent_id))
    });
    Ok(rows)
}

pub(super) fn spawn_set_agent_interaction(
    presentation: Rc<InksonContext>,
    base: String,
    api_token: String,
    realm: String,
    agent_id: String,
    mode: arkret_sdk::AgentInteractionMode,
    status_msg: Cage<String>,
    pending: Cage<BTreeSet<String>>,
) {
    if pending.get_untracked().contains(&agent_id) {
        return;
    }
    revise_if_mounted(pending, |agents| {
        agents.insert(agent_id.clone());
    });
    let account = presentation.active_account.get().map(|a| a.authority);
    revise_if_mounted(status_msg, |value| {
        *value = "Updating Agent interaction mode…".into();
    });
    presentation.clone().spawn_session_write(async move {
        let result = crate::transport::auth::with_authed_sdk_client(&base, api_token, |http| {
            let agent_id = agent_id.clone();
            async move {
                let controller =
                    account.ok_or_else(|| anyhow::anyhow!("account session is unavailable"))?;
                let agent = arkret_sdk::AccountId::new(
                    arkret_sdk::DidCoreId::new(agent_id)?,
                    controller.station_id.clone(),
                );
                crate::transport::agent_interaction::write(
                    &http,
                    arkret_sdk::RealmId::new(realm)?,
                    agent,
                    controller,
                    mode,
                )
                .await
            }
        })
        .await;
        match result {
            Ok(response) => revise_if_mounted(status_msg, |value| {
                *value = format!("Agent group interaction is {:?}", response.interaction_mode);
            }),
            Err(error) => revise_if_mounted(status_msg, |value| {
                *value = format!("Agent interaction update failed: {}", error.display());
            }),
        }
        revise_if_mounted(pending, |agents| {
            agents.remove(&agent_id);
        });
    });
}

pub(super) fn spawn_set_agent_realm_behavior(
    presentation: Rc<InksonContext>,
    base: String,
    api_token: String,
    realm: String,
    agent_id: String,
    selection: ParticipationBits,
    replace_input: garth::agent_participation::ReplaceInput,
    owned_agents: Cage<Vec<MemberAgentRow>>,
    status_msg: Cage<String>,
    pending: Cage<BTreeSet<String>>,
) {
    let realm_id = match arkret_sdk::RealmId::new(realm.clone()) {
        Ok(realm_id) => realm_id,
        Err(err) => {
            revise_if_mounted(status_msg, |value| {
                *value = format!("invalid realm id: {err:?}");
            });
            return;
        }
    };
    // These controls replace the whole CAS selection. Admit only one local
    // write per Agent until its authoritative outcome has updated every bit.
    if pending.get_untracked().contains(&agent_id) {
        return;
    }
    revise_if_mounted(pending, |agents| {
        agents.insert(agent_id.clone());
    });
    revise_if_mounted(status_msg, |value| {
        *value = "Updating Agent behavior…".to_owned();
    });
    let generation = presentation.session_generation.get_untracked();
    let session = crate::identity::device_directory::session_cache_epoch();
    let account = presentation.active_account.get_untracked();
    presentation.clone().spawn_session_write(async move {
        let current = || {
            presentation.session_matches(generation, &account)
                && crate::identity::device_directory::session_cache_epoch() == session
        };
        if !current() {
            return;
        }
        let scope = ParticipationScope::Realm { realm_id };
        let result =
            crate::transport::auth::with_event_submitter(&base, api_token.clone(), |submitter| {
                let scope = scope.clone();
                let agent_id = agent_id.clone();
                let controller = account.as_ref().map(|active| &active.authority);
                async move {
                    crate::transport::account::set_agent_participation(
                        &submitter,
                        &agent_id,
                        scope,
                        garth::agent_participation::Change::Replace {
                            selection,
                            replace_input,
                        },
                        || {
                            anyhow::ensure!(
                                current() && controller == Some(submitter.authority()?),
                                "Participation session changed"
                            );
                            Ok(())
                        },
                    )
                    .await
                }
            })
            .await;
        if !current() {
            return;
        }
        use garth::agent_participation::Outcome;
        let invalidate = matches!(
            &result,
            Ok(Outcome::Accepted(None) | Outcome::Conflict(None))
        );
        let (view, message) = match result {
            Ok(Outcome::Unchanged) => (None, "Realm behavior unchanged.".to_owned()),
            Ok(Outcome::Accepted(None)) => (
                None,
                "Realm behavior accepted. Refresh to see current settings.".to_owned(),
            ),
            Ok(Outcome::Accepted(Some(outcome))) => {
                let message = format!(
                    "Realm behavior updated for {}",
                    short_protocol_id(&outcome.agent_id)
                );
                (Some(std::sync::Arc::new(outcome)), message)
            }
            Ok(Outcome::Conflict(refreshed)) => (
                refreshed.map(std::sync::Arc::new),
                "Realm behavior changed elsewhere. Review current settings before retrying."
                    .to_owned(),
            ),
            Err(error) => (
                None,
                format!("Realm behavior update failed: {}", error.display()),
            ),
        };
        if !current() {
            return;
        }
        if let (Some(view), Some(active)) = (view, account.as_ref()) {
            let (policy, bits, version) = mention_state_from_view(&active.authority, &view, &realm);
            revise_if_mounted(owned_agents, |rows| {
                if let Some(row) = rows
                    .iter_mut()
                    .find(|row| row.agent_id == view.agent_id.as_str())
                {
                    row.mention_policy = policy;
                    row.selection = bits;
                    row.replace_input = version;
                }
            });
        } else if invalidate {
            revise_if_mounted(owned_agents, |rows| {
                if let Some(row) = rows.iter_mut().find(|row| row.agent_id == agent_id) {
                    row.replace_input = None;
                    row.mention_policy = AgentMentionPolicy::Unknown;
                }
            });
        }
        presentation
            .participation_revision
            .revise(|revision| *revision = revision.wrapping_add(1));
        revise_if_mounted(status_msg, |value| *value = message);
        revise_if_mounted(pending, |agents| {
            agents.remove(&agent_id);
        });
    });
}

/// Recover from `invite_live_target_occupied` (`governance-objects.md` §5.3).
///
/// The Realm already holds a live directed invite for this account and the
/// submitted create was refused with zero writes. The client **MUST NOT**
/// re-sign the same create under a fresh `event_id`: the slot subject is
/// derived from the invitee account, so a new Event collides with the same
/// cell. It acts on the occupant instead, using the stable identity the
/// rejection echoed.
///
/// A pending occupant retains the accepted governance decision through
/// private delivery failures. Dispatch loads its exact create Event and uses
/// the original InviteId as the stable retry key.
pub(super) async fn recover_from_occupied_live_target(
    api: &crate::transport::TransportClient,
    invitee: &crate::transport::InviteeResolution,
    invitee_label: &str,
    occupied: &arkret_sdk::InviteLiveTargetOccupiedProblemExtensions,
) -> String {
    let invite_id = occupied.invite_id().as_str().to_owned();
    let create_event_id = occupied.create_event_id().as_str().to_owned();
    match api
        .dispatch_accepted_invite(&create_event_id, invitee)
        .await
    {
        Ok(outcome) => format!(
            "{invitee_label} already has a live invite ({}); {}.",
            short_protocol_id(&invite_id),
            invite_delivery_summary(&outcome)
        ),
        Err(error) => format!(
            "invite failed: {invitee_label} already has a live invite ({}) and re-delivery failed: {error}",
            short_protocol_id(&invite_id)
        ),
    }
}

/// Server, Realm and actor every members-panel write is addressed to.
///
/// The three travelled together through every `onclick` as three separate
/// clones; naming the tuple once removes that ceremony from the view and makes
/// it impossible to submit a command against a Realm the panel is not showing.
#[derive(Clone)]
pub(super) struct RealmWriteContext {
    pub(super) base_url: String,
    pub(super) realm_id: String,
    pub(super) actor_id: String,
}

/// A membership write the panel can ask for.
///
/// Each variant carries only its own payload: the destination lives in
/// [`RealmWriteContext`] and every signal the outcome lands in lives in
/// [`RealmMembersController`]. The view therefore decides *when* a write runs
/// and never how it is issued, how local state absorbs it, or how it is
/// reported.
#[derive(Clone)]
pub(super) enum RealmMembersCommand {
    /// The signed-in account leaves the Realm.
    LeaveRealm,
    /// Admin removal: a `join` -> `leave` member state transition.
    KickMember {
        target_id: String,
        target_label: String,
    },
    /// Admin ban, which also blocks re-entry.
    BanMember {
        target_id: String,
        target_label: String,
    },
    /// Controller adds one of its own agents; agents join directly and are
    /// never invited.
    AddOwnedAgent {
        target_id: String,
        target_label: String,
    },
    /// Controller takes one of its own agents back out of the Realm.
    RemoveOwnedAgent {
        target_id: String,
        target_label: String,
    },
    /// Cancel (direct invitee known) or revoke (token / 3PID) a pending invite.
    TerminatePendingInvite {
        invite_id: String,
        member_id: String,
        member_label: String,
        /// `Some` for a direct invite: the complete account the Invite stores,
        /// which names the live-target slot the cancel releases.
        direct_invitee: Option<arkret_sdk::AccountId>,
    },
    /// Invite already-accepted contacts through the directional Contact invite
    /// scope, one request per contact.
    InviteContacts { targets: Vec<arkret_sdk::AccountId> },
    /// Invite by typed handle / id, which must be resolved to an invitee
    /// first.
    InviteResolvedTarget {
        target: String,
        wait_for: Option<String>,
    },
}

/// Signals every members-panel write folds its outcome back into.
#[derive(Clone)]
pub(super) struct RealmMembersController {
    pub(super) context: Rc<InksonContext>,
    pub(super) status_msg: Cage<String>,
    pub(super) permission_status: Cage<String>,
    pub(super) sync_cursor: Cage<String>,
    pub(super) frontier_state: Cage<String>,
    pub(super) members: Cage<Vec<MemberProfile>>,
    pub(super) invite_target: Cage<String>,
    pub(super) invite_modal_open: Cage<bool>,
    pub(super) agent_add_modal_open: Cage<bool>,
    pub(super) agent_add_state: Cage<AgentAddState>,
    pub(super) selected_contacts: Cage<BTreeSet<String>>,
    pub(super) owned_agents: Cage<Vec<MemberAgentRow>>,
    pub(super) permissions: Cage<RealmMemberCapabilities>,
    /// The caller's accepted contacts, loaded the first time the invite modal
    /// opens and not again.
    pub(super) invite_contacts: Cage<Vec<crate::models::ContactView>>,
    pub(super) invite_contacts_loaded: Cage<bool>,
    pub(super) invite_contacts_status: Cage<String>,
    pub(super) state_store: SharedStateStore,
}

impl RealmMembersController {
    /// Read the session credential and run `command` off the event handler.
    ///
    /// The token is sampled here rather than inside the task: an event handler
    /// is the last point at which the value is the one the user acted on.
    pub(super) fn dispatch(self, context: RealmWriteContext, command: RealmMembersCommand) {
        if let RealmMembersCommand::AddOwnedAgent { target_id, .. } = &command {
            let mut draft = self.agent_add_state.get_untracked();
            if !draft.begin(target_id.clone()) {
                return;
            }
            revise_if_mounted(self.agent_add_state, |value| {
                *value = draft;
            });
        }
        let root = self.context.clone();
        let api_token = root.token.get_untracked();
        root.spawn_session_write(self.command_task(context, api_token, command));
    }

    // Construct only the selected future. A shared async match reserves stack for
    // every command while deeply nested Realm evidence is decoded on WASM.
    fn command_task(
        self,
        context: RealmWriteContext,
        api_token: String,
        command: RealmMembersCommand,
    ) -> futures_util::future::LocalBoxFuture<'static, ()> {
        match command {
            RealmMembersCommand::LeaveRealm => {
                boxed_future(|| self.leave_realm(context, api_token))
            }
            RealmMembersCommand::KickMember {
                target_id,
                target_label,
            } => boxed_future(|| {
                self.transition_member_out(context, api_token, target_id, target_label, false)
            }),
            RealmMembersCommand::BanMember {
                target_id,
                target_label,
            } => boxed_future(|| {
                self.transition_member_out(context, api_token, target_id, target_label, true)
            }),
            RealmMembersCommand::AddOwnedAgent {
                target_id,
                target_label,
            } => boxed_future(|| self.add_owned_agent(context, api_token, target_id, target_label)),
            RealmMembersCommand::RemoveOwnedAgent {
                target_id,
                target_label,
            } => boxed_future(|| {
                self.remove_owned_agent(context, api_token, target_id, target_label)
            }),
            RealmMembersCommand::TerminatePendingInvite {
                invite_id,
                member_id,
                member_label,
                direct_invitee,
            } => boxed_future(|| {
                self.terminate_pending_invite(
                    context,
                    api_token,
                    invite_id,
                    member_id,
                    member_label,
                    direct_invitee,
                )
            }),
            RealmMembersCommand::InviteContacts { targets } => {
                boxed_future(|| self.invite_contacts(context, api_token, targets))
            }
            RealmMembersCommand::InviteResolvedTarget { target, wait_for } => {
                boxed_future(|| self.invite_resolved_target(context, api_token, target, wait_for))
            }
        }
    }

    /// Record that a membership change moved the Realm's frontier and the MLS
    /// group still owes the matching commit. Returns the suffix the status
    /// line carries when it did.
    fn note_pending_mls_binding(
        &self,
        realm_id: &str,
        submission_key: String,
        event_id: Option<String>,
        move_kind: &str,
        reason: &str,
    ) -> &'static str {
        let mls_encrypted = self
            .state_store
            .read(|store| store.realm_projection_is_mls_encrypted(realm_id));
        if !mls_encrypted {
            return "";
        }
        self.state_store.write(|store| {
            store.record_move_submission_with_event_id(
                submission_key,
                event_id,
                realm_id.to_owned(),
                move_kind,
                MoveSubmissionState::PendingMlsBinding,
                Some(reason.to_owned()),
                None,
            )
        });
        "; epoch_update_required"
    }

    fn note_pending_removal(
        &self,
        realm: &str,
        target: &str,
        membership: arkret_wire::MembershipState,
        outcome: &crate::models::EventSubmissionProgress,
        watch: Option<std::sync::Arc<crate::state::RemovalObservation>>,
    ) -> &'static str {
        self.state_store.write(|store| {
            if !store.realm_projection_is_mls_encrypted(realm) {
                return "";
            }
            store.record_pending_member_removal(realm, target, membership, outcome, watch);
            "; epoch_update_required"
        })
    }

    async fn leave_realm(self, context: RealmWriteContext, api_token: String) {
        let RealmWriteContext {
            base_url,
            realm_id,
            actor_id,
        } = context;
        let request_realm = realm_id.clone();
        match crate::transport::auth::with_event_submitter(&base_url, api_token, |sub| async move {
            crate::transport::realm_write::leave_realm(&sub, &request_realm, &actor_id).await
        })
        .await
        {
            Ok(_) => {
                self.state_store
                    .write(|store| store.forget_realm_tree_projection(&realm_id));
                self.sync_cursor.revise(|value| {
                    *value = String::new();
                });
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!("left {realm_id}; local cache cleared");
                });
            }
            Err(err) => revise_if_mounted(self.status_msg, |value| {
                *value = format!("leave failed: {}", err.display());
            }),
        }
    }

    /// Kick and ban differ only in the request they issue and the word they
    /// report; both take the same member out of the roster and leave the same
    /// MLS Remove commit owing.
    async fn transition_member_out(
        self,
        context: RealmWriteContext,
        api_token: String,
        target_id: String,
        target_label: String,
        ban: bool,
    ) {
        let RealmWriteContext {
            base_url,
            realm_id,
            actor_id,
        } = context;
        let removal_target = target_id.clone();
        let watch = self
            .state_store
            .read(|store| store.observe_member_removal(&realm_id, &target_id));
        let request_realm = realm_id.clone();
        let outcome =
            crate::transport::auth::with_event_submitter(&base_url, api_token, |sub| async move {
                if ban {
                    crate::transport::realm_write::ban_member(
                        &sub,
                        &request_realm,
                        &actor_id,
                        &target_id,
                    )
                    .await
                } else {
                    crate::transport::realm_write::transition_member_state(
                        &sub,
                        &request_realm,
                        &actor_id,
                        &target_id,
                        Some("join"),
                        "leave",
                        "admin_kick",
                    )
                    .await
                }
            })
            .await;
        let verb = if ban { "ban" } else { "kick" };
        match outcome {
            Ok(resp) => {
                let suffix = self.note_pending_removal(
                    &realm_id,
                    &removal_target,
                    if ban {
                        arkret_wire::MembershipState::Ban
                    } else {
                        arkret_wire::MembershipState::Leave
                    },
                    &resp,
                    watch,
                );
                let past = if ban { "banned" } else { "kicked" };
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!("{past} {target_label}{suffix}");
                });
            }
            Err(err) => revise_if_mounted(self.status_msg, |value| {
                *value = format!("{verb} failed: {}", err.display());
            }),
        }
    }

    async fn add_owned_agent(
        self,
        context: RealmWriteContext,
        api_token: String,
        target_id: String,
        target_label: String,
    ) {
        let RealmWriteContext {
            base_url,
            realm_id,
            actor_id,
        } = context;
        let request_realm = realm_id.clone();
        match crate::transport::auth::with_event_submitter(&base_url, api_token, |sub| async move {
            crate::transport::realm_write::add_owned_agent_to_realm(
                &sub,
                &request_realm,
                &actor_id,
                &target_id,
            )
            .await
        })
        .await
        {
            Ok(resp) => {
                let suffix = self.note_pending_mls_binding(
                    &realm_id,
                    resp.event_id.clone(),
                    Some(resp.event_id.clone()),
                    "mls_member_add",
                    "epoch_update_required: agent membership frontier changed; MLS Add commit \
                     required",
                );
                self.sync_cursor.revise(|value| {
                    *value = String::new();
                });
                revise_if_mounted(self.agent_add_state, |value| {
                    *value = AgentAddState::Idle;
                });
                revise_if_mounted(self.agent_add_modal_open, |value| {
                    *value = false;
                });
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!("added agent {target_label} to Realm{suffix}");
                });
            }
            Err(err) => {
                tracing::warn!(
                    target: "realm_members",
                    realm_id = %realm_id,
                    error = %err.display_diagnostic(),
                    "Agent add failed",
                );
                let message = if crate::api_error::is_keypackage_unknown_error(err.inner()) {
                    "agent add failed: Agent runtime has not completed E2EE KeyPackage publication"
                        .to_owned()
                } else {
                    format!("agent add failed: {}", err.display())
                };
                revise_if_mounted(self.agent_add_state, |value| {
                    *value = AgentAddState::Failed(message.clone());
                });
                revise_if_mounted(self.status_msg, |value| {
                    *value = message;
                });
            }
        }
    }

    /// Take a controller-owned agent back out of the Realm.
    ///
    /// The mirror of `add_owned_agent`, down to clearing the sync cursor so
    /// the roster re-hydrates; it differs from an admin kick in its transition
    /// reason and in who is allowed to ask for it.
    async fn remove_owned_agent(
        self,
        context: RealmWriteContext,
        api_token: String,
        target_id: String,
        target_label: String,
    ) {
        let RealmWriteContext {
            base_url,
            realm_id,
            actor_id,
        } = context;
        let removal_target = target_id.clone();
        let watch = self
            .state_store
            .read(|store| store.observe_member_removal(&realm_id, &target_id));
        let request_realm = realm_id.clone();
        match crate::transport::auth::with_event_submitter(&base_url, api_token, |sub| async move {
            crate::transport::realm_write::transition_member_state(
                &sub,
                &request_realm,
                &actor_id,
                &target_id,
                Some("join"),
                "leave",
                "controller_remove_agent",
            )
            .await
        })
        .await
        {
            Ok(resp) => {
                let suffix = self.note_pending_removal(
                    &realm_id,
                    &removal_target,
                    arkret_wire::MembershipState::Leave,
                    &resp,
                    watch,
                );
                self.sync_cursor.revise(|value| {
                    *value = String::new();
                });
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!("removed agent {target_label} from Realm{suffix}");
                });
            }
            Err(err) => revise_if_mounted(self.status_msg, |value| {
                *value = format!("agent remove failed: {}", err.display());
            }),
        }
    }

    async fn terminate_pending_invite(
        self,
        context: RealmWriteContext,
        api_token: String,
        invite_id: String,
        member_id: String,
        member_label: String,
        direct_invitee: Option<arkret_sdk::AccountId>,
    ) {
        let RealmWriteContext {
            base_url,
            realm_id,
            actor_id,
        } = context;
        let request_realm = realm_id.clone();
        let request_invite_id = invite_id.clone();
        let Some(request_invitee) = direct_invitee.clone() else {
            revise_if_mounted(self.status_msg, |value| {
                *value = "The accepted directed invitation target is unavailable; refresh before cancelling.".into();
            });
            return;
        };
        match crate::transport::auth::with_event_submitter(&base_url, api_token, |sub| async move {
            crate::transport::realm_write::cancel_realm_invite(
                &sub,
                &request_realm,
                &actor_id,
                &request_invite_id,
                &request_invitee,
                "revoked",
                Some("admin_cancel"),
            )
            .await
        })
        .await
        {
            Ok(resp) => {
                self.frontier_state.revise(|value| {
                    *value = resp.event_id.clone();
                });
                self.state_store.write(|store| {
                    store.append_raw_operation(
                        crate::operation::uuid_v7(),
                        Some(realm_id),
                        json!({
                            "kind": event_kind_str::INVITE_CANCEL,
                            "invite_id": invite_id.clone(),
                            "invitee_id": direct_invitee,
                            "state": "revoked",
                            "event_id": resp.event_id,
                        }),
                    )
                });
                let mut next_members = self.members.try_get().unwrap_or_default();
                next_members.retain(|profile| {
                    profile.invite_id.as_deref() != Some(invite_id.as_str())
                        && !(profile.actor_id == member_id && profile.is_pending_invite())
                });
                revise_if_mounted(self.members, |value| {
                    *value = next_members;
                });
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!("cancelled invite for {member_label}");
                });
            }
            Err(err) => revise_if_mounted(self.status_msg, |value| {
                *value = format!("cancel invite failed: {}", err.display());
            }),
        }
    }

    async fn invite_contacts(
        self,
        context: RealmWriteContext,
        api_token: String,
        targets: Vec<arkret_sdk::AccountId>,
    ) {
        let RealmWriteContext {
            base_url,
            realm_id,
            actor_id,
        } = context;
        let total = targets.len();
        let api = match crate::transport::auth::authed_api(&base_url, api_token) {
            Ok(api) => api,
            Err(err) => {
                revise_if_mounted(self.status_msg, |value| {
                    *value = crate::i18n::tr("realm_admin.invite_bad_server")
                        .replace("{error}", &err.to_string());
                });
                return;
            }
        };
        let mut ok = 0_usize;
        let mut last_err = String::new();
        let mut ok_invites = Vec::<(arkret_sdk::AccountId, String, String)>::new();
        for account in targets {
            match api
                .invite_contact_to_realm(&realm_id, &actor_id, &account)
                .await
            {
                Ok((event_id, invite_id)) => {
                    ok += 1;
                    ok_invites.push((account, event_id.clone(), invite_id));
                    self.frontier_state.revise(|value| {
                        *value = event_id;
                    });
                }
                Err(err) => last_err = err.to_string(),
            }
        }
        if !ok_invites.is_empty() {
            let mut next_members = self.members.try_get().unwrap_or_default();
            self.state_store.write(|store| {
                for (account, event_id, invite_id) in ok_invites {
                    let did = arkret_sdk::ActorId::account(account.clone()).to_string();
                    upsert_pending_invite_profile(&mut next_members, &did, None, Some(&invite_id));
                    store.append_raw_operation(
                        event_id.clone(),
                        Some(realm_id.clone()),
                        json!({
                            "kind": event_kind_str::INVITE_CREATE,
                            "invite_id": invite_id,
                            "invitee_account_id": account,
                            "state": "pending",
                            "event_id": event_id,
                        }),
                    );
                }
            });
            revise_if_mounted(self.members, |value| {
                *value = next_members;
            });
        }
        revise_if_mounted(self.selected_contacts, |value| {
            *value = BTreeSet::new();
        });
        if ok == total {
            revise_if_mounted(self.invite_modal_open, |value| {
                *value = false;
            });
            revise_if_mounted(self.status_msg, |value| {
                *value =
                    crate::i18n::tr("realm_admin.invite_sent").replace("{ok}", &ok.to_string());
            });
        } else {
            revise_if_mounted(self.status_msg, |value| {
                *value = crate::i18n::tr("realm_admin.invite_partial")
                    .replace("{ok}", &ok.to_string())
                    .replace("{total}", &total.to_string())
                    .replace("{error}", &last_err);
            });
        }
    }

    async fn invite_resolved_target(
        self,
        context: RealmWriteContext,
        api_token: String,
        target: String,
        wait_for: Option<String>,
    ) {
        let RealmWriteContext {
            base_url,
            realm_id,
            actor_id,
        } = context;
        let api = match authed_api_with_sync(&base_url, api_token, wait_for) {
            Ok(api) => api,
            Err(error) => {
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!("invalid server URL: {error}");
                });
                return;
            }
        };
        let invitee = match api
            .resolve_invitee_for_invite(&target, &realm_id, &actor_id)
            .await
        {
            Ok(did) => did,
            Err(error) => {
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!(
                        "invite target resolve failed: {}",
                        crate::api_error::display_user_facing(&error)
                    );
                });
                return;
            }
        };
        let invitee_label = invitee
            .handle
            .clone()
            .unwrap_or_else(|| invitee.account_id().principal_id.to_string());
        let submit_event = match ak_ops::invite_create_structured(
            &realm_id,
            &actor_id,
            invitee.account_id().clone(),
            None,
            &invitee.introduction_evidence_digest,
        )
        .and_then(|builder| builder.build_sdk_event("inkson"))
        {
            Ok(event) => event,
            Err(err) => {
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!("invite failed: {err:#}");
                });
                return;
            }
        };
        let op_id = submit_event.local_operation_id().to_string();
        revise_if_mounted(self.status_msg, |value| {
            *value = format!("submitting invite for {invitee_label}");
        });
        match api.dispatch_new_invite(&submit_event, &invitee).await {
            Ok((event_id, delivery)) => {
                self.frontier_state.revise(|value| {
                    *value = event_id.to_string();
                });
                let receipt = PendingInviteReceipt {
                    kind: arkret_sdk::EventKind::InviteCreate,
                    invite_id: arkret_sdk::InviteId::from_event_id(&event_id),
                    invitee_account_id: invitee.account_id(),
                    invitee_label: &invitee_label,
                    state: "pending",
                    event_id: &event_id,
                };
                let invite_id = receipt.invite_id.to_string();
                let record = match serde_json::to_value(&receipt) {
                    Ok(value) => value,
                    Err(error) => {
                        revise_if_mounted(self.status_msg, |value| {
                            *value = format!(
                                "invite accepted but its local receipt could not be recorded: {error}"
                            )
                        });
                        return;
                    }
                };
                self.state_store.write(|store| {
                    store.append_raw_operation(op_id.clone(), Some(realm_id), record)
                });
                let mut next_members = self.members.try_get().unwrap_or_default();
                upsert_pending_invite_profile(
                    &mut next_members,
                    &arkret_sdk::ActorId::account(invitee.account_id().clone()).to_string(),
                    Some(&invitee_label),
                    Some(&invite_id),
                );
                revise_if_mounted(self.members, |value| {
                    *value = next_members;
                });
                revise_if_mounted(self.invite_target, |value| {
                    *value = String::new();
                });
                revise_if_mounted(self.invite_modal_open, |value| {
                    *value = false;
                });
                revise_if_mounted(self.status_msg, |value| {
                    *value = format!(
                        "invited {} (pending) fact {}; {}; MLS admission will reconcile after acceptance",
                        invitee_label,
                        short_protocol_id(&op_id),
                        invite_delivery_summary(&delivery)
                    );
                });
            }
            Err(error) => {
                // A live-target collision is not a generic failure:
                // re-signing the same create under a new event_id would hit
                // the same slot again.
                let occupied = crate::api_error::invite_live_target_occupied_details(&error);
                let message = match occupied {
                    Some(occupied) => {
                        recover_from_occupied_live_target(&api, &invitee, &invitee_label, &occupied)
                            .await
                    }
                    None if crate::event_submit::is_durably_queued_error(&error) => {
                        format!("invite queued for retry: {invitee_label}: {error:#}")
                    }
                    None => format!(
                        "invite failed: {}",
                        crate::api_error::display_user_facing(&error)
                    ),
                };
                revise_if_mounted(self.status_msg, |value| {
                    *value = message;
                });
            }
        }
    }
}
