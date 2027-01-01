use std::rc::Rc;

use arkret_sdk::push_rule_core::WatchLevel;
use arkret_wire::event_kind_str;
use glory::prelude::*;
use serde_json::{Value, json};

use crate::models::EventSubmissionProgress;
use crate::operation::{ak_ops, trim_realm_id, uuid_v7};
use crate::payload::sdk_payload_value;
use crate::presentation::widgets::View;
use crate::routes::Route;
use crate::state::{ClientLocalState, LocalStateStore};
use crate::transport::TransportClient;
use crate::transport::auth::{authed_api_with_sync, with_authed_api_with_sync};
use crate::views::helpers::{MentionNode, parse_mention_nodes, short_protocol_id};

pub(crate) mod agent_modes;
mod call_entry;
mod composer;
mod controller;
mod direct_authority;
mod direct_structure;
mod effects;
mod message_actions;
mod message_row;
mod native;
mod page;
mod panel;
mod snapshot;
pub use message_actions::{
    MessageActionsMenuProps, MessageMenuAction, MessageMenuBoundary, MessageMenuEntry,
    message_actions_menu,
};
pub use page::{ChatPanelProps, chat_panel, page};
pub(crate) mod model;
mod pin_notes;
mod poll_submission;
mod pool;
mod reaction_moderation;
pub use pool::ChatStatePool;
mod retained_host;
mod right_panel;
mod scheduled_send_panel;
mod sidecar_actions;
mod sidecar_projection;
mod sidecar_restore;
mod task;
mod timeline;
mod timeline_projection;
mod timeline_surface;
mod timeline_window;
pub(crate) use retained_host::retained_discussion_host;

const PRESENCE_STARTUP_RETRY_SECS: u64 = 2;

// Private-state restoration controls sending, not whether the already
// verified public current is known. A failed probe must retain that evidence.
fn send_probe_presentation_current(
    gate: Option<&crate::mls::send_gate::MlsSendGate>,
    installed: crate::current_projection::ScopeMlsCurrent,
) -> crate::current_projection::ScopeMlsCurrent {
    match gate {
        Some(crate::mls::send_gate::MlsSendGate::Encrypted(current)) => {
            crate::current_projection::ScopeMlsCurrent::Activated(current.clone())
        }
        Some(crate::mls::send_gate::MlsSendGate::Plaintext) => {
            crate::current_projection::ScopeMlsCurrent::NotActivated
        }
        None => installed,
    }
}

#[cfg(test)]
mod send_probe_presentation_tests {
    use super::*;
    use crate::current_projection::{RealmCurrentView, ScopeMlsCurrent};

    #[test]
    fn missing_private_keys_preserve_verified_current_without_admitting_send() {
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6"
                .parse()
                .unwrap(),
        };
        let current: arkret_wire::MlsGroupValue = serde_json::from_value(json!({
            "effective_scope": scope,
            "genesis_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "current_mls_commit_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", "epoch": "4",
            "current_key_access_revision": "2", "covered_key_access_revision": "2",
            "public_tree_ref": "ak:blob:AUMc7WkWoqIaFW44cBr-VbvX-Ilp-7_FbX_gmdR_JlRg"
        }))
        .unwrap();
        let probe = crate::mls::send_gate::decide_mls_send_gate(Ok(Some(current.clone())), None);
        assert_eq!(
            probe,
            Err(crate::mls::send_gate::MlsSendGateBlocked::LocalGroupBehind { current_epoch: 4 })
        );
        let failed_probe = probe.ok();
        assert_eq!(
            send_probe_presentation_current(
                failed_probe.as_ref(),
                ScopeMlsCurrent::Activated(current.clone())
            ),
            ScopeMlsCurrent::Activated(current)
        );
        let realm = scope.effective_scope_key().unwrap();
        let complete = RealmCurrentView::new(realm, vec![], true).unwrap();
        let partial = RealmCurrentView::new(realm, vec![], false).unwrap();
        let other = RealmCurrentView::new(
            "ak:realm:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM",
            vec![],
            true,
        )
        .unwrap();
        assert_eq!(
            send_probe_presentation_current(None, complete.scope_mls_current(&scope)),
            ScopeMlsCurrent::NotActivated
        );
        assert_eq!(
            send_probe_presentation_current(None, partial.scope_mls_current(&scope)),
            ScopeMlsCurrent::Unknown
        );
        assert_eq!(
            send_probe_presentation_current(None, other.scope_mls_current(&scope)),
            ScopeMlsCurrent::Unknown
        );
    }
}

#[inline(always)]
fn trace_private_send_stage(_stage: &'static str) {
    #[cfg(feature = "wasm-localstorage-secrets-test")]
    tracing::warn!(target: "sidecar", stage = _stage, "joint Sidecar preparation stage");
}

fn presence_refresh_delay(
    heartbeat_tick: u64,
    prior_failures: u32,
    ttl: jiff::SignedDuration,
    elapsed: std::time::Duration,
) -> std::time::Duration {
    // Expiry runs from sent_at. Use the start of submission as a conservative bound.
    // Repeat once after recovery because Signal subscribers have no catch-up.
    let tick = if prior_failures > 0 {
        0
    } else {
        heartbeat_tick
    };
    std::time::Duration::from_secs(presence_heartbeat_delay_secs(tick, ttl)).saturating_sub(elapsed)
}

fn presence_retry_delay_secs(failures: u32, ttl: jiff::SignedDuration) -> u64 {
    let delay = PRESENCE_STARTUP_RETRY_SECS << failures.saturating_sub(1).min(4);
    delay.min(presence_heartbeat_delay_secs(1, ttl))
}

fn presence_heartbeat_delay_secs(heartbeat_tick: u64, ttl: jiff::SignedDuration) -> u64 {
    if heartbeat_tick == 0 {
        PRESENCE_STARTUP_RETRY_SECS
    } else {
        let seconds = ttl.as_secs() as u64;
        (seconds * 4 / 5).min(seconds.saturating_sub(5))
    }
}

#[derive(serde::Serialize)]
struct AcceptedChatMessageOperation<'a> {
    event_id: &'a str,
    kind: &'static str,
    actor_id: &'a str,
    body: &'a str,
    content: &'a Value,
    strand_id: &'a str,
    message_id: &'a str,
    mentions: &'a [Value],
    reply_to: Option<&'a str>,
    /// Send-queue lifecycle of the submission that produced this row.
    status: &'a garth::SendQueueStatus,
}

fn principal_core_key(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    arkret_sdk::DidCoreId::new(value.to_owned())
        .ok()
        .map(|id| id.as_str().to_owned())
}

fn same_principal_core(left: &str, right: &str) -> bool {
    principal_core_key(left)
        .is_some_and(|left| principal_core_key(right).as_deref() == Some(left.as_str()))
}

fn watch_level_from_wire(value: arkret_sdk::StrandWatchLevel) -> WatchLevel {
    match value {
        arkret_sdk::StrandWatchLevel::MentionsOnly => WatchLevel::MentionsOnly,
        arkret_sdk::StrandWatchLevel::Participating => WatchLevel::Participating,
        arkret_sdk::StrandWatchLevel::All => WatchLevel::All,
        arkret_sdk::StrandWatchLevel::Muted => WatchLevel::Muted,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionInsertRequest {
    request_id: String,
    subject_account_id: arkret_sdk::AccountId,
    require_agent_identity: bool,
}

impl MentionInsertRequest {
    pub fn new(subject_account_id: arkret_sdk::AccountId, require_agent_identity: bool) -> Self {
        Self {
            request_id: uuid_v7(),
            subject_account_id,
            require_agent_identity,
        }
    }

    fn resolve_candidate(
        &self,
        participants: &[SpaceParticipant],
        requester_principal_id: &str,
        public_agent_ids: &std::collections::BTreeSet<String>,
    ) -> Option<crate::messaging::mentions::MentionCandidate> {
        let participant = participants.iter().find(|participant| {
            participant
                .actor_id
                .as_ref()
                .and_then(arkret_sdk::ActorId::as_account_id)
                == Some(&self.subject_account_id)
        })?;
        // The card may already know this owned Agent while the chat's current
        // inventory is still loading. Do not consume that selection as an
        // ordinary member mention before its Agent visibility can be checked.
        if self.require_agent_identity && !participant.is_agent {
            return None;
        }
        mention_candidate_for_explicit_target(
            participant,
            participants,
            requester_principal_id,
            public_agent_ids,
            None,
            None,
        )
    }
}

// Re-exported for the sync engine so the account-aggregate stream folds
// discussion message events into the shared `raw_operations` log (local-first
// feed), mirroring `kanban::kanban_operations_from_events`.
use controller::{
    ChatCommandContext, ChatController, ChatProjectionEvent, ChatProjectionSink, StrandCreateDraft,
};
#[cfg(test)]
pub(crate) use model::message_operations_from_events;
use model::*;
pub(crate) use model::{
    verified_chat_sender_domain_for_realm, verify_chat_envelope_proof_for_realm,
};
use right_panel::SidecarDeliveryDiagnostics;
use timeline::*;
mod attachment_renderer;

fn position_local_timeline_rows(messages: Vec<ChatMessage>) -> Vec<ChatMessage> {
    let (mut local, mut accepted): (Vec<_>, Vec<_>) = messages
        .into_iter()
        .partition(|message| message.pending || message.failed);
    // Pending rows have no Commit position. Use their local send time only to
    // place the optimistic display; never reorder accepted history by clocks.
    local.sort_by_key(|message| message.created_at);
    for message in local {
        let index = message.created_at.and_then(|created_at| {
            accepted.iter().position(|candidate| {
                candidate.realm_id == message.realm_id
                    && candidate.strand_id == message.strand_id
                    && candidate.created_at.is_some_and(|at| at > created_at)
            })
        });
        accepted.insert(index.unwrap_or(accepted.len()), message);
    }
    accepted
}

fn project_visible_messages(
    messages: &[ChatMessage],
    selected_channel_id: &str,
    selected_realm_id: &str,
    sidecar_projection: Option<&str>,
    exchange_projections: &[arkret_sdk::SidecarExchangeProjection],
    sidecar_current_available: bool,
) -> Vec<ChatMessage> {
    let mut visible = Vec::new();
    let mut positions = std::collections::BTreeMap::<String, usize>::new();
    let echo_projection_by_event = garth::sidecar_exchange::timeline::echoes(
        exchange_projections.iter().filter(|projection| {
            projection.source_track_ref.as_ref().is_some_and(|track| {
                track.realm_id.as_str() == selected_realm_id
                    && track.strand_id.as_str() == selected_channel_id
                    && track.track_name == "discussion"
            })
        }),
    );

    for message in messages {
        if !selected_realm_id.trim().is_empty() && message.realm_id != selected_realm_id {
            continue;
        }
        let is_private_echo = echo_projection_by_event.contains_key(&message.id);
        let is_private_local_scope = message.local_scope.as_ref().is_some_and(|scope| {
            matches!(scope, arkret_sdk::ScopeRef::Realm { realm_id } if realm_id.as_str() != selected_realm_id)
        });
        if is_private_local_scope && (!sidecar_current_available || !is_private_echo) {
            continue;
        }
        if !sidecar_current_available {
            // Durable source rows arrive through the independently verified
            // ordinary fold. Only explicitly ordinary-scoped optimistic rows
            // may join them while private history verification is unavailable.
            let ordinary_local_scope = message.local_scope.as_ref().is_some_and(|scope| {
                matches!(scope, arkret_sdk::ScopeRef::Realm { realm_id } if realm_id.as_str() == selected_realm_id)
            });
            let durable_source_row =
                message.id.starts_with("ak:event:") && !message.pending && !message.failed;
            if is_private_echo
                || (sidecar_projection.is_some() && !ordinary_local_scope && !durable_source_row)
            {
                continue;
            }
        }
        let is_source_echo = sidecar_current_available && is_private_echo;
        let strand_matches = sidecar_projection.map_or_else(
            || message.strand_id == selected_channel_id || is_source_echo,
            |source_strand_id| is_source_echo || message.strand_id == source_strand_id,
        );
        if !strand_matches {
            continue;
        }

        let dedupe_key = message.id.clone();
        if let std::collections::btree_map::Entry::Vacant(e) = positions.entry(dedupe_key) {
            e.insert(visible.len());
            visible.push(message.clone());
        }
    }
    garth::sidecar_exchange::timeline::merge(
        visible,
        &echo_projection_by_event,
        |row| &row.id,
        |row| row.created_at.map(|at| at.as_millisecond()),
    )
}

/// Pending local rows remain visible only with ordinary-composer provenance.
/// Accepted history is rebuilt from verified Events; unscoped Sidecar rows
/// cannot enter the ordinary Realm timeline through a reused Strand ID.
fn verified_scope_timeline_seed(rows: &[ChatMessage]) -> Vec<ChatMessage> {
    rows.iter()
        .filter(|row| {
            (row.pending || row.failed)
                && row.local_scope.as_ref().is_some_and(|scope| {
                    matches!(scope, arkret_sdk::ScopeRef::Realm { .. })
                        && scope
                            .effective_scope_key()
                            .is_ok_and(|key| key == row.realm_id)
                })
        })
        .cloned()
        .collect()
}

fn owned_agent_ids_from_composer(
    mentions_enabled: bool,
    mentions: &[MentionNode],
    participants: &[crate::views::chat::model::SpaceParticipant],
    controller_principal_id: &str,
) -> Vec<String> {
    if !mentions_enabled {
        return Vec::new();
    }
    let Some(controller_account) =
        crate::mls_api_helpers::local_account_actor_id(controller_principal_id)
            .ok()
            .and_then(|actor| actor.as_account_id().cloned())
    else {
        return Vec::new();
    };
    // Route only a structured, complete AccountId selected from an actor row
    // that the current controller-owned Agent inventory also names. Historic
    // selector metadata, slug text and a principal-only match are insufficient.
    let mut agent_ids = mentions
        .iter()
        .filter_map(MentionNode::as_mention)
        .filter(|mention| {
            participants.iter().any(|participant| {
                participant.is_agent
                    && mention.subject_account_id.station_id == controller_account.station_id
                    && composer_recipient_account(participant, &controller_account).as_ref()
                        == Some(&mention.subject_account_id)
                    && participant.agent_metadata.as_ref().is_some_and(|metadata| {
                        same_principal_core(
                            &metadata.controller_principal_id,
                            controller_principal_id,
                        )
                    })
            })
        })
        .map(|mention| mention.subject_account_id.principal_id.as_str().to_owned())
        .collect::<Vec<_>>();
    agent_ids.sort_unstable();
    agent_ids.dedup();
    agent_ids
}

fn composer_shared_agent_targets(
    scope: arkret_sdk::AgentMentionComposerScope,
    mentions: &[MentionNode],
    participants: &[SpaceParticipant],
    candidates: &[crate::messaging::mentions::MentionCandidate],
) -> Vec<arkret_sdk::AccountId> {
    if matches!(
        scope,
        arkret_sdk::AgentMentionComposerScope::Direct
            | arkret_sdk::AgentMentionComposerScope::Sidecar
    ) {
        return Vec::new();
    }
    mentions
        .iter()
        .filter_map(MentionNode::as_mention)
        .filter(|m| {
            participants.iter().any(|p| {
                p.is_agent && participant_mention_account(p).as_ref() == Some(&m.subject_account_id)
            }) || candidates.iter().any(|c| {
                c.is_agent && !c.is_owned_agent && c.subject_account_id == m.subject_account_id
            })
        })
        .map(|m| m.subject_account_id.clone())
        .collect()
}

fn composer_agent_mode_route(
    scope: arkret_sdk::AgentMentionComposerScope,
    mentions: &[MentionNode],
    participants: &[SpaceParticipant],
    controller: &arkret_sdk::AccountId,
    candidates: &[crate::messaging::mentions::MentionCandidate],
    modes: &std::collections::BTreeMap<arkret_sdk::AccountId, arkret_sdk::AgentInteractionMode>,
) -> arkret_sdk::AgentMentionRoute {
    let own = Some(controller.clone());
    let mut selected = Vec::new();
    let mut outside = false;
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    let (
        mut unknown_mode_count,
        mut unowned_private_count,
        mut missing_participant_count,
        mut selected_participant_agent_count,
    ) = (0, 0, 0, 0);
    for mention in mentions.iter().filter_map(MentionNode::as_mention) {
        let target = participants.iter().find(|p| {
            composer_recipient_account(p, controller).as_ref() == Some(&mention.subject_account_id)
        });
        if target.is_some_and(|p| p.is_agent)
            || candidates
                .iter()
                .any(|c| c.is_agent && c.subject_account_id == mention.subject_account_id)
        {
            let mode = if target.is_some_and(|p| p.actor_id.is_none()) {
                Some(arkret_sdk::AgentInteractionMode::Private)
            } else {
                modes.get(&mention.subject_account_id).copied()
            };
            let owned = target
                .and_then(|p| p.agent_metadata.as_ref())
                .is_some_and(|m| {
                    same_principal_core(
                        &m.controller_principal_id,
                        controller.principal_id.as_str(),
                    )
                })
                && own
                    .as_ref()
                    .is_some_and(|a| a.station_id == mention.subject_account_id.station_id);
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            {
                unknown_mode_count += usize::from(mode.is_none());
                unowned_private_count +=
                    usize::from(mode == Some(arkret_sdk::AgentInteractionMode::Private) && !owned);
                missing_participant_count += usize::from(target.is_none());
                selected_participant_agent_count += usize::from(target.is_some_and(|p| p.is_agent));
            }
            selected.push(
                if mode == Some(arkret_sdk::AgentInteractionMode::Private) && !owned {
                    None
                } else {
                    mode
                },
            );
        } else if own.as_ref() != Some(&mention.subject_account_id) {
            outside = true;
        }
    }
    let route = arkret_sdk::agent_mention_route_with_modes(
        scope,
        &selected,
        outside,
        mentions.iter().any(|m| m.as_audience_mention().is_some()),
    );
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    if route == arkret_sdk::AgentMentionRoute::BlockedMixedPrivateTargets {
        tracing::warn!(
            ?scope,
            selected_agent_count = selected.len(),
            known_mode_count = modes.len(),
            selected_participant_agent_count,
            unknown_mode_count,
            unowned_private_count,
            missing_participant_count,
            outside,
            audience = mentions.iter().any(|m| m.as_audience_mention().is_some()),
            "joint private mention route blocked"
        );
    }
    route
}

#[derive(Clone, Debug)]
struct OwnedSidecarEnsureResult {
    sidecar_id: arkret_sdk::RealmId,
    view: arkret_sdk::SidecarView,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PendingNativeSidecarCommit {
    request: arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry,
}

fn pending_native_sidecar_commit_key(
    controller_principal_id: &str,
    realm_id: &str,
    strand_id: &str,
) -> String {
    format!("ak.local.native_sidecar_commit.v1:{controller_principal_id}:{realm_id}:{strand_id}")
}

async fn ensure_owned_sidecar(
    base_url: &str,
    api_token: String,
    trace_id: &str,
    authority: &arkret_sdk::AccountId,
    controller_did: &arkret_sdk::Did,
    device_id: &arkret_sdk::DeviceId,
    realm_id: &str,
    strand_id: &str,
    addressed_agent_ids: &[String],
    state_store: crate::presentation::SharedStateStore,
) -> anyhow::Result<Option<OwnedSidecarEnsureResult>> {
    if addressed_agent_ids.is_empty() {
        return Ok(None);
    }
    let controller = authority.principal_id.clone();
    let source_realm = arkret_sdk::RealmId::new(realm_id.to_owned())?;
    let source_strand = arkret_sdk::StrandId::new(strand_id.to_owned())?;
    let mut addressed = addressed_agent_ids
        .iter()
        .map(|agent_id| crate::mls_api_helpers::principal_core_id(agent_id))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    addressed.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    addressed.dedup();
    if addressed.iter().any(|agent_id| agent_id == &controller) {
        anyhow::bail!("native Sidecar addressed Agents must exclude the controller");
    }

    let context_ref = arkret_sdk::SidecarContextRef::Strand {
        strand_id: source_strand,
    };
    let pending_key = pending_native_sidecar_commit_key(controller.as_str(), realm_id, strand_id);
    let project_key = format!("ak.local.sidecar_project.v1:{authority}:{realm_id}");
    let known = state_store
        .read(|value| value.load_plain_local_data(&project_key))
        .map(arkret_sdk::RealmId::new)
        .transpose()?;
    let pending = state_store
        .read(|value| value.load_plain_local_data(&pending_key))
        .map(|raw| serde_json::from_str::<PendingNativeSidecarCommit>(&raw))
        .transpose()?;
    let owner = authority.clone();
    let expected_method = arkret_sdk::DidUrl::new(format!("{controller_did}#{device_id}"))
        .map_err(anyhow::Error::msg)?;
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let completion_fence = fence.clone();
    let access_token = api_token.clone();
    let source_channel = strand_id.to_owned();
    let frozen_key = pending_key.clone();
    let store = state_store.clone();
    let founding_device = device_id.clone();
    tracing::info!(target: "sidecar", event = "sidecar.ensure.started", trace_id, addressed_agent_count = addressed.len());
    let (sidecar_id, view) = crate::transport::auth::with_authed_sdk_client(
        base_url,
        api_token,
        move |http| async move {
            fence.check()?;
            let actor = arkret_sdk::ActorId::account(owner.clone());
            let submitter = crate::event_submit::EventSubmitter::new(http.clone())
                .with_authority(owner.clone()).with_state_store(store.handle());
            let view=if let (None,Some(id))=(&pending,known){
                garth::sidecar_query::get(&http,&owner,&id,Some(source_realm.as_str())).await?
            }else{
                let request = if let Some(pending) = pending {
                    pending.request
                } else {
                    let trust = submitter.service_describe().await?.trust_domain;
                    fence.check()?;
                    let create = garth::sidecar_founding::create_intent(
                        &owner,source_realm.clone(),trust,arkret_canonical::Timestamp::now(),
                    )?;
                    let signed = submitter.author_event_unit(vec![
                        Box::new(move |_| Ok(vec![create])),
                        Box::new(move |events| {
                            let [genesis] = events else { anyhow::bail!("Expected one Sidecar genesis") };
                            Ok(vec![garth::sidecar_founding::main_intent(
                                genesis.event(), arkret_canonical::Timestamp::now(),
                            )?])
                        }),
                    ]).await?;
                    fence.check()?;
                    let [create, main] = <[_; 2]>::try_from(signed)
                        .map_err(|_| anyhow::anyhow!("Expected a signed Sidecar founding unit"))?;
                    trace_private_send_stage("private_founding_pair_signed");
                    let genesis = crate::mls::sidecar_bootstrap::prepare_founding_genesis(
                        &submitter, &store.handle(), &owner, &founding_device, &create, &main, &fence,
                    ).await?;
                    let create_event = create.into_event();
                    let main_strand_event = main.into_event();
                    // The optional context follows MLS genesis in the same
                    // atomic ensure request, outside the two-event founding pair.
                    fence.check()?;
                    let context = submitter.author_independent_events(vec![
                        garth::sidecar_founding::initial_context_intent(
                            &create_event, context_ref.clone(), arkret_canonical::Timestamp::now(),
                        )?,
                    ]).await?.pop().ok_or_else(|| anyhow::anyhow!("Missing signed Sidecar context"))?;
                    fence.check()?;
                    arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry {
                        idempotency_key: arkret_sdk::IdempotencyKey::new(uuid_v7()).map_err(anyhow::Error::msg)?,

                    body:arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody{create_event:Some(create_event),main_strand_event:Some(main_strand_event),context_attach_event:Some(context.into_event()),mls_genesis_submission:Some(genesis),..Default::default()}}
                };
                trace_private_send_stage("private_founding_request_ready");
                garth::sidecar_founding::check_frozen(
                    &request,&owner,&expected_method,&source_realm,
                )?;
                let slot=request.body.context_attach_event.as_ref().ok_or_else(||anyhow::anyhow!("Missing private context original"))?;
                let attach:arkret_models_collaboration::events_payloads::sidecar::SidecarContextAttachPayload=
                    serde_json::from_value(serde_json::to_value(&slot.payload)?)?;
                anyhow::ensure!(attach.source_context_ref==context_ref && request.events().len()==4,"Private context differs from the frozen draft");
                let producer = fence.signer.publication_context(&actor)?;
                let verified = arkret_sdk::VerifiedSubmission::verify(request.clone(), |_| Ok(producer.clone()))?;
                let barrier = store.write(|store| -> anyhow::Result<_> {
                    store.save_plain_local_data(frozen_key, serde_json::to_string(&PendingNativeSidecarCommit {request: request.clone()})?);
                    store.begin_durable_flush()
                })?;
                barrier.wait().await?;
                match garth::sidecar_founding::submit(&http, &verified, || fence.check().is_ok()).await? {
                    garth::sidecar_founding::FoundingOutcome::Ready(view)=>{
                        let genesis=request.body.mls_genesis_submission.as_ref().ok_or_else(||anyhow::anyhow!("Missing private MLS founding event"))?;
                        if view.mls_context.genesis_event_ref==genesis.event.event_id {
                            crate::mls::sidecar_bootstrap::publish_genesis(&store.handle(),&arkret_sdk::ScopeRef::Realm{realm_id:view.sidecar.id.clone()},&genesis.event.event_id).await?;
                        }
                        *view
                    }
                }
            };
            fence.check()?;
            if let Err(error) = garth::sidecar_founding::require_project(&view, &owner, &source_realm) {
                let key = pending_native_sidecar_commit_key(owner.principal_id.as_str(), source_realm.as_str(), &source_channel);
                let barrier = store.write(|s| {
                    s.remove_plain_local_data(&key);
                    s.begin_durable_flush()
                })?;
                barrier.wait().await?;
                return Err(error.into());
            }
            let id = view.sidecar.id.clone();
            let stream = arkret_sdk::StreamRef::Realm {realm_id: id.clone()};
            let client = crate::transport::own_station_results::client_for_http(&http).await?;
            let current = client.snapshot_head(&stream).await?;
            let mut replica = garth::own_station_results::OwnStationReplica::for_sidecar(id.clone());
            replica.install_bound_snapshot(&current)?;
            fence.check()?;
            let attached = current.value()?.current_state_entries.iter().any(|row|
                matches!(row, arkret_sdk::CurrentState::Value {
                    selector: arkret_sdk::CurrentSelector::SidecarContext { realm_id: sidecar_id, source_context_ref },
                    ..
                } if sidecar_id == &id && source_context_ref == &context_ref));
            if !attached {
                let operation = crate::operation::LocalOperation::new(
                    garth::sidecar_founding::context_attachment(
                        &view, &owner, &source_realm, context_ref.clone(),
                        std::iter::empty(), arkret_canonical::Timestamp::now(),
                    )?,
                );
                let context=submitter.author_independent_events(vec![operation.into_intent()]).await?.pop().ok_or_else(||anyhow::anyhow!("Missing signed private context"))?;
                fence.check()?;
                crate::transport::agent_interaction::submit_sidecar_update(&http,&submitter,arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody{
                    realm_id:Some(id.clone()),context_attach_event:Some(context.into_event()),..Default::default()
                }).await?;
            }
            crate::realm_events_engine::refresh_sidecar_history(
                &http, &owner, crate::identity::device_directory::session_cache_epoch(), &id, store.handle(), || fence.check().is_ok()
            ).await?;
            Ok::<_, anyhow::Error>((id, view))
        },
    ).await.map_err(|error| anyhow::anyhow!(error.display()))?;
    completion_fence.check()?;
    {
        let barrier = state_store.write(|store| -> anyhow::Result<_> {
            store.save_plain_local_data(project_key, sidecar_id.to_string());
            store.remove_plain_local_data(&pending_key);
            store.begin_durable_flush()
        })?;
        barrier.wait().await?;
    }
    tracing::info!(
        target: "sidecar",
        event = "sidecar.ensure.completed",
        trace_id,
        sidecar_id = %sidecar_id,
        access_readiness = ?view.access_readiness,
    );
    let view = if state_store.read(|store| {
        store
            .mls_checkpoint_for_scope(&arkret_sdk::ScopeRef::Realm {
                realm_id: sidecar_id.clone(),
            })
            .is_some_and(|state| state.group_state_event_id.is_none())
    }) {
        let api = crate::transport::auth::authed_api_ready(base_url, access_token).await?;
        crate::mls::sidecar_bootstrap::activate_private_group(
            &api,
            &state_store.handle(),
            authority,
            device_id,
            &view,
        )
        .await?
    } else {
        view
    };
    completion_fence.check()?;
    Ok(Some(OwnedSidecarEnsureResult { sidecar_id, view }))
}

/// The native Sidecar scope whose accepted MLS epoch is used for encryption.
fn sidecar_mls_scope(view: &arkret_sdk::SidecarView) -> arkret_sdk::RealmId {
    view.sidecar.id.clone()
}

struct SourceRoutedSidecarMessageOutcome {
    event_id: String,
    history_pending: Option<String>,
}

impl SourceRoutedSidecarMessageOutcome {
    fn after_accept(event_id: String, history: anyhow::Result<()>) -> Self {
        Self {
            event_id,
            history_pending: history.err().map(|error| format!("{error:#}")),
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod native_harness;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod sidecar_accepted_readback_tests;

/// Accepted sends share the cache writer with draft and receive updates. The
/// account barrier can yield, so obtain the combined snapshot only afterwards.
async fn persist_chat_cache_after_account_barrier(
    state_store: crate::presentation::SharedStateStore,
    authority: &arkret_sdk::AccountId,
    account_ready: impl std::future::Future<Output = anyhow::Result<()>>,
    active: impl Fn() -> bool,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
) -> anyhow::Result<()> {
    account_ready.await?;
    anyhow::ensure!(
        active(),
        "accepted write belongs to a replaced account session"
    );
    let write = state_store.read(|store| -> anyhow::Result<_> {
        anyhow::ensure!(
            store.active_authority().as_ref() == Some(authority),
            "accepted write belongs to a previous account"
        );
        store.capture_e2ee_plaintext_cache_secure_write()
    })?;
    if let Some(write) = write {
        LocalStateStore::persist_captured_e2ee_cache_write_durable(secure, write).await?;
    }
    anyhow::ensure!(
        active(),
        "accepted write belongs to a replaced account session"
    );
    Ok(())
}

/// A private note has no source context, Agent recipients or project attachments.
/// Missing targets on a project request never select this path.
enum PrivateOrigin<'a> {
    AgentRequest {
        attached: &'a str,
        routed: &'a str,
        anchor: Option<&'a str>,
        attachments: &'a [crate::attachments::DraftAttachment],
        mentions: &'a [MentionNode],
        agents: &'a [String],
    },
    SoloNote {
        trace: &'a str,
    },
}

// A successful Add or local history read can precede the live Account
// window. Wait only for publication of the exact approved head. Neither
// a reconnected stream with a new cut nor cached history can authorize it.
async fn await_private_audience(
    state: &crate::runtime::input::StateStoreHandle,
    view: &arkret_sdk::SidecarView,
    active: impl Fn() -> bool,
) -> anyhow::Result<()> {
    let id = view.sidecar.id.as_str();
    let head = state.read(|store| -> anyhow::Result<_> {
        let (snapshot, _) = store.verified_sidecar_inputs(id)?;
        let [head] = snapshot.visible_stream_heads.as_slice() else {
            anyhow::bail!("Private stream requires one authenticated head");
        };
        Ok(head.clone())
    })?;
    let next = head
        .stream_position
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("Private stream position overflow"))?;
    for _ in 0..60 {
        anyhow::ensure!(active(), "Private send session changed");
        let ready = state.read(|store| -> anyhow::Result<_> {
            let (snapshot, _) = store.verified_sidecar_inputs(id)?;
            anyhow::ensure!(
                snapshot.visible_stream_heads.as_slice() == std::slice::from_ref(&head)
                    && store.active_authority().as_ref()
                        == Some(&view.sidecar.controller_account_id)
                    && !store.current_reset_required()
                    && store.persist_error().is_none()
                    && crate::sidecar::native_mls_ready_for_view(store, view),
                "Private recipients or protection changed. Review this draft."
            );
            Ok(store.live_sidecar_position(id) == Some(next)
                && crate::sidecar::host_ready(store, view))
        })?;
        if ready {
            return Ok(());
        }
        crate::runtime_helpers::sleep_for(std::time::Duration::from_millis(250)).await;
    }
    anyhow::bail!("Waiting for the live private audience. Review the draft before retrying.")
}

#[allow(clippy::too_many_arguments)]
async fn submit_private_sidecar_message(
    context: Rc<crate::presentation::InksonContext>,
    base_url: &str,
    api_token: String,
    controller_principal_id: &str,
    authority: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    source_realm_id: &str,
    origin: PrivateOrigin<'_>,
    body: &str,
    state_store: crate::presentation::SharedStateStore,
    view: &arkret_sdk::SidecarView,
) -> anyhow::Result<SourceRoutedSidecarMessageOutcome> {
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let request_epoch = crate::identity::device_directory::session_cache_epoch();
    let active_account = context.active_account;
    let active_context = context.clone();
    let request_generation = context.session_generation.get_untracked();
    let request_account = active_account.get_untracked();
    let active_store = state_store.clone();
    let note_trace = match &origin {
        PrivateOrigin::SoloNote { trace } => Some(*trace),
        PrivateOrigin::AgentRequest { .. } => None,
    };
    let active = move || {
        note_trace.is_none_or(|trace| {
            active_context
                .hosted_sidecar
                .get_untracked()
                .as_ref()
                .is_some_and(|open| {
                    open.trace_id == trace
                        && open.sidecar_id == view.sidecar.id
                        && open.membership_ready()
                        && open.mls_context.as_ref() == Some(&view.mls_context)
                        && open.effective_endpoints == view.effective_endpoints
                })
        }) && active_context.session_matches(request_generation, &request_account)
            && fence.check_session_identity().is_ok()
            && crate::identity::device_directory::session_cache_epoch() == request_epoch
            && active_store.read(|store| store.active_authority().as_ref() == Some(authority))
            && active_account
                .get_untracked()
                .as_ref()
                .is_some_and(|account| {
                    &account.authority == authority && &account.device_id == device_id
                })
    };
    anyhow::ensure!(
        active(),
        "private send belongs to a replaced account session"
    );
    crate::sidecar::validate_sidecar_view(view)?;
    let api = crate::transport::auth::authed_api_with_sync(base_url, api_token.clone(), None)?;
    let history_pending =
        state_store.read(|value| value.has_pending_sidecar_history(view.sidecar.id.as_str()));
    if history_pending {
        // An authenticated current may advance before its private originals.
        // Complete that cut before creating an intent or consuming the send
        // ratchet; an old fold cannot authorize the next private request.
        crate::realm_events_engine::refresh_sidecar_history(
            api.http(),
            authority,
            request_epoch,
            &view.sidecar.id,
            state_store.handle(),
            &active,
        )
        .await?;
    }
    anyhow::ensure!(
        active(),
        "private send belongs to a replaced account session"
    );
    // Refreshing the view or completing its prefix can race a new Account
    // window. Recheck the same authenticated head before sealing as well as
    // after the journal barrier.
    await_private_audience(&state_store.handle(), view, &active).await?;
    trace_private_send_stage("private_history_current");
    let private_strand = view.main_strand_id.as_str();
    let solo = matches!(&origin, PrivateOrigin::SoloNote { .. });
    let (journal_strand, source_event_id, attachment_drafts, mentions, addressed_agent_ids) =
        match origin {
            PrivateOrigin::AgentRequest {
                attached,
                routed,
                anchor,
                attachments,
                mentions,
                agents,
            } => {
                anyhow::ensure!(
                    attached == routed,
                    "Private request differs from its attached context"
                );
                state_store.read(|store| -> anyhow::Result<()> {
                    crate::sidecar::cached_sidecar_exchange_projections(
                        store,
                        authority,
                        source_realm_id,
                    )?;
                    let source = arkret_sdk::StrandId::new(attached.to_owned())?;
                    let attached =
                        store.verified_sidecar_for_source(authority, source_realm_id, &source)?;
                    anyhow::ensure!(
                        attached.is_some_and(|sidecar| sidecar.id == view.sidecar.id),
                        "Private request has no verified attachment to this source"
                    );
                    Ok(())
                })?;
                (attached, anchor, attachments, mentions, agents)
            }
            PrivateOrigin::SoloNote { .. } => {
                let main = garth::sidecar_send::solo_note_main(view, authority)?;
                (main.as_str(), None, &[][..], &[][..], &[][..])
            }
        };
    state_store.read(|store| -> anyhow::Result<()> {
        let (_, history) = store.verified_sidecar_inputs(view.sidecar.id.as_str())?;
        anyhow::ensure!(
            history
                .get(view.sidecar.id.as_str())
                .and_then(|rows| rows.get(1))
                .is_some_and(|row| row.event.kind == arkret_sdk::EventKind::StrandCreate
                    && arkret_sdk::StrandId::from_event_id(&row.event.event_id)
                        == view.main_strand_id),
            "Private conversation does not match the attached source and main Strand"
        );
        Ok(())
    })?;
    anyhow::ensure!(
        view.sidecar.source_realm_id.as_str() == source_realm_id
            && &view.sidecar.controller_account_id == authority
            && state_store.read(|s| crate::sidecar::host_ready(s, view)),
        "Private access or protection changed"
    );
    let effective_scope = arkret_sdk::ScopeRef::Realm {
        realm_id: view.sidecar.id.clone(),
    };
    trace_private_send_stage("private_attachment_verified");
    let addressed = if solo {
        state_store.read(|store| {
            crate::mls::sidecar_bootstrap::require_owner_roster(
                store,
                &effective_scope,
                authority,
                device_id,
            )
        })?;
        Vec::new()
    } else {
        garth::sidecar_send::addressed_agents(
            view,
            authority,
            addressed_agent_ids
                .iter()
                .map(|agent_id| crate::mls_api_helpers::principal_core_id(agent_id))
                .collect::<std::result::Result<Vec<_>, _>>()?,
        )?
    };
    trace_private_send_stage("private_audience_current");
    let content_api = crate::transport::auth::authed_api(base_url, api_token.clone())?;
    let initial_content = crate::attachments::private_message_body(
        &content_api,
        state_store.handle(),
        authority,
        device_id,
        &effective_scope,
        private_strand,
        &crate::sidecar::sidecar_submission_intent_digest(
            journal_strand,
            body,
            addressed_agent_ids,
        ),
        body,
    )
    .await?;
    let mut content = crate::attachments::compose_draft_attachments(
        initial_content,
        attachment_drafts,
        &effective_scope,
    )?;
    let actor_mentions = mentions
        .iter()
        .filter_map(|mention| mention.as_mention().cloned())
        .collect::<Vec<_>>();
    if !actor_mentions.is_empty() {
        content = content.with_mentions(actor_mentions)?;
    }
    let audience_mentions = mentions
        .iter()
        .filter_map(|mention| mention.as_audience_mention().cloned())
        .collect::<Vec<_>>();
    if !audience_mentions.is_empty() {
        content = content.with_audience_mentions(audience_mentions)?;
    }
    let content_value = sdk_payload_value(content.to_value(), "Sidecar routed content serialize")?;
    let content_bytes = serde_json::to_vec(&content_value)?;
    let content_for_sidecar = String::from_utf8(content_bytes.clone())?;
    let addressed_strings = addressed
        .iter()
        .map(|agent_id| agent_id.as_str().to_owned())
        .collect::<Vec<_>>();
    trace_private_send_stage("private_content_ready");
    let intent_digest = crate::sidecar::sidecar_submission_intent_digest(
        journal_strand,
        &content_for_sidecar,
        &addressed_strings,
    );
    let Some(_submission_guard) = crate::sidecar::try_begin_sidecar_submission(
        controller_principal_id,
        journal_strand,
        &intent_digest,
    ) else {
        anyhow::bail!("this native Sidecar request is already being submitted");
    };
    let prior = state_store.read(|store| {
        crate::sidecar::load_pending_sidecar_submission(
            store,
            controller_principal_id,
            journal_strand,
            &intent_digest,
        )
    })?;
    if let Some(frozen) = prior.as_ref() {
        frozen.check_retry(view, authority, journal_strand, &addressed)?;
    }
    let resumed = if let Some(frozen) = prior.as_ref() {
        let resolved = api
            .event_submitter()?
            .with_state_store(state_store.handle())
            .resume_private_message(frozen)
            .await?;
        anyhow::ensure!(active(), "Private send belongs to a replaced session");
        resolved.map(|progress| {
            (
                frozen.local_operation_id.clone(),
                frozen.message_id.clone(),
                progress.event_id,
                progress.status,
            )
        })
    } else {
        None
    };
    let (local_operation_id, message_id, event_id, status) = if let Some(accepted) = resumed {
        accepted
    } else {
        let (request_context, exchange_handle, metadata_bytes) = if solo {
            (None, None, None)
        } else {
            let request_context = match prior
                .as_ref()
                .and_then(|pending| pending.request_context.clone())
            {
                Some(original) => original,
                None => garth::sidecar_send::request_context(
                    view,
                    arkret_sdk::StrandId::new(journal_strand.to_owned())?,
                    source_event_id,
                    crate::signing_stamp::issue_protocol_hlc(source_realm_id).await?,
                    uuid_v7(),
                    addressed.clone(),
                )?,
            };
            let exchange_handle = prior
                .as_ref()
                .and_then(|pending| pending.exchange_handle.clone())
                .unwrap_or_else(uuid_v7);
            let binding = garth::sidecar_send::request_binding(
                exchange_handle.clone(),
                request_context.clone(),
            )?;
            let mut metadata = arkret_sdk::MessageMetadata::default();
            garth::sidecar_exchange::set_binding(&mut metadata, &binding)?;
            (
                Some(request_context),
                Some(exchange_handle),
                Some(serde_json::to_vec(&metadata)?),
            )
        };
        let message_id = new_chat_local_id();
        trace_private_send_stage("private_sealing");
        let build = crate::views::secure_send::build_secure_send(
            &api,
            &state_store.handle(),
            view.sidecar.id.as_str(),
            authority,
            controller_principal_id,
            device_id,
            private_strand,
            &message_id,
            None,
            &content_bytes,
            metadata_bytes.as_deref(),
            Some(sidecar_mls_scope(view)),
        )
        .await
        .map_err(anyhow::Error::msg)?;
        trace_private_send_stage("private_sealed");
        let local_operation_id = build.message_local_operation_id.to_string();
        let pending = crate::sidecar::PendingSidecarSubmission {
            access: Some(crate::sidecar::PrivateSendAccess::capture(view)),
            controller_account_id: authority.clone(),
            sidecar_id: view.sidecar.id.clone(),
            source_strand_id: journal_strand.to_owned(),
            exchange_handle,
            request_context,
            message_id: message_id.clone(),
            local_operation_id: local_operation_id.clone(),
        };
        {
            anyhow::ensure!(
                active(),
                "private send belongs to a replaced account session"
            );
            let barrier = state_store.write(|store| -> anyhow::Result<_> {
                crate::sidecar::save_pending_sidecar_submission(store, &intent_digest, &pending)?;
                store.begin_durable_flush()
            })?;
            barrier.wait().await?;
        }
        anyhow::ensure!(
            active(),
            "private send belongs to a replaced account session"
        );
        trace_private_send_stage("private_journal_durable");
        let latest = garth::sidecar_query::get(
            &api.sdk_http_client()?,
            authority,
            &view.sidecar.id,
            Some(source_realm_id),
        )
        .await?;
        trace_private_send_stage("private_recipients_read");
        anyhow::ensure!(
            active()
                && pending
                    .access
                    .as_ref()
                    .is_some_and(|original| original.matches(&latest))
                && latest.current_permissions == view.current_permissions,
            "The private recipients or protection changed. Review the draft before resending."
        );
        trace_private_send_stage("private_recipients_matched");
        await_private_audience(&state_store.handle(), &latest, &active).await?;
        trace_private_send_stage("private_submission_ready");
        let outcome = crate::views::secure_send::submit_secure_send(
            context,
            &api,
            &state_store.handle(),
            build,
            view.sidecar.id.as_str(),
        )
        .await;
        let (event_id, status) = match outcome {
            crate::views::secure_send::SecureSendOutcome::Sent { event_id, status } => {
                (event_id, status)
            }
            crate::views::secure_send::SecureSendOutcome::MessageFailed { message } => {
                trace_private_send_stage("private_send_failed");
                anyhow::bail!(message)
            }
            crate::views::secure_send::SecureSendOutcome::MessageAuthoringFailed { failure }
                if matches!(
                    &*failure,
                    garth::MessageAuthoringFailure::SubmissionOutcomeUnknown { .. }
                ) =>
            {
                // The durable sender may have completed while the foreground
                // writer lost its receipt. Resolve only this frozen operation.
                anyhow::ensure!(active(), "Private send belongs to a replaced session");
                let progress = api
                    .event_submitter()?
                    .with_state_store(state_store.handle())
                    .resume_private_message(&pending)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("Private submission outcome remains unknown"))?;
                anyhow::ensure!(active(), "Private send belongs to a replaced session");
                (progress.event_id, progress.status)
            }
            crate::views::secure_send::SecureSendOutcome::MessageAuthoringFailed { failure } => {
                trace_private_send_stage("private_authoring_failed");
                anyhow::bail!(crate::i18n::tr(
                    crate::views::chat::model::chat_authoring_failure_message(&failure)
                ))
            }
        };
        (local_operation_id, message_id, event_id, status)
    };
    anyhow::ensure!(
        status == garth::SendQueueStatus::Committed,
        "Private write is queued. Keep this draft until the original is accepted."
    );
    let history = async {
        anyhow::ensure!(
            active(),
            "accepted private write belongs to a replaced account session"
        );
        let barrier = state_store.write(|store| -> anyhow::Result<_> {
            // The read-side projection derives the protocol message id from the
            // accepted event id (`MessageId::from_event_id`); the raw-op record
            // and the author plaintext sidecar must key on that same derived id,
            // not the pre-submit local id, or the author's own body is orphaned
            // on echo / reload.
            let protocol_message_id = arkret_sdk::EventId::new(event_id.clone())
                .ok()
                .map(|accepted_event_id| {
                    arkret_sdk::MessageId::from_event_id(&accepted_event_id)
                        .as_str()
                        .to_owned()
                })
                .unwrap_or_else(|| message_id.clone());
            store.append_raw_operation(
                local_operation_id,
                Some(view.sidecar.id.to_string()),
                json!({
                    "scope_ref": effective_scope,
                    "event_id": event_id.clone(),
                    "kind": event_kind_str::MESSAGE_CREATE,
                    "actor_id": controller_principal_id,
                    "strand_id": private_strand,
                    "message_id": protocol_message_id,
                    "encrypted_content": true,
                    "status": status,
                }),
            );
            store.save_private_plaintext(
                view.sidecar.id.as_str(),
                private_strand,
                &format!("message:{protocol_message_id}"),
                &content_for_sidecar,
            );
            crate::sidecar::remove_pending_sidecar_submission(
                store,
                controller_principal_id,
                journal_strand,
                &intent_digest,
            );
            store.begin_durable_flush()
        })?;
        persist_chat_cache_after_account_barrier(
            state_store.clone(),
            authority,
            barrier.wait(),
            &active,
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
        )
        .await?;
        crate::realm_events_engine::refresh_accepted_sidecar(
            api.http(),
            authority,
            request_epoch,
            &view.sidecar.id,
            &arkret_sdk::EventId::new(event_id.clone())?,
            state_store.handle(),
            active,
        )
        .await?;
        Ok(())
    }
    .await;
    // The Station has already answered for the frozen identity. A recovery
    // read failure must never turn that write into a send failure or reauthor it.
    Ok(SourceRoutedSidecarMessageOutcome::after_accept(
        event_id, history,
    ))
}

fn sidecar_agent_label(agent_ids: &[String], participants: &[SpaceParticipant]) -> String {
    let labels = agent_ids
        .iter()
        .map(|agent_id| {
            participants
                .iter()
                .find(|participant| participant.principal_id.as_str() == agent_id)
                .and_then(|participant| {
                    participant
                        .agent_metadata
                        .as_ref()
                        .map(|metadata| metadata.agent_slug.trim())
                        .filter(|slug| !slug.is_empty())
                        .map(ToOwned::to_owned)
                        .or_else(|| participant.handle_label.clone())
                })
                .unwrap_or_else(|| {
                    agent_id
                        .rsplit([':', '/'])
                        .next()
                        .filter(|value| !value.is_empty())
                        .unwrap_or("Agent")
                        .to_owned()
                })
        })
        .collect::<Vec<_>>();
    match labels.as_slice() {
        [] => "AI Sidecar".to_owned(),
        [label] => label.clone(),
        _ => format!("{} + {} agents", labels[0], labels.len() - 1),
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct SidecarCloseCutFence {
    authority: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    realm: String,
    generation: u64,
    authoring_digest: String,
    cut_digest: String,
}

impl SidecarCloseCutFence {
    /// Capture the same complete verified cut used by the read projection.
    /// This is a disposable authoring fence, never a persisted authority.
    pub(super) fn capture(
        store: &LocalStateStore,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        realm: &str,
    ) -> Option<Self> {
        if store.active_authority().as_ref() != Some(authority)
            || store.current_reset_required()
            || store.realm_detail_invalidated(realm)
        {
            return None;
        }
        let local = store.load().device_authoring_authority?;
        if &local.account_id != authority || &local.device_id != device {
            return None;
        }
        let id = store.private_stream_for_project(authority, realm).ok()??;
        let (snapshot, _) = store.verified_sidecar_inputs(&id).ok()?;
        Some(Self {
            authority: authority.clone(),
            device: device.clone(),
            realm: realm.to_owned(),
            generation: store.current_generation(),
            authoring_digest: arkret_sdk::canonical::canonical_sha256(&local).ok()?,
            cut_digest: arkret_sdk::canonical::canonical_sha256(&snapshot).ok()?,
        })
    }

    fn check(
        &self,
        store: &LocalStateStore,
        authority: &arkret_sdk::AccountId,
        device: &arkret_sdk::DeviceId,
        realm: &str,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            Self::capture(store, authority, device, realm).as_ref() == Some(self),
            "Sidecar close belongs to a replaced account, device or verified current cut"
        );
        Ok(())
    }
}

fn check_sidecar_close_authoring(
    cut: &SidecarCloseCutFence,
    session: &crate::transport::auth::AuthoringSessionFence,
    store: &LocalStateStore,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    realm: &str,
) -> anyhow::Result<()> {
    session.check()?;
    anyhow::ensure!(
        crate::secure_key_store::active_device_seed_scope()
            .is_some_and(|scope| { &scope.authority == authority && &scope.device_id == device }),
        "Sidecar close signer belongs to another account or device"
    );
    cut.check(store, authority, device, realm)
}

#[cfg(test)]
mod sidecar_close_fence_tests;

async fn drive_sidecar_completion_closes(
    context: Rc<crate::presentation::InksonContext>,
    base_url: String,
    token: String,
    authority: arkret_sdk::AccountId,
    device_id: arkret_sdk::DeviceId,
    realm: String,
    state_store: crate::presentation::SharedStateStore,
    closes: Vec<(
        arkret_sdk::SidecarExchangeProjection,
        arkret_sdk::SidecarExchangeControl,
    )>,
    close_cut: Option<SidecarCloseCutFence>,
) -> anyhow::Result<()> {
    let Some(close_cut) = close_cut else {
        return Ok(());
    };
    let session = crate::transport::auth::AuthoringSessionFence::capture()?;
    if state_store
        .read(|store| {
            check_sidecar_close_authoring(
                &close_cut, &session, store, &authority, &device_id, &realm,
            )
        })
        .is_err()
    {
        return Ok(());
    }
    let api = crate::transport::auth::authed_api_with_sync(&base_url, token, None)?;
    for (projection, control) in closes {
        let Some(track) = projection.source_track_ref.as_ref() else {
            continue;
        };
        anyhow::ensure!(
            projection.controller_account_id == authority && track.realm_id.as_str() == realm,
            "Sidecar close projection crosses its controller or source Realm"
        );
        let digest = arkret_sdk::canonical::canonical_sha256(&control)?;
        let Some(_guard) = crate::sidecar::try_begin_sidecar_submission(
            authority.principal_id.as_str(),
            track.strand_id.as_str(),
            &digest,
        ) else {
            continue;
        };
        let handle = state_store.handle();
        if crate::event_submit::retained_sidecar_control_request(
            &authority,
            &projection.realm_id,
            &projection.private_request_event_id,
            &handle,
        )
        .await?
        {
            continue;
        }
        // The retained queue lookup can suspend while another device closes
        // this exchange or the foreground account is replaced. Never author
        // the frozen proposal after either boundary has changed.
        if state_store
            .read(|store| {
                check_sidecar_close_authoring(
                    &close_cut, &session, store, &authority, &device_id, &realm,
                )
            })
            .is_err()
        {
            return Ok(());
        }
        let mut build = crate::views::secure_send::build_sidecar_exchange_control_send(
            &api,
            &state_store.handle(),
            &realm,
            &authority,
            authority.principal_id.as_str(),
            &device_id,
            projection.strand_id.as_str(),
            projection.realm_id.clone(),
            &control,
        )
        .await
        .map_err(anyhow::Error::msg)?;
        state_store.read(|store| {
            check_sidecar_close_authoring(
                &close_cut, &session, store, &authority, &device_id, &realm,
            )
        })?;
        let crate::views::secure_send::SecureWritePlan::Control(plan) = build.message_plan else {
            anyhow::bail!("Sidecar close must remain a controller control Event");
        };
        let plan_cut = close_cut.clone();
        let plan_session = session.clone();
        let plan_authority = authority.clone();
        let plan_device = device_id.clone();
        let plan_realm = realm.clone();
        // submit_secure_send awaits the sender-ratchet durability barrier
        // before invoking this plan. Recheck at that actual authoring point.
        let plan_store = state_store.clone();
        build.message_plan =
            crate::views::secure_send::SecureWritePlan::Control(Box::new(move |accepted| {
                plan_store
                    .read(|store| {
                        check_sidecar_close_authoring(
                            &plan_cut,
                            &plan_session,
                            store,
                            &plan_authority,
                            &plan_device,
                            &plan_realm,
                        )
                    })
                    .map_err(|error| error.to_string())?;
                plan(accepted)
            }));
        match crate::views::secure_send::submit_secure_send(
            context.clone(),
            &api,
            &state_store.handle(),
            build,
            &realm,
        )
        .await
        {
            crate::views::secure_send::SecureSendOutcome::Sent { .. } => {}
            crate::views::secure_send::SecureSendOutcome::MessageFailed { message } => {
                trace_private_send_stage("private_send_failed");
                anyhow::bail!(message)
            }
            crate::views::secure_send::SecureSendOutcome::MessageAuthoringFailed { .. } => {
                anyhow::bail!("Sidecar close was refused by the authoring gate")
            }
        }
    }
    Ok(())
}

fn composer_mention_nodes(
    mentions_enabled: bool,
    body: &str,
    picker: &[crate::messaging::mentions::MentionCandidate],
    principal_id: &str,
) -> Vec<MentionNode> {
    if !mentions_enabled {
        return Vec::new();
    }
    let mut mentions = parse_mention_nodes(body);
    for chip in picker {
        if mentions.iter().any(|node| {
            node.as_mention()
                .is_some_and(|mention| mention.subject_account_id == chip.subject_account_id)
        }) {
            continue;
        }
        let insert_label = chip.insert_label().to_owned();
        // 0364 D2: an Agent mention needs an explicitly selected chip carrying
        // a complete AccountId and its visible inserted text. A stale chip or
        // raw controller/slug token must not become a target.
        if chip.is_agent
            && (!chip.agent_slug_at_time.is_empty()
                || !chip.controller_handle_at_time.is_empty()
                || chip.controller_subject_account_id.is_some()
                || !body.contains(&format!("@{insert_label}")))
        {
            continue;
        }
        let parsed_handle = (!chip.is_agent)
            .then(|| crate::identity::handle::parse_user_handle(&insert_label))
            .flatten();
        let mut mention = arkret_sdk::Mention::new(chip.subject_account_id.clone())
            .with_mention_text_original(format!("@{insert_label}"));
        if !chip.display_name.trim().is_empty() {
            mention = mention.with_display_name_at_time(chip.display_name.clone());
        }
        if let Some(handle) =
            parsed_handle.and_then(|parsed| arkret_sdk::Handle::parse(&parsed.handle).ok())
        {
            mention = mention.with_handle_at_time(handle);
        }
        mentions.push(MentionNode::mention(mention));
    }
    // `@me` addresses this client's own account, which it knows in full. If
    // the local account cannot be assembled there is no subject to address and
    // no mention node is written.
    if crate::messaging::mentions::contains_self_mention_token(body)
        && let Ok(self_actor) = crate::mls_api_helpers::local_account_actor_id(principal_id)
        && let Some(self_account) = self_actor.as_account_id()
        && !mentions.iter().any(|node| {
            node.as_mention()
                .is_some_and(|mention| &mention.subject_account_id == self_account)
        })
    {
        mentions.push(MentionNode::mention(
            arkret_sdk::Mention::new(self_account.clone())
                .with_mention_text_original("@me".to_owned()),
        ));
    }
    mentions
}

#[cfg(test)]
fn chat_visible_read_receipt_should_send(
    store: &LocalStateStore,
    strand_id: &str,
    realm_id: &str,
) -> bool {
    let strand_id = strand_id.trim();
    let realm_id = realm_id.trim();
    store.read_receipt_should_send(
        (!strand_id.is_empty()).then_some(strand_id),
        (!realm_id.is_empty()).then_some(realm_id),
    )
}

fn chat_visible_read_receipt_should_display(
    store: &LocalStateStore,
    strand_id: &str,
    realm_id: &str,
) -> bool {
    let strand_id = strand_id.trim();
    let realm_id = realm_id.trim();
    store.read_receipt_should_display(
        (!strand_id.is_empty()).then_some(strand_id),
        (!realm_id.is_empty()).then_some(realm_id),
    )
}

#[cfg(test)]
mod tests;
