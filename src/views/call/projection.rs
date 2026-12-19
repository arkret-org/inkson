use std::collections::{BTreeMap, BTreeSet};

use glory::prelude::*;

use super::types::CallParticipantView;
pub(super) use crate::media::rtc::current_media_governance_evidence as media_governance_evidence;
use crate::views::helpers::short_protocol_id;

pub(super) fn capture_start_available(
    store: &crate::state::LocalStateStore,
    realm: &str,
    call: &str,
    kind: arkret_sdk::RecordingCaptureKind,
) -> anyhow::Result<()> {
    let view = store
        .call_product_view(realm)
        .ok_or_else(|| anyhow::anyhow!("Capture requires a complete trusted current Call view"))?;
    let call = arkret_sdk::CallId::new(call.to_owned())?;
    crate::transport::media::capture_key(&view.scope, &call, &view.entries)?;
    let service = view.scope.realm_id().is_some_and(|id| {
        media_service_decrypts_enabled(store, realm)
            && crate::transport::media::call_capture_source(id, &call, &view.entries, kind).is_ok()
    });
    anyhow::ensure!(
        service || crate::call_media_lease::current(store, realm, call.as_str()).is_some(),
        "Capture needs the current device lease or an authorized media service"
    );
    anyhow::ensure!(
        crate::transport::media::active_capture_segments(&view.scope, &call, &view.entries, kind)?
            .is_empty(),
        "A native capture segment is already active; use its Stop action"
    );
    Ok(())
}

pub(super) fn current_capture_segment(
    store: &crate::state::LocalStateStore,
    realm: &str,
    call: &str,
    kind: arkret_sdk::RecordingCaptureKind,
) -> anyhow::Result<Option<arkret_sdk::CallRecordingId>> {
    let view = store
        .call_product_view(realm)
        .ok_or_else(|| anyhow::anyhow!("Capture segment has no complete trusted current view"))?;
    let ids = crate::transport::media::active_capture_segments(
        &view.scope,
        &arkret_sdk::CallId::new(call.to_owned())?,
        &view.entries,
        kind,
    )?;
    anyhow::ensure!(
        ids.len() <= 1,
        "Multiple native capture segments require an explicit segment selection"
    );
    Ok(ids.into_iter().next())
}

pub(super) fn current_capture_stopped(
    store: &crate::state::LocalStateStore,
    realm: &str,
    call: &str,
    segment: &arkret_sdk::CallRecordingId,
    kind: arkret_sdk::RecordingCaptureKind,
) -> anyhow::Result<bool> {
    let view = store
        .call_product_view(realm)
        .ok_or_else(|| anyhow::anyhow!("Capture Stop has no complete trusted current view"))?;
    crate::transport::media::capture_segment_is_stopped(
        &view.scope,
        &arkret_sdk::CallId::new(call.to_owned())?,
        &view.entries,
        segment,
        kind,
    )
}

pub(super) fn current_capture_artifact_status(
    store: &crate::state::LocalStateStore,
    realm: &str,
    call: &str,
    segment: &arkret_sdk::CallRecordingId,
    kind: arkret_sdk::RecordingCaptureKind,
) -> anyhow::Result<Option<arkret_sdk::CallCaptureResultStatus>> {
    let view = store
        .call_product_view(realm)
        .ok_or_else(|| anyhow::anyhow!("Capture artifact has no complete trusted current view"))?;
    let call_id = arkret_sdk::CallId::new(call.to_owned())?;
    for arkret_sdk::CurrentState::Value {
        selector, value, ..
    } in &view.entries
    {
        match (kind, selector) {
            (
                arkret_sdk::RecordingCaptureKind::Recording,
                arkret_sdk::CurrentSelector::CallRecordingArtifact {
                    call_id: c,
                    recording_id: r,
                },
            ) if c == &call_id && r == segment => {
                let current: arkret_sdk::CallRecordingArtifactCurrentValue =
                    serde_json::from_value(value.clone())?;
                return Ok(Some(current.status));
            }
            (
                arkret_sdk::RecordingCaptureKind::Transcript,
                arkret_sdk::CurrentSelector::CallTranscriptArtifact {
                    call_id: c,
                    recording_id: r,
                },
            ) if c == &call_id && r == segment => {
                let current: arkret_sdk::CallTranscriptArtifactCurrentValue =
                    serde_json::from_value(value.clone())?;
                return Ok(Some(current.status));
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Read the anchored descriptor from the same verified current view as Call state.
pub(super) fn media_service_selection(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
) -> (Vec<String>, String) {
    let descriptor = store
        .call_product_view(realm_id)
        .and_then(|view| view.media_service().ok().flatten());
    let Some(descriptor) = descriptor else {
        return (Vec::new(), String::new());
    };
    let focus = descriptor
        .foci
        .first()
        .map(|focus| focus.focus_id.to_string())
        .unwrap_or_default();
    (vec![descriptor.service_id.to_string()], focus)
}

pub(super) fn media_service_decrypts_enabled(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
) -> bool {
    store
        .current_product_view()
        .filter(|view| view.realm_id == realm_id && view.complete_cut)
        .is_some_and(|view| crate::transport::media::service_decryption_allowed(&view.entries))
}

pub(super) fn call_account_name(
    store: &crate::state::LocalStateStore,
    realm: &str,
    account: &arkret_sdk::AccountId,
) -> Option<String> {
    let actor = arkret_sdk::ActorId::account(account.clone());
    if let Some(audience) = store.confirmed_call_audience(realm) {
        return (audience.controller_account_id == *account
            || audience
                .agents()
                .iter()
                .any(|entry| &entry.agent_account_id == account))
        .then(|| crate::views::member_display::account_display_label(store, account));
    }
    let snapshot = store.load();
    let rows = crate::views::member_display::realm_member_roster(
        snapshot.realm_tree_projections.get(realm),
    );
    if let Some(row) = rows.iter().find(|row| row.actor_id == actor) {
        let display = crate::views::member_display::resolve_member_display(store, realm, row);
        if display.tier != crate::views::member_display::MemberDisplayTier::Unresolved
            || display.label != display.public_label
        {
            return Some(display.label);
        }
    } else if let Some(handle) = store
        .cached_member_handle_lookup(account, Some(realm), None)
        .and_then(|entry| entry.primary_handle)
        .and_then(|raw| crate::identity::handle::parse_user_handle(&raw))
    {
        return Some(handle.display);
    }
    let local = crate::views::member_display::account_display_label(store, account);
    if local != short_protocol_id(account.principal_id.as_str()) {
        return Some(local);
    }
    let realm = arkret_sdk::RealmId::new(realm.to_owned()).ok()?;
    crate::identity::contact_profile::current_display_name(&realm, &actor)
        .filter(|name| !name.trim().is_empty())
}

pub(crate) fn call_member_choices(
    store: &crate::state::LocalStateStore,
    realm: &str,
    own: Option<&arkret_sdk::AccountId>,
) -> Vec<(String, String)> {
    if store.verified_sidecar_inputs(realm).is_ok() {
        return store
            .confirmed_call_audience(realm)
            .into_iter()
            .flat_map(|authority| authority.desired_agents.unwrap_or_default())
            .map(|agent| {
                (
                    arkret_sdk::ActorId::account(agent.agent_account_id.clone()).to_string(),
                    crate::views::member_display::account_display_label(
                        store,
                        &agent.agent_account_id,
                    ),
                )
            })
            .collect();
    }
    let snapshot = store.load();
    let rows = crate::views::member_display::realm_member_roster(
        snapshot.realm_tree_projections.get(realm),
    );
    let joined = store
        .complete_joined_member_hint_for_realm(realm)
        .ok()
        .flatten()
        .unwrap_or_else(|| {
            crate::state::realm_membership::admission_joined_members_for_realm(store, realm)
                .iter()
                .filter_map(|id| serde_json::from_str(id).ok())
                .collect()
        });
    let rows: BTreeMap<_, _> = rows.iter().map(|row| (&row.actor_id, row)).collect();
    joined
        .into_iter()
        .filter_map(|actor| {
            let account = actor.as_account_id()?;
            if own == Some(account) {
                return None;
            }
            let label = rows
                .get(&actor)
                .map(|row| {
                    crate::views::member_display::resolve_member_display(store, realm, row).label
                })
                .unwrap_or_else(|| {
                    crate::views::member_display::account_display_label(store, account)
                });
            Some((actor.to_string(), label))
        })
        .collect()
}

pub(super) fn one_to_one_target(peer: &str, group: &str) -> Option<String> {
    match participant_list_from_input(group).as_slice() {
        [] if !peer.trim().is_empty() => Some(peer.trim().to_owned()),
        [selected] => Some(selected.clone()),
        _ => None,
    }
}

pub(super) fn participant_list_from_input(input: &str) -> Vec<String> {
    if let Ok(actors) = serde_json::from_str::<Vec<arkret_sdk::ActorId>>(input) {
        return actors
            .into_iter()
            .map(|actor| actor.to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    }
    if let Ok(actor) = serde_json::from_str::<arkret_sdk::ActorId>(input) {
        return vec![actor.to_string()];
    }
    if input.lines().all(|line| {
        line.trim().is_empty() || serde_json::from_str::<arkret_sdk::ActorId>(line).is_ok()
    }) {
        return input
            .lines()
            .filter_map(|line| serde_json::from_str::<arkret_sdk::ActorId>(line).ok())
            .map(|actor| actor.to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    }
    let mut seen = BTreeSet::new();
    input
        .split(['\n', ',', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .filter(|value| seen.insert((*value).to_owned()))
        .map(ToOwned::to_owned)
        .collect()
}

pub(super) fn call_state_participant_identities(
    state: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
) -> BTreeSet<String> {
    call_roster_participants(state, realm_id, call_id)
        .ok()
        .flatten()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|participant| {
            participant
                .participant_id
                .filter(|id| !id.trim().is_empty())
        })
        .collect()
}

/// Consume the complete verified assertion axis, never the local history tail.
pub(super) fn call_roster_participants(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
) -> anyhow::Result<Option<Vec<arkret_sdk::CallParticipant>>> {
    let Some(view) = store.call_product_view(realm_id) else {
        return Ok(None);
    };
    view.call_roster(&arkret_sdk::CallId::new(call_id.to_owned())?)
}

/// A refresh resumes only an active accepted public roster leg.
/// Resolve this authenticated full Account/device from a complete accepted roster.
pub(super) fn accepted_refresh_context(
    store: &crate::state::LocalStateStore,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    realm: &str,
    call: &str,
    focus: &str,
) -> anyhow::Result<Option<arkret_sdk::CallMediaJoinContext>> {
    let actor = arkret_sdk::ActorId::account(account.clone());
    let roster = call_roster_participants(store, realm, call)?
        .ok_or_else(|| anyhow::anyhow!("accepted Call current is not ready for media join"))?;
    for participant in roster {
        if participant.actor_id != actor
            || participant.endpoint
                != (arkret_wire::EndpointId::Device {
                    device_id: device.clone(),
                })
            || participant.focus_id.as_deref() != Some(focus)
            || participant.participant_binding.is_none()
        {
            continue;
        }
        if let Some(participant_id) = participant.participant_id {
            return Ok(Some(arkret_sdk::CallMediaJoinContext::Refresh(
                arkret_sdk::CallRefreshJoinContext {
                    kind: arkret_sdk::CallRefreshJoinKind::Refresh,
                    participant_id,
                },
            )));
        }
    }
    Ok(None)
}

/// Read the `participant_id → device_id` map from the durable
/// call roster OR-Set projection for this call. Used to build a
/// remote sender's SFrame [`FrameKeyContext`] (`media-service-binding.md` §8.1
/// binds the sender's own `(participant_id, device_id)`): when a remote
/// connects, its `device_id` is looked up here so the receiver can recompute
/// that sender's frame key from the shared MLS exporter. Entries missing either
/// field are skipped (the remote's key cannot be derived → fail-closed for that
/// one remote).
fn endpoint_identity(endpoint: &arkret_wire::EndpointId) -> String {
    match endpoint {
        arkret_wire::EndpointId::Device { device_id } => device_id.to_string(),
        arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        } => verification_method.to_string(),
    }
}
pub(super) fn call_state_participant_device_map(
    state: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for participant in call_roster_participants(state, realm_id, call_id)
        .ok()
        .flatten()
        .unwrap_or_default()
    {
        if let Some(identity) = participant.participant_id
            && !identity.trim().is_empty()
        {
            map.insert(identity, endpoint_identity(&participant.endpoint));
        }
    }
    map
}

/// Read the `actor_id -> {device_id, ...}` map from durable call state.
/// Retaining every joined endpoint per actor ensures multi-device accounts
/// (e.g. A1 + A2) are tracked independently for signaling and per-device Kick.
pub(super) fn call_state_participant_actor_devices_map(
    state: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for participant in call_roster_participants(state, realm_id, call_id)
        .ok()
        .flatten()
        .unwrap_or_default()
    {
        map.entry(participant.actor_id.to_string())
            .or_default()
            .insert(endpoint_identity(&participant.endpoint));
    }
    map
}

/// Build the MEDIA-2 expected-participant identity set from durable call
/// state, seeding the local token-exchange identity before the state sync
/// loop has replayed our own write.
pub(super) fn expected_participant_set(
    durable_identities: &BTreeSet<String>,
    local_participant_id: &str,
) -> BTreeSet<String> {
    let mut expected = durable_identities.clone();
    if !local_participant_id.trim().is_empty() {
        expected.insert(local_participant_id.to_owned());
    }
    expected
}

pub(super) fn build_roster(
    actor: &str,
    peers: &[String],
    actor_devices: &BTreeMap<String, BTreeSet<String>>,
) -> anyhow::Result<Vec<CallParticipantView>> {
    let mut ids = BTreeSet::new();
    let mut roster = Vec::new();
    for actor_id in std::iter::once(actor).chain(peers.iter().map(String::as_str)) {
        let complete = serde_json::from_str::<arkret_sdk::ActorId>(actor_id)
            .ok()
            .or_else(|| {
                crate::mls_api_helpers::account_id_from_selector(actor_id)
                    .map(arkret_sdk::ActorId::account)
            })
            .or_else(|| {
                (actor_id == actor)
                    .then(|| crate::mls_api_helpers::local_account_actor_id(actor_id).ok())
                    .flatten()
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Call participant requires a complete ActorId including its Station"
                )
            })?;
        let actor_id = complete.to_string();
        if !ids.insert(actor_id.clone()) {
            continue;
        }
        let display_name = short_protocol_id(&crate::models::actor_presentation_id(&complete));
        if let Some(devices) = actor_devices.get(&actor_id)
            && !devices.is_empty()
        {
            for device_id in devices {
                roster.push(CallParticipantView {
                    device_id: Some(device_id.clone()),
                    display_name: display_name.clone(),
                    actor_id: actor_id.clone(),
                    muted: false,
                    speaking: false,
                    screen_sharing: false,
                });
            }
        } else {
            roster.push(CallParticipantView {
                device_id: None,
                display_name,
                actor_id,
                muted: false,
                speaking: false,
                screen_sharing: false,
            });
        }
    }
    Ok(roster)
}

/// Reconcile the displayed call roster against the authoritative accepted
/// `call_roster` projection, emitting one row per `(actor_id, endpoint)` leg
/// while preserving transient local/peer media flags (`muted`, `speaking`,
/// `screen_sharing`). Returns `None` when no authoritative roster is ready yet.
pub(super) fn reconcile_authoritative_roster(
    store: &crate::state::LocalStateStore,
    realm_id: &str,
    call_id: &str,
    local_account: Option<&arkret_sdk::AccountId>,
    existing: &[CallParticipantView],
) -> Option<Vec<CallParticipantView>> {
    let entries = call_roster_participants(store, realm_id, call_id)
        .ok()
        .flatten()?;
    if entries.is_empty() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut roster = Vec::with_capacity(entries.len());
    for entry in entries {
        let actor_id = entry.actor_id.to_string();
        let device_id = endpoint_identity(&entry.endpoint);
        if !seen.insert((actor_id.clone(), device_id.clone())) {
            continue;
        }
        let prev = existing.iter().find(|row| {
            row.actor_id == actor_id
                && (row.device_id.as_deref() == Some(device_id.as_str()) || row.device_id.is_none())
        });
        let display_name = match entry.actor_id.as_account_id() {
            Some(account) if local_account == Some(account) => crate::i18n::tr("call.control.you"),
            Some(account) => call_account_name(store, realm_id, account)
                .unwrap_or_else(|| short_protocol_id(account.principal_id.as_str())),
            None => short_protocol_id(&crate::models::actor_presentation_id(&entry.actor_id)),
        };
        roster.push(CallParticipantView {
            actor_id,
            device_id: Some(device_id),
            display_name,
            muted: prev.is_some_and(|row| row.muted),
            speaking: prev.is_some_and(|row| row.speaking),
            screen_sharing: prev.is_some_and(|row| row.screen_sharing),
        });
    }
    Some(roster)
}

pub(super) fn set_local_state(
    participants: &mut Cage<Vec<CallParticipantView>>,
    actor: &str,
    device: &str,
    muted: bool,
    sharing: bool,
) {
    let Some(actor) = serde_json::from_str::<arkret_sdk::ActorId>(actor)
        .ok()
        .or_else(|| crate::mls_api_helpers::local_account_actor_id(actor).ok())
    else {
        return;
    };
    let actor_str = actor.to_string();
    let mut roster = participants.get();
    for p in &mut roster {
        if p.actor_id == actor_str
            && (p.device_id.as_deref() == Some(device) || p.device_id.is_none())
        {
            p.muted = muted;
            p.screen_sharing = sharing;
        }
    }
    {
        let next_value = roster;
        participants.revise(|value| *value = next_value);
    };
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::views::call::CallStage;

    #[test]
    fn stage_strings_stable() {
        assert_eq!(CallStage::Idle.as_str(), "idle");
        assert_eq!(CallStage::OutgoingRinging.as_str(), "ringing");
        assert_eq!(CallStage::IncomingRinging.as_str(), "ringing");
        assert_eq!(CallStage::Connecting.as_str(), "connecting");
        assert_eq!(CallStage::Active.as_str(), "active");
        assert_eq!(CallStage::Ended.as_str(), "ended");
    }

    #[test]
    fn participant_input_dedupes() {
        assert_eq!(
            participant_list_from_input(
                "ak:did_core:web:bob.example\nak:did_core:web:carol.example, ak:did_core:web:bob.example"
            ),
            vec![
                "ak:did_core:web:bob.example",
                "ak:did_core:web:carol.example"
            ]
        );
    }

    #[test]
    fn roster_keeps_complete_accounts_and_deduplicates_exact_actor() {
        let actor = |station: &str| {
            arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
                "ak:did_core:web:alice.example".parse().unwrap(),
                station.parse().unwrap(),
            ))
            .to_string()
        };
        let local = actor("ak:did_core:web:station-a.example");
        let remote = actor("ak:did_core:web:station-b.example");
        let roster =
            build_roster(&local, &[remote.clone(), local.clone()], &BTreeMap::new()).unwrap();
        assert_eq!(roster.len(), 2);
        assert_eq!(roster[0].actor_id, local);
        assert_eq!(roster[1].actor_id, remote);
        assert!(
            build_roster(
                &local,
                &["ak:did_core:web:alice.example".to_owned()],
                &BTreeMap::new()
            )
            .is_err()
        );
    }

    #[test]
    fn dialer_selects_exact_accounts_from_current_without_display_rows() {
        let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let local = crate::test_support::authority("ak:did_core:web:alice.example");
        let remote = arkret_sdk::AccountId::new(
            local.principal_id.clone(),
            "ak:did_core:web:remote.example".parse().unwrap(),
        );
        let remote_actor = arkret_sdk::ActorId::account(remote);
        let mut store = crate::state::isolated_store_for_tests("dialer-member-current");
        crate::test_support::install_complete_joined_members(
            &mut store,
            realm,
            vec![
                arkret_sdk::ActorId::account(local.clone()),
                remote_actor.clone(),
            ],
        );
        let choices = call_member_choices(&store, realm, Some(&local));
        assert_eq!(choices.len(), 1);
        assert_eq!(choices[0].0, remote_actor.to_string());
        assert_eq!(
            one_to_one_target("", &choices[0].0),
            Some(remote_actor.to_string())
        );
        assert!(
            one_to_one_target(
                "",
                &format!("{}\n{}", choices[0].0, arkret_sdk::ActorId::account(local))
            )
            .is_none()
        );
    }

    #[test]
    fn call_name_uses_the_handle_for_the_exact_account_in_the_room() {
        let realm = "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE";
        let account = crate::test_support::authority("ak:did_core:web:alice.example");
        let other = arkret_sdk::AccountId::new(
            account.principal_id.clone(),
            "ak:did_core:web:another-station.example".parse().unwrap(),
        );
        let mut store = crate::state::isolated_store_for_tests("call-name");
        store.save_member_handle_lookup(
            &account,
            Some(realm.to_owned()),
            None,
            Some("alice:local.host".to_owned()),
            1,
            None,
            None,
        );
        assert_eq!(
            call_account_name(&store, realm, &account).as_deref(),
            Some("alice:local.host")
        );
        assert_eq!(call_account_name(&store, realm, &other), None);
    }

    #[test]
    fn expected_participant_set_uses_rtc_identities() {
        let mut durable = BTreeSet::new();
        durable.insert("ak:rtc_participant:remote".to_owned());
        let expected = expected_participant_set(&durable, "ak:rtc_participant:self");
        assert!(expected.contains("ak:rtc_participant:self"));
        assert!(expected.contains("ak:rtc_participant:remote"));
        assert!(!expected.contains("did:web:alice.example"));
    }

    #[test]
    fn build_roster_emits_separate_rows_for_multi_device_account() {
        let alice = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station-a.example".parse().unwrap(),
        ))
        .to_string();
        let bob = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
            "ak:did_core:web:bob.example".parse().unwrap(),
            "ak:did_core:web:station-a.example".parse().unwrap(),
        ))
        .to_string();
        let mut devices = BTreeMap::new();
        devices.insert(
            alice.clone(),
            BTreeSet::from([
                "ak:device:alice-1".to_owned(),
                "ak:device:alice-2".to_owned(),
            ]),
        );
        let roster = build_roster(&alice, std::slice::from_ref(&bob), &devices).unwrap();
        assert_eq!(roster.len(), 3);
        let alice_devices: Vec<_> = roster
            .iter()
            .filter(|p| p.actor_id == alice)
            .map(|p| p.device_id.as_deref())
            .collect();
        assert_eq!(
            alice_devices,
            vec![Some("ak:device:alice-1"), Some("ak:device:alice-2")]
        );
        let bob_row = roster.iter().find(|p| p.actor_id == bob).unwrap();
        assert_eq!(bob_row.device_id, None);
    }
}
