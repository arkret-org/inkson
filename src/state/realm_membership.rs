//! Accepted membership facts and claim selectors, independent of display profiles.

use std::collections::{BTreeMap, BTreeSet};

use arkret_wire::event_kind_str;
#[cfg(test)]
pub(crate) use garth::mls::membership::MembershipCompleteness;
pub(crate) use garth::mls::membership::{
    MembershipFact, ProjectedRealmMembershipHint, validated_realm_roster_entries,
};
use serde_json::Value;

use super::{LocalStateStore, RawOperationRecord};

pub(crate) fn trimmed_string(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

/// Only records whose Realm matches exactly are included; unknown ownership
/// cannot become an admission or member projection fact.
pub(crate) fn raw_operation_realm_matches_exact(
    record: &RawOperationRecord,
    realm_id: &str,
) -> bool {
    record.realm_id.as_deref().map(str::trim) == Some(realm_id.trim())
}

pub(crate) fn raw_operation_payload_kind(payload: &Value) -> Option<String> {
    trimmed_string(payload.get("kind").or_else(|| payload.get("wire_kind")))
}

pub(crate) fn raw_operation_path_string(payload: &Value, path: &[&str]) -> Option<String> {
    let mut current = payload;
    for segment in path {
        current = current.get(*segment)?;
    }
    trimmed_string(Some(current))
}

pub(crate) fn raw_operation_is_accepted_fact(payload: &Value) -> bool {
    matches!(
        raw_operation_path_string(payload, &["write_state"]).as_deref(),
        Some("synced" | "accepted")
    ) || raw_operation_path_string(payload, &["event_id"]).is_some()
        || raw_operation_path_string(payload, &["body", "event_id"]).is_some()
        || raw_operation_path_string(payload, &["payload", "event_id"]).is_some()
}

pub(crate) fn raw_operation_invite_ref(payload: &Value) -> Option<String> {
    raw_operation_path_string(payload, &["body", "invite_ref"])
        .or_else(|| raw_operation_path_string(payload, &["body", "invite_id"]))
        .or_else(|| raw_operation_path_string(payload, &["payload", "invite_ref"]))
        .or_else(|| raw_operation_path_string(payload, &["payload", "invite_id"]))
        .or_else(|| {
            trimmed_string(
                payload
                    .get("invite_ref")
                    .or_else(|| payload.get("invite_id")),
            )
        })
        .or_else(|| trimmed_string(payload.get("id")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MemberJoinKeyPackageRoute {
    pub(crate) destination_id: String,
    pub(crate) target_device_id: Option<String>,
}

pub(crate) fn claim_target_device_id(
    route: &MemberJoinKeyPackageRoute,
) -> anyhow::Result<Option<&str>> {
    route.target_device_id.as_deref().map(Some).ok_or_else(|| {
        anyhow::anyhow!(
            "accepted human invite has no exact target device from its accepted Event proof"
        )
    })
}

/// Decode the stored projection through the SDK type selected by its EventKind.
fn cached_body<T: serde::de::DeserializeOwned>(record: &RawOperationRecord) -> Option<T> {
    let body = record
        .payload
        .get("body")
        .or_else(|| record.payload.get("payload"))?;
    serde_json::from_value(body.clone()).ok()
}

pub(crate) fn raw_invite_create_invitee(payload: &Value) -> Option<String> {
    raw_invite_create_account_id(payload)
        .map(|account_id| arkret_sdk::ActorId::account(account_id).to_string())
}

pub(crate) fn raw_invite_create_account_id(payload: &Value) -> Option<arkret_sdk::AccountId> {
    [
        payload.pointer("/body/invitee_account_id"),
        payload.pointer("/payload/invitee_account_id"),
        payload.get("invitee_account_id"),
    ]
    .into_iter()
    .flatten()
    .find_map(|value| serde_json::from_value(value.clone()).ok())
}

pub(crate) fn local_invitee_by_invite_id_for_realm(
    records: &[RawOperationRecord],
    realm_id: &str,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for record in records {
        if !raw_operation_realm_matches_exact(record, realm_id) {
            continue;
        }
        let payload = &record.payload;
        if raw_operation_payload_kind(payload).as_deref() != Some(event_kind_str::INVITE_CREATE) {
            continue;
        }
        let Some(invite_id) = raw_operation_invite_ref(payload) else {
            continue;
        };
        let Some(invitee) = raw_invite_create_invitee(payload) else {
            continue;
        };
        out.insert(invite_id, invitee);
    }
    out
}

pub(crate) fn local_membership_fact_from_raw_operation(
    record: &RawOperationRecord,
    realm_id: &str,
    invitee_by_invite_id: &BTreeMap<String, String>,
) -> Option<MembershipFact> {
    if !raw_operation_realm_matches_exact(record, realm_id) {
        return None;
    }
    let payload = &record.payload;
    if !raw_operation_is_accepted_fact(payload) {
        return None;
    }
    use arkret_sdk::{EventKind, MembershipPayloadState};
    let kind = EventKind::from(raw_operation_payload_kind(payload)?);
    match kind {
        EventKind::MemberState => {
            let body = cached_body::<arkret_sdk::MembershipPayload>(record)?;
            if body.strand_id.is_some()
                || body
                    .realm_id
                    .as_ref()
                    .is_some_and(|id| id.as_str() != realm_id)
            {
                return None;
            }
            let mut profile = MembershipFact::bare(body.member_id.to_string());
            profile.membership = Some(
                match body.membership {
                    MembershipPayloadState::Join => "join",
                    MembershipPayloadState::Knock => "knock",
                    MembershipPayloadState::Leave => "leave",
                    MembershipPayloadState::Ban => "ban",
                }
                .to_owned(),
            );
            profile.invite_id = raw_operation_invite_ref(payload);
            Some(profile)
        }
        EventKind::RealmInviteLinkAccept | EventKind::InviteAccept => {
            #[derive(serde::Deserialize)]
            struct AcceptedInviteHeader {
                actor_id: arkret_sdk::ActorId,
            }
            use serde::Deserialize;
            let header = AcceptedInviteHeader::deserialize(payload).ok()?;
            let mut fact = MembershipFact::bare(header.actor_id.to_string());
            if kind == EventKind::RealmInviteLinkAccept {
                if raw_operation_path_string(payload, &["write_state"]).as_deref() != Some("synced")
                {
                    return None;
                }
                cached_body::<arkret_sdk::RealmInviteLinkAcceptPayload>(record)?;
            } else {
                let accept = cached_body::<arkret_sdk::InviteAcceptPayload>(record)?;
                if invitee_by_invite_id
                    .get(accept.invite_id.as_str())
                    .is_some_and(|id| *id != fact.actor_id)
                {
                    return None;
                }
                fact.invite_id = Some(accept.invite_id.to_string());
            }
            fact.membership = Some("join".into());
            Some(fact)
        }
        _ => None,
    }
}

/// Account-sync `members[]` is a current roster projection hint. It is more
/// suitable than the bounded raw-operation cache for reconciliation wakeups,
/// but it is not membership authority: the governance proof and server-side
/// Event auth still gate every KeyPackage claim and MLS Commit.
pub(crate) fn projected_realm_membership_hint(
    store: &LocalStateStore,
    realm_id: &str,
) -> ProjectedRealmMembershipHint {
    store.with_unoverlaid_account_fields(|state| {
        garth::mls::membership::projected_membership_hint(
            state.realm_tree_projections.get(realm_id),
        )
    })
}

pub(crate) fn accepted_membership_facts_for_realm(
    store: &LocalStateStore,
    realm_id: &str,
) -> Vec<MembershipFact> {
    store.with_unoverlaid_account_fields(|state| {
        let invitee_by_invite_id =
            local_invitee_by_invite_id_for_realm(&state.raw_operations, realm_id);
        let mut rows =
            BTreeMap::<String, (chrono::DateTime<chrono::Utc>, String, MembershipFact)>::new();
        for record in &state.raw_operations {
            if let Some(profile) =
                local_membership_fact_from_raw_operation(record, realm_id, &invitee_by_invite_id)
            {
                let actor_id = profile.actor_id.clone();
                let event_time = raw_operation_event_time(record);
                let operation_id = record.operation_id.clone();
                match rows.get(&actor_id) {
                    Some((current_time, current_operation_id, _))
                        if event_time < *current_time
                            || (event_time == *current_time
                                && operation_id.as_str() <= current_operation_id.as_str()) => {}
                    _ => {
                        rows.insert(actor_id, (event_time, operation_id, profile));
                    }
                }
            }
        }
        rows.into_values().map(|(_, _, profile)| profile).collect()
    })
}

pub(crate) fn raw_operation_event_time(
    record: &RawOperationRecord,
) -> chrono::DateTime<chrono::Utc> {
    raw_operation_path_string(&record.payload, &["created_at"])
        .and_then(|timestamp| chrono::DateTime::parse_from_rfc3339(&timestamp).ok())
        .map(|timestamp| timestamp.with_timezone(&chrono::Utc))
        .unwrap_or(record.received_at)
}

/// Admission candidates combine the positive roster hint with locally verified
/// membership state. Accepted state wins on conflict; the hint fills actors for
/// which the bounded local state-event cache has no cell and wakes reconciliation
/// when a membership-only projection arrives.
pub(crate) fn admission_joined_members_for_realm(
    store: &LocalStateStore,
    realm_id: &str,
) -> BTreeSet<String> {
    garth::mls::membership::admission_joined_members(
        projected_realm_membership_hint(store, realm_id),
        accepted_membership_facts_for_realm(store, realm_id),
    )
}

pub(crate) fn principal_core_key(value: &str) -> Option<String> {
    crate::mls_api_helpers::principal_core_id(value)
        .ok()
        .map(|id| id.as_str().to_owned())
}

pub(crate) fn is_local_account_actor(actor_key: &str, principal: &str) -> bool {
    serde_json::from_str::<arkret_sdk::ActorId>(actor_key)
        .ok()
        .zip(crate::mls_api_helpers::local_account_actor_id(principal).ok())
        .is_some_and(|(actor, local)| actor == local)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_roster_keeps_first_duplicate_and_rejects_display_only_rows() {
        let actor = json!({"kind":"account", "account_id":{
            "principal_id":"ak:did_core:web:bob.example",
            "station_id":"ak:did_core:web:principal.example"
        }});
        let projection = json!({"member_roster_entries":[
            {"actor_id":actor, "membership":"knock"},
            {"actor_id":actor, "membership":"join"},
            {"actor_id":actor, "membership":"leave"},
            {"actor_id":actor, "membership":"join", "display_name":"untrusted"}
        ]});
        let entries = validated_realm_roster_entries(Some(&projection));
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].membership,
            arkret_sdk::sync::MemberRosterMembership::Knock
        );
    }

    #[test]
    fn roster_disclosure_failure_cannot_become_an_admission_hint() {
        let projection = json!({"member_roster_entries":[{
            "actor_id":{"kind":"account", "account_id":{
                "principal_id":"ak:did_core:web:bob.example",
                "station_id":"ak:did_core:web:principal.example"
            }},
            "membership":"join", "handle_claims_limited":false
        }]});
        assert!(validated_realm_roster_entries(Some(&projection)).is_empty());
    }
}
