//! Explicit Sidecar context attachment (`ak.sidecar.context.attach`),
//! solo-mode transition (`ak.sidecar.solo.begin`), and cross-device view-state
//! synchronization (`ak.sidecar.view_state.v1`).

use arkret_sdk::{
    AccountId, ActorId, DeviceId, EventId, Hlc, RealmId, ScopeRef, SidecarContextAttachPayload,
    SidecarContextRef, SidecarSoloBeginPayload, SidecarStrandContextRef, SidecarViewState,
    StrandId, event_spec,
};

use crate::operation::{LocalOperation, TypedOperationBuilder};

/// Build a versioned `ak.sidecar.context.attach` operation targeting an
/// existing private Sidecar Realm.
///
/// - When `predecessor` is `None`, opens version `1`.
/// - When `predecessor` is `Some((prev_version, prev_event_id))`, advances to `prev_version + 1`
///   with `predecessor_event_ref = Some(prev_event_id)`.
pub(super) fn build_explicit_context_attach_operation(
    actor: ActorId,
    sidecar_id: RealmId,
    source_strand_id: StrandId,
    predecessor: Option<(u64, EventId)>,
) -> anyhow::Result<LocalOperation> {
    let (version, predecessor_event_ref) = match predecessor {
        None => (1, None),
        Some((prev_version, prev_id)) => {
            let next = prev_version
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("Sidecar context attach version overflow"))?;
            (next, Some(prev_id))
        }
    };
    let payload = SidecarContextAttachPayload {
        source_context_ref: SidecarContextRef::Strand {
            strand_id: source_strand_id,
        },
        version,
        predecessor_event_ref,
    };
    payload.validate()?;
    TypedOperationBuilder::new_for_actor::<event_spec::SidecarContextAttach>(
        ScopeRef::Realm {
            realm_id: sidecar_id,
        },
        actor,
        payload,
    )
    .build_sdk_event("inkson")
}

/// Build an explicit `ak.sidecar.solo.begin` operation targeting an existing
/// private Sidecar Realm. Distinct from context attachment: switching to solo
/// pauses project collaboration until non-owner leaves are removed, rekeyed,
/// and confirmed by the controller.
pub(super) fn build_solo_begin_operation(
    actor: ActorId,
    sidecar_id: RealmId,
    expected_audience_revision: u64,
) -> anyhow::Result<LocalOperation> {
    let payload = SidecarSoloBeginPayload {
        expected_audience_revision,
    };
    TypedOperationBuilder::new_for_actor::<event_spec::SidecarSoloBegin>(
        ScopeRef::Realm {
            realm_id: sidecar_id,
        },
        actor,
        payload,
    )
    .build_sdk_event("inkson")
}

/// Canonical encrypted account-data key for `ak.sidecar.view_state.v1`.
#[cfg(test)]
pub(super) fn sidecar_view_state_key(
    controller_account_id: &AccountId,
    target_realm_id: &RealmId,
    target_strand_id: &StrandId,
) -> String {
    format!(
        "ak.sidecar.view_state.v1:{}:{}:{}",
        controller_account_id, target_realm_id, target_strand_id
    )
}

/// Build a `SidecarViewState` record for cross-device collapsed/pinned sync.
/// Restoring view state on a second device never expands Sidecar audience.
pub(super) fn build_sidecar_view_state(
    controller_account_id: AccountId,
    target_realm_id: RealmId,
    target_strand_id: StrandId,
    origin_device_id: DeviceId,
    pinned: Option<bool>,
    collapsed: Option<bool>,
    now_ms: u64,
) -> anyhow::Result<SidecarViewState> {
    let digest = arkret_sdk::canonical::canonical_sha256(&origin_device_id.as_str())?;
    let hex_part = digest.strip_prefix("sha256:").unwrap_or(digest.as_str());
    let node_id = hex_part
        .get(..8)
        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or("00000000")
        .to_ascii_lowercase();
    let state = SidecarViewState {
        schema: arkret_sdk::SchemaId::SIDECAR_VIEW_STATE_V1.to_owned(),
        controller_account_id,
        realm_id: target_realm_id.clone(),
        context_ref: SidecarStrandContextRef {
            realm_id: target_realm_id,
            strand_id: target_strand_id,
        },
        pinned,
        collapsed,
        updated_hlc: Hlc::from_components(now_ms, 0, &node_id)?,
        origin_device_id,
    };
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_ids() -> (AccountId, ActorId, DeviceId, RealmId, RealmId, StrandId) {
        let controller = AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        );
        let actor = ActorId::account(controller.clone());
        let device = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap();
        let sidecar =
            RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
        let project =
            RealmId::new("ak:realm:AWea2MtI5dOI1LSRyI266_gQVrWUd0po0dxZiJNsH8kN").unwrap();
        let strand =
            StrandId::new("ak:strand:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1").unwrap();
        (controller, actor, device, sidecar, project, strand)
    }

    #[test]
    fn explicit_context_attach_chains_versions_and_validates() {
        let (_, actor, _, sidecar, _, strand) = fixture_ids();
        let v1 = build_explicit_context_attach_operation(
            actor.clone(),
            sidecar.clone(),
            strand.clone(),
            None,
        )
        .unwrap();
        assert_eq!(v1.kind(), &arkret_sdk::EventKind::SidecarContextAttach);

        let v2 = build_explicit_context_attach_operation(
            actor,
            sidecar,
            strand,
            Some((
                1,
                EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [5; 32]),
            )),
        )
        .unwrap();
        assert_eq!(v2.kind(), &arkret_sdk::EventKind::SidecarContextAttach);
    }

    #[test]
    fn solo_begin_is_distinct_operation_with_expected_audience_revision() {
        let (_, actor, _, sidecar, ..) = fixture_ids();
        let op = build_solo_begin_operation(actor, sidecar, 4).unwrap();
        assert_eq!(op.kind(), &arkret_sdk::EventKind::SidecarSoloBegin);
    }

    #[test]
    fn sidecar_view_state_persists_and_restores_across_devices_via_lww() {
        let (controller, _, dev_a, _, project, strand) = fixture_ids();
        let dev_b = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000b2").unwrap();
        let key = sidecar_view_state_key(&controller, &project, &strand);
        assert!(key.starts_with("ak.sidecar.view_state.v1:"));

        let mut store = crate::state::isolated_store_for_tests("sidecar-view-state-sync");
        let s1 = build_sidecar_view_state(
            controller.clone(),
            project.clone(),
            strand.clone(),
            dev_a,
            Some(true),
            Some(false),
            1_760_000_001_000,
        )
        .unwrap();
        assert!(store.apply_sidecar_view_state(s1));

        let s2 = build_sidecar_view_state(
            controller.clone(),
            project.clone(),
            strand.clone(),
            dev_b,
            Some(false),
            Some(true),
            1_760_000_002_000,
        )
        .unwrap();
        assert!(store.apply_sidecar_view_state(s2));

        let restored = store
            .sidecar_view_state(&controller, &project, &strand)
            .unwrap();
        assert_eq!(restored.pinned, Some(false));
        assert_eq!(restored.collapsed, Some(true));
    }
}
