//! Cross-device Sidecar view-state synchronization.
use arkret_sdk::{
    AccountId, DeviceId, Hlc, RealmId, SidecarStrandContextRef, SidecarViewState, StrandId,
};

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

    fn fixture_ids() -> (AccountId, DeviceId, RealmId, StrandId) {
        let controller = AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        );
        let device = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap();
        let project =
            RealmId::new("ak:realm:AWea2MtI5dOI1LSRyI266_gQVrWUd0po0dxZiJNsH8kN").unwrap();
        let strand =
            StrandId::new("ak:strand:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1").unwrap();
        (controller, device, project, strand)
    }

    #[test]
    fn sidecar_view_state_persists_and_restores_across_devices_via_lww() {
        let (controller, dev_a, project, strand) = fixture_ids();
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
