//! Build complete Realm settings at an observed revision.
use arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload;

use super::TypedOperationBuilder;

/// Closed preview policy modes (`G-17`).
pub const PREVIEW_POLICY_MODES: &[&str] = &["none", "directory_card", "stripped_state"];

pub fn realm_preview_policy_set(
    realm_id: &str,
    actor: &str,
    mut update: RealmSettingsUpdatePayload,
    mode: &str,
    audiences: Vec<String>,
    fields: Vec<String>,
    reason: Option<String>,
) -> anyhow::Result<TypedOperationBuilder> {
    anyhow::ensure!(
        PREVIEW_POLICY_MODES.contains(&mode),
        "unsupported preview policy mode: {mode}"
    );
    anyhow::ensure!(
        !audiences.is_empty() && !fields.is_empty(),
        "preview policy requires audiences and fields"
    );
    let payload = arkret_sdk::PreviewPolicyPayload {
        value: arkret_sdk::PreviewPolicyPayloadValue {
            preview_kind: mode.to_owned(),
            audiences,
            fields,
            history: None,
            token: None,
        },
        reason: reason.and_then(|r| {
            let trimmed = r.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        }),
    };
    update.settings.preview_policy = payload.value;
    update.validate()?;
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RealmSettingsUpdate,
    >(realm_id, actor, update))
}

pub fn realm_asset_privacy_policy_set(
    realm_id: &str,
    actor: &str,
    mut update: RealmSettingsUpdatePayload,
    download_mode: arkret_sdk::AssetDownloadMode,
    direct_download_allowed: bool,
    client_digest_check_required: bool,
) -> anyhow::Result<TypedOperationBuilder> {
    let direct = arkret_sdk::AssetDownloadMode::Direct;
    anyhow::ensure!(
        download_mode != direct || direct_download_allowed,
        "direct mode requires explicit permission"
    );
    let mut allowed_modes = vec![download_mode];
    if direct_download_allowed && download_mode != direct {
        allowed_modes.push(direct);
    }
    let payload = arkret_sdk::RealmAssetPrivacyPolicyPayload {
        value: arkret_sdk::RealmAssetPrivacyPolicyValue {
            download_mode: Some(download_mode),
            allowed_modes,
            routing_unlinkability_required: None,
            direct_download_allowed: Some(direct_download_allowed),
            upload_ids: None,
            download_proxy_ids: None,
            ohttp_gateway_ids: None,
            max_plaintext_metadata: None,
            client_digest_check_required: Some(client_digest_check_required),
        },
    };
    update.settings.asset_privacy_policy = payload.value;
    update.validate()?;
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RealmSettingsUpdate,
    >(realm_id, actor, update))
}

pub fn realm_search_policy_set(
    realm_id: &str,
    actor: &str,
    mut update: RealmSettingsUpdatePayload,
    enabled_profile_refs: Vec<arkret_sdk::SearchProfileRef>,
    data_classes: Vec<arkret_sdk::SearchDataClass>,
) -> anyhow::Result<TypedOperationBuilder> {
    let payload = arkret_sdk::SearchPolicy {
        enabled_profile_refs,
        allowed_service_ids: Vec::new(),
        data_classes,
        index_retention_ms: None,
        revocation_behavior: Some(arkret_sdk::SearchRevocationBehavior::FailClosed),
    };
    payload.validate()?;
    update.settings.search_policy = payload;
    update.validate()?;
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RealmSettingsUpdate,
    >(realm_id, actor, update))
}

pub fn realm_media_service_set(
    realm_id: &str,
    actor: &str,
    mut update: RealmSettingsUpdatePayload,
    service_id: arkret_sdk::DidCoreId,
    focus_handle: &str,
    focus_kind: arkret_sdk::MediaBackendKind,
    token_endpoint: &str,
    connect_url: &str,
    recording_supported: bool,
    transcription_supported: bool,
) -> anyhow::Result<TypedOperationBuilder> {
    let focus_handle = arkret_sdk::NonEmptyString::new(focus_handle.trim().to_owned())
        .map_err(anyhow::Error::msg)?;
    let focus = arkret_sdk::MediaServiceFocus {
        focus_handle,
        focus_kind,
        region: None,
        token_endpoint: token_endpoint.trim().to_owned(),
        connect_url: connect_url.trim().to_owned(),
        capabilities: Default::default(),
        health_url: None,
        cascade_group: None,
    };
    let payload = arkret_sdk::RealmMediaServiceValue {
        service_id,
        modes: None,
        ice_configuration_url: None,
        foci: vec![focus],
        default_call_mode: None,
        allowed_call_modes: None,
        recording_supported: Some(recording_supported),
        transcription_supported: Some(transcription_supported),
    };
    payload.validate()?;
    update.settings.media_service = Some(payload);
    update.validate()?;
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RealmSettingsUpdate,
    >(realm_id, actor, update))
}

pub fn scope_read_receipt_policy_set(
    realm_id: &str,
    actor: &str,
    mut update: RealmSettingsUpdatePayload,
    disclosure: arkret_sdk::ReadReceiptDisclosure,
    visibility: arkret_sdk::ReadReceiptVisibility,
) -> anyhow::Result<TypedOperationBuilder> {
    let payload = arkret_sdk::ReadReceiptPolicyPayload {
        disclosure: Some(disclosure),
        visibility: Some(visibility),
    };
    payload.validate()?;
    update.settings.read_receipt_policy = payload;
    update.validate()?;
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RealmSettingsUpdate,
    >(realm_id, actor, update))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "ak:realm:AWea2MtI5dOI1LSRyI266_gQVrWUd0po0dxZiJNsH8kN";
    const ACTOR: &str = "ak:did_core:web:alice.example";

    fn current() -> RealmSettingsUpdatePayload {
        serde_json::from_value(serde_json::json!({"expected_commit_id":arkret_wire::StreamCommitId::from_digest([24;32]),"settings":{"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}}})).unwrap()
    }
    #[test]
    fn five_realm_and_scope_policies_build_closed_typed_events() {
        let preview = realm_preview_policy_set(
            REALM,
            ACTOR,
            current(),
            "directory_card",
            vec!["invited".into()],
            vec!["title".into()],
            None,
        )
        .expect("preview policy")
        .build_sdk_event("inkson")
        .expect("preview sdk event");
        assert_eq!(preview.kind(), "ak.realm.settings.update");
        assert!(
            realm_preview_policy_set(REALM, ACTOR, current(), "invalid", vec![], vec![], None)
                .is_err()
        );

        let asset = realm_asset_privacy_policy_set(
            REALM,
            ACTOR,
            current(),
            arkret_sdk::AssetDownloadMode::ProviderProxy,
            false,
            true,
        )
        .expect("asset privacy policy")
        .build_sdk_event("inkson")
        .expect("asset sdk event");
        assert_eq!(asset.kind(), "ak.realm.settings.update");

        let search = realm_search_policy_set(
            REALM,
            ACTOR,
            current(),
            vec![arkret_sdk::SearchProfileRef::ClientIndex],
            vec![arkret_sdk::SearchDataClass::EncryptedIndex],
        )
        .expect("search policy")
        .build_sdk_event("inkson")
        .expect("search sdk event");
        assert_eq!(search.kind(), "ak.realm.settings.update");
        let disabled = realm_search_policy_set(REALM, ACTOR, current(), vec![], vec![])
            .unwrap()
            .build_sdk_event("inkson")
            .unwrap();
        assert_eq!(
            disabled.intent().payload()["settings"]["search_policy"],
            serde_json::json!({
                "enabled_profile_refs": [],
                "allowed_service_ids": [],
                "data_classes": [],
                "revocation_behavior": "fail_closed"
            })
        );

        let service_id = arkret_sdk::DidCoreId::new("ak:did_core:web:media.example").unwrap();
        let media = realm_media_service_set(
            REALM,
            ACTOR,
            current(),
            service_id.clone(),
            "focus-primary",
            arkret_sdk::MediaBackendKind::Livekit,
            "https://media.example/token",
            "wss://media.example/rtc",
            true,
            false,
        )
        .expect("media service policy")
        .build_sdk_event("inkson")
        .expect("media sdk event");
        assert_eq!(media.kind(), "ak.realm.settings.update");
        assert!(
            realm_media_service_set(
                REALM,
                ACTOR,
                current(),
                service_id,
                "focus-bad",
                arkret_sdk::MediaBackendKind::Livekit,
                "http://insecure.example/token",
                "wss://media.example/rtc",
                false,
                false,
            )
            .is_err()
        );

        let receipts = scope_read_receipt_policy_set(
            REALM,
            ACTOR,
            current(),
            arkret_sdk::ReadReceiptDisclosure::Optional,
            arkret_sdk::ReadReceiptVisibility::Members,
        )
        .expect("read receipt policy")
        .build_sdk_event("inkson")
        .expect("receipts sdk event");
        assert_eq!(receipts.kind(), "ak.realm.settings.update");
    }
}
