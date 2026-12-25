#![cfg(not(target_arch = "wasm32"))]

use inkson::account_data::{
    ContactRemark, RealmRemark, contact_remark_account_data_key, realm_remark_account_data_key,
};
use inkson::api_error::{TransportClientError, decode_arkret_error, is_auth_expired_error};
use inkson::config::{ClientConfig, LocalConfigStore};
use inkson::models::{
    missing_event_envelope_write_requirements, missing_v1_station_requirements,
    service_supports_event_envelope_write_plane,
};
use inkson::operation::TypedOperationBuilder;

// This shared fixture module also serves tests that exercise WebVH and
// snapshot signatures; this binary uses only its accepted Event fixtures.
#[allow(dead_code)]
#[path = "../src/test_support/committed_event.rs"]
mod committed_event;
mod common;
use inkson::push::validate_blind_wakeup_payload;
use reqwest::StatusCode;
use serde_json::json;

fn parse_server_description(
    value: serde_json::Value,
) -> anyhow::Result<inkson::models::ServiceDescribe> {
    let describe: inkson::models::ServiceDescribe = serde_json::from_value(value)?;
    describe.validate()?;
    Ok(describe)
}

fn service_resolution(did: &str) -> serde_json::Value {
    json!({
        "did": did,
        "method_history_head": "sha256:fixture",
        "version_id": "fixture-v1"
    })
}

fn station_identity(host: &str) -> (arkret_sdk::DidCoreId, serde_json::Value) {
    let station = arkret_test_kit::service_identity::ServiceIdentityFixture::webvh(
        &format!("https://{host}/").parse().unwrap(),
        73,
        [73; 32],
        "station-key",
        "2020-01-01T00:00:00Z".parse().unwrap(),
        "2020-01-01T00:01:00Z".parse().unwrap(),
    )
    .unwrap();
    let projection = station.resolution.projection().unwrap();
    let resolution = json!({
        "did": station.resolution.normalized_did_document.to_w3c().unwrap().id,
        "method_history_head": projection.method_history_head,
        "version_id": projection.version_id
    });
    (station.service_id, resolution)
}

fn station_authentication(origin: &str) -> serde_json::Value {
    json!({
        "account_authority": {
            "origin": origin,
            "gate_account_base_url": format!("{origin}/_arkret/gate/account")
        },
        "methods": [{
            "method": "oidc",
            "issuer_uri": origin,
            "openid_configuration_url": format!("{origin}/.well-known/openid-configuration"),
            "client_id": "inkson-server-contract",
            "grant_exchange": {"kind": "account_handoff"}
        }]
    })
}

fn public_realm_entry(
    realm_id: &str,
    display_name: &str,
    summary: Option<&str>,
) -> arkret_models_discovery::PublicRealmDirectoryEntry {
    let entry = arkret_models_discovery::PublicRealmDirectoryEntry {
        realm_id: arkret_sdk::RealmId::new(realm_id).unwrap(),
        public_metadata: arkret_models_discovery::PublicRealmMetadata {
            display_name: display_name.to_owned(),
            summary: summary.map(str::to_owned),
            public_locator: Some("https://server.local/_arkret".to_owned()),
            avatar_blob_ref: None,
        },
        indexed_at: "2026-05-30T00:00:00Z".parse().unwrap(),
        expires_at: "2026-06-01T00:00:00Z".parse().unwrap(),
    };
    entry.validate().expect("closed public Directory entry");
    entry
}

fn problem_bytes(status: StatusCode, code: &str, detail: &str) -> Vec<u8> {
    serde_json::to_vec(
        &arkret_sdk::Problem::new(code, status.as_u16(), detail)
            .with_instance("ak:request:server-contract"),
    )
    .unwrap()
}

#[test]
fn inkson_accepts_server_contract_payloads() {
    let (station_id, station_resolution) = station_identity("server.local");
    let describe = parse_server_description(json!({
        "service_id": station_id,
        "service_resolution": station_resolution,
        "trust_domain": "ak:trust_domain:server.local",
        "service_kind": "station",
        "protocol_version": "1.0",
        "supported_profiles": ["ak.profile.core_event_store.v1"],
        "supported_operation_bundles": [
            "ak.operation_bundle.station.core_base.v1"
        ],
        "transport_bindings": [{
            "kind": "http_json",
            "base_url": "https://server.local/_arkret",
            "extension_profile_required": null
        }],
        "supported_features": [],
        "authentication_metadata": station_authentication("https://server.local"),
        "limits": {},
        "rate_limit_policy": {"policy_tag": "1", "entries": []},
        "plaintext_visibility": {"data_classes": [], "max_visibility": "none"},
        "verified_profiles": [],
        "interop_surfaces": [],
        "development_only": true,
    }))
    .unwrap();
    describe.validate().expect("formal Station ServiceDescribe");
    assert_eq!(describe.service_kind, arkret_sdk::ServiceKind::Station);
    assert!(
        describe.supports_operation(
            arkret_sdk::ServiceOperationId::SelfAuthzEffectiveGrantReadResolveV1
        )
    );
    assert_eq!(
        describe.transport_bindings[0].base_url(),
        "https://server.local/_arkret"
    );

    let mut identity = describe.clone();
    identity.service_kind = arkret_sdk::ServiceKind::IdentityRegistry;
    identity.supported_operation_bundles = Vec::new();
    identity
        .validate()
        .expect("identity describe uses canonical ServiceDescribe");

    let resolved_identity: inkson::models::IdentityResolveResponseBody =
        serde_json::from_value(json!({
            "did_document": {
                "id": "did:web:alice.example"
            },
            "sequence": 0,
            "receipts": []
        }))
        .unwrap();
    assert_eq!(
        resolved_identity.did_document.id.as_str(),
        "did:web:alice.example"
    );

    let sync_describe: arkret_sdk::ServiceDescribe = serde_json::from_value(json!({
        "service_id": station_id,
        "service_resolution": station_resolution,
        "trust_domain": "ak:trust_domain:server.local",
        "service_kind": "station",
        "protocol_version": "1.0",
        "supported_profiles": ["ak.profile.minimal_client.v1"],
        "supported_operation_bundles": [
            "ak.operation_bundle.station.core_base.v1"
        ],
        "transport_bindings": [{
            "kind": "http_json",
            "base_url": "https://server.local/_arkret",
            "extension_profile_required": null
        }],
        "supported_features": [],
        "authentication_metadata": station_authentication("https://server.local"),
        "limits": {},
        "rate_limit_policy": {"policy_tag": "1", "entries": []},
        "plaintext_visibility": {"data_classes": [], "max_visibility": "none"},
        "verified_profiles": [],
        "interop_surfaces": [],
        "development_only": false
    }))
    .unwrap();
    sync_describe
        .validate()
        .expect("formal sync Station ServiceDescribe");
    assert!(
        sync_describe
            .supported_profiles
            .contains(&"ak.profile.minimal_client.v1".to_owned())
    );

    let frame: arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame =
        serde_json::from_value(json!({
            "kind": "delta",
            "cursor": "ak:cursor:Y29udHJhY3Qtc3luYw",
            "realms_page": {
                "ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk": {
                    "committed_events": []
                }
            }
        }))
        .unwrap();
    frame.validate().expect("formal account delta frame");
    let sync = inkson::models::AccountSyncStep::from_frame(
        "ak:cursor:Y29udHJhY3Qtc3luYw".to_owned(),
        &frame,
    )
    .unwrap();
    assert!(
        sync.realm_projections
            .contains_key("ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk")
    );

    let directory: inkson::models::ServiceDescribe = serde_json::from_value(json!({
        "service_id": "ak:did_core:web:server.local",
        "service_resolution": service_resolution("did:web:server.local"),
        "trust_domain": "ak:trust_domain:server.local",
        "service_kind": "directory_service",
        "protocol_version": "1.0",
        "supported_profiles": [],
        "supported_operation_bundles": [
            "ak.operation_bundle.directory_service.public_read.v1"
        ],
        "transport_bindings": [{
            "kind": "http_json",
            "base_url": "https://directory.local/_arkret/find/directory",
            "extension_profile_required": null
        }],
        "supported_features": [],
        "authentication_metadata": {},
        "limits": {},
        "plaintext_visibility": {},
        "rate_limit_policy": {"policy_tag": "1", "entries": []},
        "verified_profiles": [],
        "interop_surfaces": [],
        "development_only": false,
        "resource_kinds": ["realm"]
    }))
    .unwrap();
    directory
        .validate()
        .expect("formal Directory ServiceDescribe");
    assert_eq!(
        directory.service_kind,
        arkret_sdk::ServiceKind::DirectoryService
    );

    // `EffectiveGrantSnapshot` is the SDK authoritative wire type. Every row binds the
    // canonical grant and its exact current-state revision atomically.
    let grants: inkson::models::EffectiveGrantSnapshot = serde_json::from_value(json!({
        "grants": [{
            "grant": {
                "id": "ak:grant:AfpU2UOijpNUdGOoAgQdaqV0xwreLXwLE3yXXHvB6n7X",
                "schema": arkret_wire::SchemaId::CAPABILITY_V1,
                "realm_id": "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
                "issuer_actor_id": {
                    "kind": "account",
                    "account_id": {
                        "principal_id": "ak:did_core:web:server.local",
                        "station_id": "ak:did_core:web:server.local"
                    }
                },
                "subject": {
                    "kind": "account",
                    "account_id": {
                        "principal_id": "ak:did_core:web:alice.example",
                        "station_id": "ak:did_core:web:server.local"
                    }
                },
                "issuer_authority_refs": [{
                    "kind": "realm_root",
                    "realm_id": "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
                    "authority_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                    "authority_generation": "0"
                }],
                "authority_depth": 1,
                "authority_root_ref": {
                    "kind": "realm_root",
                    "realm_id": "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-",
                    "authority_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                    "authority_generation": "0"
                },
                "actions": ["ak.message.create"],
                "status": "active",
                "resources": [
                    {"kind": "realm", "realm_id": "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-"}
                ],
                "issued_at": "2026-04-28T12:00:00.000Z"
            },
            "revision": {
                "commit_id": arkret_wire::StreamCommitId::from_digest([0x52; 32]),
                "stream_position": 2
            }
        }],
        "state_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "evaluated_at": "2026-04-28T12:00:00.000Z",
        "has_more": false
    }))
    .unwrap();
    assert_eq!(grants.grants.len(), 1);
    assert_eq!(grants.grants[0].grant.issuer_authority_refs.len(), 1);
    assert_eq!(grants.grants[0].revision.stream_position, 2);

    let push: inkson::models::PushRegisterDeviceResponseBody = serde_json::from_value(json!({
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "push_registration_handle": "registration-test-inkson-alice",
        "revision": "1",
        "accepted_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
    }))
    .unwrap();
    assert_eq!(
        push.push_registration_handle.as_str(),
        "registration-test-inkson-alice"
    );

    let ok: inkson::models::AcknowledgementResponseBody =
        serde_json::from_value(json!({"ok": true})).unwrap();
    assert!(ok.ok);

    // The content-addressed `blob_ref` is the sole carrier of the content
    // digest. The closed upload outcome has no separate receipt or digest.
    let blob_digest = format!("sha256:{}", "ab".repeat(32));
    let expected_blob_ref = arkret_sdk::BlobRef::from_sha256([0xab; 32]);
    let blob: inkson::models::BlobUploadResponseBody = serde_json::from_value(json!({
        "blob_ref": expected_blob_ref.as_str(),
        "size_bytes": 23,
        "media_type": "application/octet-stream"
    }))
    .unwrap();
    assert_eq!(blob.size_bytes, 23);
    assert_eq!(blob.blob_ref, expected_blob_ref);
    assert!(
        serde_json::from_value::<inkson::models::BlobUploadResponseBody>(json!({
            "blob_ref": expected_blob_ref.as_str(),
            "size_bytes": 23,
            "content_digest": blob_digest
        }))
        .is_err()
    );

    let error = decode_arkret_error(
        StatusCode::CONFLICT,
        &problem_bytes(StatusCode::CONFLICT, "conflict", "revision mismatch"),
    );
    assert_eq!(error.diagnostic_code(), "conflict");
    assert_eq!(error.detail, "revision mismatch");
}

#[test]
fn current_submit_outcome_binds_a_verified_event_and_commit() {
    let accepted = committed_event::verified_realm_item(
        arkret_sdk::RealmId::new("ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk").unwrap(),
        arkret_sdk::EventKind::MessageCreate.as_str(),
        json!({
            "strand_id": "ak:strand:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg",
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "accepted message"}
        }),
    );
    let request = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(accepted.event.clone()),
    );
    let response =
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
            arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: accepted.commit.clone(),
            },
        );
    response
        .validate_for_request(&request)
        .expect("formal accepted outcome binds submitted Event");
    let decoded: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody =
        serde_json::from_value(serde_json::to_value(response).unwrap()).unwrap();
    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
        arkret_wire::AuthoritySubmitResponseBody::Accepted { status, commit },
    ) = decoded
    else {
        panic!("ordinary Event must have a single accepted commit")
    };
    assert_eq!(status, arkret_wire::AuthorityCommitStatus::Committed);
    assert_eq!(commit.event_ref, accepted.event.event_id);
    assert_eq!(commit.stream_position, 1);
    let submit = inkson::models::EventSubmissionProgress::committed(
        accepted.event.event_id.to_string(),
        commit.clone(),
    );
    assert_eq!(submit.status, garth::SendQueueStatus::Committed);
    assert_eq!(submit.event_id, accepted.event.event_id.to_string());
    assert_eq!(submit.commit.as_ref(), Some(&commit));
}

#[test]
fn current_to_device_outcome_retains_exact_delivery_coordinates() {
    let principal_id = arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
    let device_id =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000000".to_owned())
            .unwrap();
    let device_message_id = arkret_sdk::DeviceMessageId::new_v7_at(1_760_000_000_000);
    let delivered_row = arkret_models_kernel::device_messages::DeviceMessageDeliveredEntry {
        device_message_id: device_message_id.clone(),
        status: arkret_models_kernel::device_messages::DeviceMessageDeliveredStatus::Delivered,
    };
    let sent = inkson::models::DeviceMessagesSendResponseBody {
        delivered: std::collections::BTreeMap::from([(
            principal_id.clone(),
            std::collections::BTreeMap::from([(device_id.clone(), delivered_row)]),
        )]),
        unknown_devices: std::collections::BTreeMap::new(),
    };
    let device_send: inkson::models::DeviceMessagesSendResponseBody =
        serde_json::from_value(serde_json::to_value(sent).unwrap()).unwrap();
    let delivered = &device_send.delivered[&principal_id][&device_id];
    assert_eq!(delivered.device_message_id, device_message_id);
    assert_eq!(
        delivered.status,
        arkret_models_kernel::device_messages::DeviceMessageDeliveredStatus::Delivered
    );
    assert!(device_send.unknown_devices.is_empty());

    let received = inkson::models::DeviceMessagesGetResponseBody {
        deliveries: vec![],
        acknowledgement_token: None,
        next_cursor: Some("ak:cursor:device-messages".to_owned()),
        has_more: false,
        lost: None,
    };
    let device_receive: inkson::models::DeviceMessagesGetResponseBody =
        serde_json::from_value(serde_json::to_value(received).unwrap()).unwrap();
    assert!(device_receive.deliveries.is_empty());
    assert_eq!(device_receive.lost, None);
    assert!(!device_receive.has_more);
}

#[test]
fn directory_preview_and_join_locator_keep_separate_authority_boundaries() {
    let realm_id = "ak:realm:AZQnaSleDidYaYIvfwYy3au5gnd_DSinxyUHEl7ewtxk";
    let resolved: inkson::models::PublicRealmDirectoryEntry = public_realm_entry(
        realm_id,
        "Arkret Demo Realm",
        Some("Shared demo Realm served by server"),
    );
    assert_eq!(resolved.public_metadata.display_name, "Arkret Demo Realm");
    assert_eq!(
        resolved.public_metadata.summary.as_deref(),
        Some("Shared demo Realm served by server")
    );

    // Directory only supplies public metadata. The join flow carries an
    // untrusted locator and receives the join rule from an authority preview.
    let target = arkret_sdk::RealmJoinTarget {
        realm_id: resolved.realm_id.clone(),
        invite_id: None,
        authority_locator_hints: vec![arkret_sdk::RealmJoinCandidate {
            service_kind: arkret_sdk::RealmJoinCandidateServiceKind::Station,
            service_id: arkret_sdk::DidCoreId::new("ak:did_core:web:server.local").unwrap(),
            endpoint_url: Some("https://server.local/_arkret".to_owned()),
            source: arkret_sdk::AuthorityLocatorSource::Directory,
        }],

        realm_invite_link_id: None,
    };
    target.validate().expect("closed join locator target");
    assert_eq!(
        target.authority_locator_hints[0].service_id.as_str(),
        "ak:did_core:web:server.local"
    );
    let preview = arkret_sdk::RealmPublicPreview {
        realm_id: target.realm_id.clone(),
        join_rule: arkret_sdk::JoinRule::Public,
        history_access: arkret_sdk::HistoryAccess::SinceJoin,
        governance_generation: 0,
        display_name: Some(resolved.public_metadata.display_name.clone()),
        mls_activated: false,
    };
    assert_eq!(preview.join_rule, arkret_sdk::JoinRule::Public);
    assert_eq!(preview.realm_id, resolved.realm_id);
}

#[test]
fn server_description_gates_event_envelope_write_plane() {
    let (station_id, station_resolution) = station_identity("coland.local");
    let events_ready = parse_server_description(json!({
        "service_id": station_id,
        "service_resolution": station_resolution,
        "trust_domain": "ak:trust_domain:coland.local",
        "service_kind": "station",
        "protocol_version": "1.0",
        "supported_profiles": [
            "ak.profile.core_event_store.v1",
            "ak.profile.station_events_api.v1"
        ],
        "supported_operation_bundles": [
            "ak.operation_bundle.station.core_base.v1"
        ],
        "transport_bindings": [{
            "kind": "http_json",
            "base_url": "https://coland.local/_arkret",
            "extension_profile_required": null
        }],
        "supported_features": [],
        "authentication_metadata": station_authentication("https://coland.local"),
        "limits": {},
        "rate_limit_policy": {"policy_tag": "1", "entries": []},
        "plaintext_visibility": {"data_classes": [], "max_visibility": "none"},
        "verified_profiles": [],
        "interop_surfaces": [],
        "development_only": true,
    }))
    .unwrap();
    assert!(service_supports_event_envelope_write_plane(&events_ready));
    assert!(missing_v1_station_requirements(&events_ready).is_empty());
    assert!(missing_event_envelope_write_requirements(&events_ready).is_empty());

    // `service-describe.schema.json` closes the interop-surface object
    // (`additionalProperties: false`) precisely so a product-private route root
    // cannot be smuggled in through extension keys, so the free-form
    // `base_path` / `status` members the pre-v1 fixture attached no longer
    // exist. `notes` is the one free-text member left.
    let external_interop_surface = serde_json::to_value(
        arkret_sdk::InteropSurfaceEntry::external_interop("external_mimi_provider")
            .with_notes("external interop surfaces must not redefine station routes"),
    )
    .unwrap();
    let (station_id, station_resolution) = station_identity("local.host");
    let described_with_external_interop_surface = parse_server_description(json!({
        "service_id": station_id,
        "service_resolution": station_resolution,
        "trust_domain": "ak:trust_domain:local.host",
        "service_kind": "station",
        "protocol_version": "1.0",
        "supported_profiles": [
            "ak.profile.core_event_store.v1",
            "ak.profile.station_events_api.v1"
        ],
        "supported_operation_bundles": [
            "ak.operation_bundle.station.core_base.v1"
        ],
        "transport_bindings": [{
            "kind": "http_json",
            "base_url": "https://local.host/_arkret",
            "extension_profile_required": null
        }],
        "supported_features": [],
        "authentication_metadata": station_authentication("https://local.host"),
        "limits": {},
        "rate_limit_policy": {"policy_tag": "1", "entries": []},
        "plaintext_visibility": {"data_classes": [], "max_visibility": "none"},
        "verified_profiles": [],
        "interop_surfaces": [external_interop_surface],
        "development_only": true,
    }))
    .unwrap();
    assert_eq!(
        described_with_external_interop_surface.interop_surfaces[0].name,
        "external_mimi_provider"
    );
    // And the closure is load-bearing: an entry that carries its own route root
    // as an extension key MUST NOT parse.
    assert!(
        serde_json::from_value::<arkret_sdk::InteropSurfaceEntry>(json!({
            "name": "external_mimi_provider",
            "kind": "external_interop",
            "base_path": "https://mimi.example.com/_arkret/open/mimi"
        }))
        .is_err()
    );

    // A partial describe payload now fails to deserialize at all —
    // the SDK type is strict per `service-describe.schema.json`, so inkson
    // can no longer accept a stripped-down describe and flag it post-hoc.
    // This is the spec-correct fail-closed behaviour for v1.
    assert!(
        parse_server_description(json!({
            "service_id": "ak:did_core:web:minimal.local",
            "service_kind": "station",
            "protocol_version": "1.0",
            "supported_profiles": [],
            "supported_operation_bundles": [
                "ak.operation_bundle.station.websocket.v1"
            ],
            "supported_features": []
        }))
        .is_err()
    );

    // A complete payload that still omits the event write requirements is
    // accepted by the SDK parser but flagged by the inkson helpers.
    let (station_id, station_resolution) = station_identity("minimal.local");
    let events_missing = parse_server_description(json!({
        "service_id": station_id,
        "service_resolution": station_resolution,
        "trust_domain": "ak:trust_domain:minimal.local",
        "service_kind": "station",
        "protocol_version": "1.0",
        "supported_profiles": [],
        "supported_operation_bundles": [
            "ak.operation_bundle.station.device_pairing_handoff_read.v1",
        ],
        "transport_bindings": [{
            "kind": "http_json",
            "base_url": "https://minimal.local/_arkret",
            "extension_profile_required": null
        }],
        "supported_features": [],
        "authentication_metadata": station_authentication("https://minimal.local"),
        "limits": {},
        "rate_limit_policy": {"policy_tag": "1", "entries": []},
        "plaintext_visibility": {"data_classes": [], "max_visibility": "none"},
        "verified_profiles": [],
        "interop_surfaces": [],
        "development_only": true,
    }))
    .unwrap();
    assert!(!service_supports_event_envelope_write_plane(
        &events_missing
    ));
    assert_eq!(
        missing_event_envelope_write_requirements(&events_missing),
        vec![
            "ak.profile.core_event_store.v1",
            "ak.self.events.command.submit.v1"
        ]
    );
    // `plaintext_visibility` is now present + non-null, so it falls out of
    // the missing list; only the event write requirements remain.
    assert_eq!(
        missing_v1_station_requirements(&events_missing),
        vec![
            "ak.profile.core_event_store.v1",
            "ak.self.events.command.submit.v1",
        ]
    );
}

#[test]
fn inkson_accepts_v1_sync_buckets_and_subscribe_ndjson_contract() {
    // The account frame carries Realm entries keyed by Realm id, while the
    // independent committed-event subscription owns its cursor controls.
    let frame: arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame =
        serde_json::from_value(json!({
            "kind": "delta",
            "cursor": "ak:cursor:djEtYnVja2V0",
            "realms_page": {
                "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-": {
                    "committed_events": []
                }
            },
            "device_lists": {"changed_ids": [], "left_ids": []},
            "notifications": {"deltas": []}
        }))
        .unwrap();
    frame.validate().expect("formal account delta frame");
    let sync =
        inkson::models::AccountSyncStep::from_frame("ak:cursor:djEtYnVja2V0".to_owned(), &frame)
            .unwrap();
    assert_eq!(sync.cursor, "ak:cursor:djEtYnVja2V0");
    assert!(
        sync.realm_projections
            .contains_key("ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-")
    );
    assert!(frame.to_device.is_none());
    assert!(frame.account_data.is_none());
    assert!(
        frame
            .notifications
            .as_ref()
            .is_some_and(|items| items.items.is_empty())
    );

    use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
        CommittedEventSubscribeFrame, CommittedEventSubscribeFrameKind,
    };
    let frames = [
        r#"{"kind":"heartbeat"}"#,
        r#"{"kind":"checkpoint","cursor":"ak:cursor:frontier"}"#,
        r#"{"kind":"catchup_complete","cursor":"ak:cursor:live"}"#,
    ]
    .into_iter()
    .map(|line| {
        CommittedEventSubscribeFrame::from_ndjson_line(line)
            .unwrap()
            .unwrap()
    })
    .collect::<Vec<_>>();
    assert_eq!(frames[0].kind, CommittedEventSubscribeFrameKind::Heartbeat);
    assert_eq!(frames[1].kind, CommittedEventSubscribeFrameKind::Checkpoint);
    assert_eq!(frames[1].cursor.as_deref(), Some("ak:cursor:frontier"));
    assert_eq!(
        frames[2].kind,
        CommittedEventSubscribeFrameKind::CatchupComplete
    );
    assert_eq!(frames[2].cursor.as_deref(), Some("ak:cursor:live"));
}

#[test]
fn account_data_canonical_contact_and_realm_remark_keys_contract() {
    assert_eq!(
        realm_remark_account_data_key("ak:realm:AWBsC7hBNqnZ5M_TybXfFGKJokXyNzSLp3vORrEQnNLE"),
        "ak.contacts.realm.ak:realm:AWBsC7hBNqnZ5M_TybXfFGKJokXyNzSLp3vORrEQnNLE"
    );
    let namespace_key: Vec<u8> = (0u8..=31).collect();
    let principal_id = arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
    assert_eq!(
        contact_remark_account_data_key(&namespace_key, &principal_id).unwrap(),
        "ak.contacts.actor.pD0U2utjPMaXROrStCFHbCtquoTSVsA7mo9nVniePkY"
    );
}

#[test]
fn local_remarks_do_not_leak_into_event_push_search_log_or_directory_surfaces() {
    inkson::operation::set_authoring_station_id(Some(
        arkret_sdk::DidCoreId::new("ak:did_core:web:server.local").unwrap(),
    ));
    fn assert_no_secret<T: serde::Serialize>(label: &str, value: &T, secret: &str) {
        let wire = serde_json::to_string(value).unwrap();
        assert!(
            !wire.contains(secret),
            "{label} leaked private remark secret: {wire}"
        );
    }

    let secret = "Alice from Ops Private";
    let contact_remark = ContactRemark::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        secret,
        arkret_canonical::Timestamp::now(),
    );
    assert_eq!(
        contact_remark.petname.as_option().map(String::as_str),
        Some(secret)
    );
    let realm_id = "ak:realm:ATEG2QCavtpxeXB5vkEeQqzkPjtieb9NlGtUvdteawYZ";
    let mut realm_remark = RealmRemark::new(
        arkret_sdk::RealmId::new(realm_id.to_owned()).unwrap(),
        arkret_canonical::Timestamp::now(),
    );
    realm_remark.local_name = secret.to_owned().into();

    let event = TypedOperationBuilder::new::<arkret_sdk::event_spec::MessageCreate>(
        realm_id,
        "did:web:local.example",
        arkret_sdk::MessageCreatePayload::with_content(
            arkret_sdk::StrandId::new(
                "ak:strand:ATNFZ7OyO1sA-yc6npfN39mg4TRii1-srFlAECgEuwdk".to_owned(),
            )
            .unwrap(),
            "discussion",
            arkret_sdk::ContentBlock::text("hello"),
        ),
    )
    .build("contract-test");
    // The leak check runs over what actually leaves the device, which is the
    // authored envelope.
    assert_no_secret("event", &common::author(event), secret);

    let blind_push = json!({
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "wakeup_kind": "message"
    });
    validate_blind_wakeup_payload(&blind_push).unwrap();
    validate_blind_wakeup_payload(&json!({"local_name": secret}))
        .expect_err("blind push must reject local remark fields");
    validate_blind_wakeup_payload(&json!({"petname": secret}))
        .expect_err("blind push must reject contact petnames");

    let search = inkson::models::IndexSearchView {
        query: "hello".to_owned(),
        results: vec![json!({
            "kind": "message",
            "space_id": "ak:space:contract",
            "actor_id": "ak:did_core:web:alice.example",
            "content": {"body": "hello"}
        })],
        next_cursor: None,
    };
    assert_no_secret("search", &search, secret);

    let directory = arkret_models_discovery::DirectoryRealmSearchResponseBody {
        realms: vec![public_realm_entry(
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            "Contract Realm",
            Some("Public description"),
        )],
        next_cursor: None,
        has_more: false,
    };
    directory.validate().unwrap();
    assert_no_secret("directory", &directory, secret);
}

#[test]
fn inkson_config_store_preserves_signed_out_state_without_placeholder_identity() {
    let mut store = LocalConfigStore::default();
    let config = ClientConfig::default();

    store.save(config.clone());

    let loaded = store.load();
    assert!(loaded.active_account.is_none());
    assert!(loaded.session_credential.is_empty());
}

// (Move/Seal pipeline tests removed — all writes now go through
// ak.self.events.command.submit.v1; the EventSubmissionProgress decoder is exercised by
// coland's own integration tests and the arkret fixtures.)

/// Regression: `is_auth_expired_error` MUST treat a bare 401
/// (server returned 401 with no parseable error envelope, e.g. a
/// reverse-proxy injected HTML page) as a *transient*
/// denial — not as session death. Otherwise a brief upstream hiccup
/// wipes the user's persisted session and forces a fresh sign-in.
#[test]
fn bare_401_does_not_count_as_session_loss() {
    let bare: anyhow::Error = TransportClientError {
        status: StatusCode::UNAUTHORIZED,
        error: decode_arkret_error(StatusCode::UNAUTHORIZED, b""),
    }
    .into();
    assert!(!is_auth_expired_error(&bare));

    // A 401 with an unrelated error code (e.g. rate-limit / policy_denied
    // wrapped at the 401 layer) must also stay transient. Only explicit
    // session-death codes from the spec — auth_expired / unauthenticated /
    // soft_logged_out —
    // should drop the session.
    for code in ["auth_expired", "unauthenticated", "soft_logged_out"] {
        let body = problem_bytes(StatusCode::UNAUTHORIZED, code, "unknown token");
        let envelope: anyhow::Error = TransportClientError {
            status: StatusCode::UNAUTHORIZED,
            error: decode_arkret_error(StatusCode::UNAUTHORIZED, &body),
        }
        .into();
        assert!(
            is_auth_expired_error(&envelope),
            "code {code} should be classified as expired"
        );
    }

    let unrelated: anyhow::Error = TransportClientError {
        status: StatusCode::UNAUTHORIZED,
        error: decode_arkret_error(
            StatusCode::UNAUTHORIZED,
            &problem_bytes(StatusCode::UNAUTHORIZED, "rate_limited", "slow down"),
        ),
    }
    .into();
    assert!(!is_auth_expired_error(&unrelated));
}

/// Regression: `decode_arkret_error` accepts the single canonical Problem
/// shape and synthesises a stable `http_status` envelope when it does not
/// match. A regression here silently degrades every error message in the UI.
#[test]
fn decoder_handles_problem_and_non_problem() {
    let problem = serde_json::to_vec(
        &arkret_sdk::Problem::new(
            "conflict",
            StatusCode::CONFLICT.as_u16(),
            "revision mismatch",
        )
        .with_instance("ak:request:server-contract")
        .with_extension("retry_after_ms", json!(250))
        .with_extension(
            "resource_ref",
            json!("ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"),
        ),
    )
    .unwrap();
    let decoded = decode_arkret_error(StatusCode::CONFLICT, &problem);
    assert_eq!(decoded.diagnostic_code(), "conflict");
    assert_eq!(decoded.retry_after_ms(), Some(250));
    assert_eq!(
        decoded.extensions["resource_ref"],
        "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
    );

    let fallback = decode_arkret_error(StatusCode::SERVICE_UNAVAILABLE, b"<html>busy</html>");
    assert_eq!(fallback.code(), "internal_error");
    assert!(fallback.detail.contains("503"));
}

#[test]
fn authoring_fixture_uses_distinct_canonical_creation_times() {
    let first = common::pinned_created_at(1);
    let later = common::pinned_created_at(16);
    assert_eq!((later - first).as_millis(), 15);
    assert_eq!(
        arkret_sdk::canonical::format_timestamp_canonical(first),
        "2026-09-19T00:00:00.001Z"
    );
}
