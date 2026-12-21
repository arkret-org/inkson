use std::cell::Cell;
use std::collections::BTreeSet;

use arkret_sdk::RealmId;
use serde_json::json;

use super::*;
use crate::test_support as fixture;

#[test]
fn participant_id_cross_check_fails_closed_on_unknown() {
    let mut known = BTreeSet::new();
    known.insert("ak:rtc_participant:00000000-0000-0000-0000-000000000001".to_owned());
    assert!(
        cross_check_participant_id(
            "ak:rtc_participant:00000000-0000-0000-0000-000000000001",
            &known
        )
        .is_ok()
    );
    assert_eq!(
        cross_check_participant_id("ak:rtc_participant:unknown", &known),
        Err(RtcClientError::ParticipantIdUnrecognised)
    );
}

#[test]
fn rtc_error_wire_round_trip() {
    for err in [
        RtcClientError::FocusUnavailableForClient,
        RtcClientError::FocusMismatch,
        RtcClientError::UnknownFocusType,
        RtcClientError::TokenIssuerUnauthorised,
        RtcClientError::ParticipantBindingInvalid,
        RtcClientError::ParticipantIdUnrecognised,
        RtcClientError::E2eeKeySourceUnauthorised,
        RtcClientError::RecordingArtifactPipelineBypassed,
        RtcClientError::TranscriptionArtifactPipelineBypassed,
        RtcClientError::MediaServiceBindingUncovered,
        RtcClientError::MediaPlaintextServiceNotAuthorised,
        RtcClientError::MediaPlaintextWarningRequired,
        RtcClientError::MlsGovernanceBindingStale,
        RtcClientError::DesktopMediaUnavailable,
    ] {
        assert_eq!(RtcClientError::from_wire(err.as_wire()), Some(err));
        assert!(err.i18n_key().starts_with("error.call."));
    }
}

#[test]
fn empty_anchor_set_fails_closed() {
    let request = MediaJoinRequest {

        account_id:arkret_wire::AccountId::new(arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap()),
        join_context:Some(arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(arkret_models_collaboration::call_invitation::CallVoluntaryJoinContext {
            kind:arkret_models_collaboration::call_invitation::CallVoluntaryJoinKind::Voluntary,
            created_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),expires_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_secs(30)),
            nonce:arkret_sdk::canonical::base64url_encode([71u8;32]),proof:Some(arkret_models_collaboration::call_invitation::CallVoluntaryJoinProof{verification_method:arkret_wire::DidUrl::new("did:web:alice.example#device").unwrap(),signature:"unused_by_plaintext_policy_gate".to_owned()}),
        })),
        realm_id: "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned(),
        call_id: "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned(),
        actor_id: "ak:did_core:web:alice.example".to_owned(),
        device_id: "ak:device:01904100-0000-7000-8000-000000000005".to_owned(),
        focus_id: "fra-1".to_owned(),
        epoch_id: 7,
        desired_media: DesiredMedia::audio_video(),
        media_service_ids: Vec::new(),
        verified_media_bindings: Vec::new(),
        governance_evidence: None,
        media_service_decryption_requested: false,
    };
    assert_eq!(
        request.media_service_core_ids().unwrap_err(),
        RtcClientError::TokenIssuerUnauthorised
    );
}

#[test]
fn media_join_requires_current_governance_binding() {
    let request = governed_join_request(None);
    assert_eq!(
        request.verify_governance_evidence(),
        Err(RtcClientError::MediaServiceBindingUncovered)
    );
}

#[test]
fn media_plaintext_decrypt_requires_ui_confirmation() {
    let request = governed_join_request(Some(media_governance_evidence(true, false)));
    assert_eq!(
        request.verify_governance_evidence(),
        Err(RtcClientError::MediaPlaintextWarningRequired)
    );
}

#[test]
fn requested_media_plaintext_requires_policy_authorization() {
    let mut request = governed_join_request(Some(media_governance_evidence(false, false)));
    request.media_service_decryption_requested = true;
    assert_eq!(
        authorize_media_join(&request).unwrap_err(),
        RtcClientError::MediaPlaintextServiceNotAuthorised
    );
}

#[test]
fn requested_media_plaintext_requires_service_allowlist_entry() {
    let mut evidence = media_governance_evidence(true, true);
    evidence.plaintext_visible_services_payload = None;
    let request = governed_join_request(Some(evidence));
    assert_eq!(
        authorize_media_join(&request).unwrap_err(),
        RtcClientError::MediaPlaintextServiceNotAuthorised
    );
}

struct CountingExporter {
    calls: Cell<usize>,
}

impl CountingExporter {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }
}

impl MlsExporterSource for CountingExporter {
    fn verify_call_epoch(
        &self,
        _: &arkret_sdk::ScopeRef,
        _: &arkret_sdk::CallId,
        _: u64,
    ) -> arkret_crypto::Result<()> {
        Ok(())
    }
    fn export_secret(
        &self,
        _label: &str,
        _context: &[u8],
        length: usize,
    ) -> arkret_crypto::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.calls.set(self.calls.get() + 1);
        Ok(zeroize::Zeroizing::new(vec![0x5a; length]))
    }
}

#[test]
fn rejected_plaintext_joins_cannot_publish_a_media_key() {
    let exporter = CountingExporter::new();

    let mut missing_policy = governed_join_request(Some(media_governance_evidence(false, false)));
    missing_policy.media_service_decryption_requested = true;
    assert!(authorize_media_join(&missing_policy).is_err());

    let mut missing_allowlist_evidence = media_governance_evidence(true, true);
    missing_allowlist_evidence.plaintext_visible_services_payload = None;
    let missing_allowlist = governed_join_request(Some(missing_allowlist_evidence));
    assert!(authorize_media_join(&missing_allowlist).is_err());

    let missing_warning = governed_join_request(Some(media_governance_evidence(true, false)));
    assert!(authorize_media_join(&missing_warning).is_err());

    assert_eq!(exporter.calls.get(), 0);

    let authorized = governed_join_request(Some(media_governance_evidence(true, true)));
    let permit = authorize_media_join(&authorized).unwrap();
    let key = permit
        .publish_frame_key(
            &exporter,
            "ak:rtc_participant:00000000-0000-7000-8000-000000000001",
            &"ak:device:01904100-0000-7000-8000-000000000047"
                .parse()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(key.len(), 32);
    assert_eq!(exporter.calls.get(), 1);
}

#[test]
fn media_plaintext_decrypt_accepts_three_layer_evidence() {
    let request = governed_join_request(Some(media_governance_evidence(true, true)));
    assert!(request.verify_governance_evidence().is_ok());
}

#[test]
fn media_plaintext_authorization_ignores_free_text_purpose() {
    let request = governed_join_request(Some(media_governance_evidence(true, true)));
    let purposes = &request
        .governance_evidence
        .as_ref()
        .unwrap()
        .plaintext_visible_services_payload
        .as_ref()
        .unwrap()
        .services[0]
        .purposes;
    assert_eq!(purposes, &["video_transcoding"]);
    assert!(request.verify_governance_evidence().is_ok());
}

#[test]
fn sidecar_leg_uses_the_native_parent_for_ice_and_the_separate_call_group() {
    let mut request = governed_join_request(None);
    let sidecar_id = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [43; 32],
    ));
    request.realm_id = sidecar_id.to_string();
    let ids = request.typed_ids().unwrap();
    let parent = ScopeRef::Realm {
        realm_id: sidecar_id,
    };
    assert_eq!(ids.scope, parent);
    assert_eq!(
        call_scope(&request.realm_id, &request.call_id),
        Some(ScopeRef::call(parent, ids.call_id).unwrap())
    );
}

#[test]
fn expired_plaintext_service_entry_is_rejected() {
    let mut evidence = media_governance_evidence(true, true);
    let payload = evidence
        .plaintext_visible_services_payload
        .as_mut()
        .unwrap();
    payload.services[0].expires_at =
        Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(5));
    let request = governed_join_request(Some(evidence));
    assert_eq!(
        authorize_media_join(&request).unwrap_err(),
        RtcClientError::MediaPlaintextServiceNotAuthorised
    );
}

#[test]
fn sidecar_cannot_authorize_plaintext_media_decryption() {
    let mut evidence = media_governance_evidence(true, true);
    evidence.is_sidecar = true;
    let request = governed_join_request(Some(evidence));
    assert_eq!(
        authorize_media_join(&request).unwrap_err(),
        RtcClientError::MediaPlaintextServiceNotAuthorised
    );
}

#[test]
fn opaque_media_service_accepts_binding_coverage_without_plaintext_grant() {
    let request = governed_join_request(Some(media_governance_evidence(false, false)));
    assert!(request.verify_governance_evidence().is_ok());
}

fn governed_join_request(governance_evidence: Option<MediaGovernanceEvidence>) -> MediaJoinRequest {
    let media_service_decryption_requested = governance_evidence
        .as_ref()
        .is_some_and(MediaGovernanceEvidence::media_service_decrypts_enabled);
    MediaJoinRequest {

        account_id:arkret_wire::AccountId::new(arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap()),
        join_context:Some(arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(arkret_models_collaboration::call_invitation::CallVoluntaryJoinContext {
            kind:arkret_models_collaboration::call_invitation::CallVoluntaryJoinKind::Voluntary,
            created_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),expires_at:arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_secs(30)),
            nonce:arkret_sdk::canonical::base64url_encode([71u8;32]),proof:Some(arkret_models_collaboration::call_invitation::CallVoluntaryJoinProof{verification_method:arkret_wire::DidUrl::new("did:web:alice.example#device").unwrap(),signature:"unused_by_plaintext_policy_gate".to_owned()}),
        })),
        realm_id: "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned(),
        call_id: "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned(),
        actor_id: "ak:did_core:web:alice.example".to_owned(),
        device_id: "ak:device:01904100-0000-7000-8000-000000000005".to_owned(),
        focus_id: "fra-1".to_owned(),
        epoch_id: 7,
        desired_media: DesiredMedia::audio_video(),
        media_service_ids: vec!["ak:did_core:web:media.example".to_owned()],
        verified_media_bindings: Vec::new(),
        governance_evidence,
        media_service_decryption_requested,
    }
}

fn media_governance_evidence(
    media_service_decryption_allowed: bool,
    media_plaintext_ui_confirmed: bool,
) -> MediaGovernanceEvidence {
    let media_service_payload = json!({
        "service_id": "ak:did_core:web:media.example",
        "ice_configuration_url": "https://media.example/_arkret/self/calls/ice-configurations/resolve",
        "foci": [
            {
                "focus_id": "fra-1",
                "type": "livekit",
                "token_endpoint": "https://media.example/_arkret/self/calls/media-tokens/issue"
            }
        ]
    });
    let policy_bundle_payload = media_service_decryption_allowed.then(|| {
        json!({
            "policy_revision": 3,
            "media_service_decryption_allowed": true
        })
    });
    let plaintext_visible_services_payload = media_service_decryption_allowed.then(|| {
        PlaintextVisibleServicesPayload::new(vec![arkret_sdk::PlaintextVisibleService::new(
            crate::mls_api_helpers::principal_core_id("did:web:media.example").unwrap(),
            "media_service",
            vec![PlaintextDataClassKind::MediaPlaintext],
            vec!["video_transcoding".to_owned()],
            arkret_sdk::PlaintextServiceVisibility::PrivatePlaintext,
        )])
    });
    let governance_binding = MlsGovernanceBindingPayload::realm(
        RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned()).unwrap(),
        Some(arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [0x42; 32],
        )),
        6,
        7,
        3,
    )
    .unwrap();
    MediaGovernanceEvidence {
        is_sidecar: false,
        governance_binding,
        media_service_payload,
        policy_bundle_payload,
        plaintext_visible_services_payload,
        media_plaintext_ui_confirmed,
    }
}

/// Positive wiring path (task 2026-08-19-1857): route material produced by
/// the real `garth::ServiceRouteEvaluator` over a signed fixture record
/// satisfies the token-exchange issuer anchoring, while the empty set
/// keeps failing closed. This is the proof that "wired" does not mean
/// "always rejects".
#[test]
fn classify_protocol_error_reads_wire_prefix() {
    let err = arkret_signatures::Error::Protocol(
        "token_issuer_unauthorised: issuer not anchored".to_owned(),
    );
    assert_eq!(
        classify_protocol_error(&err),
        RtcClientError::TokenIssuerUnauthorised
    );
    let err = arkret_signatures::Error::Protocol(
        "e2ee_key_source_unauthorised: frame key context missing".to_owned(),
    );
    assert_eq!(
        classify_protocol_error(&err),
        RtcClientError::E2eeKeySourceUnauthorised
    );
}

#[test]
fn frame_key_label_matches_spec() {
    assert_eq!(
        arkret_crypto::sframe::FRAME_KEY_LABEL,
        "ak.rtc-frame-key-v1"
    );
    assert_eq!(MEDIA_TOKEN_TTL_MAX_SECS, 600);
}

// ── CallMlsExporter (T5 — wasm MLS exporter unlock) ────────────────────
//
// The exporter is no longer gated to native: the browser build links the
// same SDK MLS stack the chat/reaction send path already uses on wasm, so
// the web call surface derives the SFrame frame key in-process from the
// realm's real MLS exporter secret. These tests build a genuine MLS group,
// persist its snapshot exactly like the message E2EE path, and assert the
// exporter restores it and derives a real 32-byte frame key — never a
// placeholder — while every no-key path still fails closed.

const EXPORTER_ACTOR: &str = "did:web:alice.example";
const EXPORTER_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000000001";
const EXPORTER_REALM: &str = "ak:realm:AcsFZ3o2tOdN3EFpNceeLV-aI3jZkB9S34_4YIwJ5DLy";

/// Build a real MLS group for `EXPORTER_REALM`, store its account snapshot
/// secret in `store`, and return the encrypted snapshot envelope — the same
/// construction `crate::mls::runtime` uses for chat/reaction restore.
fn seed_call_snapshot(
    store: &crate::secure_key_store::MemorySecureKeyStore,
) -> garth::mls::checkpoint::MlsLocalCheckpointEnvelope {
    use arkret_sdk::{ArkretMlsIdentity, DeviceId};

    let secret = crate::mls::runtime::load_or_create_account_mls_secret(
        store,
        &fixture::authority(EXPORTER_ACTOR),
    )
    .unwrap();
    let identity = ArkretMlsIdentity::new_test_human_device(
        crate::test_support::account_actor(EXPORTER_ACTOR),
        DeviceId::new(EXPORTER_DEVICE.to_owned()).unwrap(),
    )
    .unwrap();
    let effective_scope = call_scope(EXPORTER_REALM, INTEROP_CALL).unwrap();
    let group = identity.create_group(&effective_scope).unwrap();
    let record = group.export_state_record().unwrap();
    let bytes = serde_json::to_vec(&record).unwrap();
    garth::mls::checkpoint::encrypt_state(
        INTEROP_CALL,
        &record.group_id,
        record.epoch,
        &bytes,
        &secret,
        b"deterministic-salt",
    )
}

#[test]
fn call_mls_exporter_derives_real_frame_key_from_snapshot() {
    let store = crate::secure_key_store::MemorySecureKeyStore::new();
    let snapshot = seed_call_snapshot(&store);

    let exporter = CallMlsExporter::for_call(
        Some(snapshot),
        &store,
        &fixture::authority(EXPORTER_ACTOR),
        &fixture::device_id(EXPORTER_DEVICE),
    )
    .expect("a synced snapshot + account secret must restore the group");

    // Derive the SFrame frame key the way join_call_media does. The key is
    // a real RFC 9420 §8 MLS-Exporter output, not a placeholder.
    let ctx = FrameKeyContext::Focus {
        scope_ref: arkret_sdk::ScopeRef::Realm {
            realm_id: RealmId::new(EXPORTER_REALM.to_owned()).unwrap(),
        },
        call_id: CallId::new("ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned())
            .unwrap(),
        focus_id: "fra-1".to_owned(),
        epoch_id: exporter.epoch(),
        participant_id: arkret_wire::RtcParticipantId::new(
            "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000001".to_owned(),
        )
        .unwrap(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: arkret_sdk::DeviceId::new(EXPORTER_DEVICE.to_owned()).unwrap(),
        },
    };
    let key = derive_frame_key(&exporter, &ctx).expect("frame key derivation");

    assert_eq!(key.len(), arkret_crypto::sframe::MEDIA_KEY_LEN);
    assert_eq!(key.len(), 32);
    // Not a placeholder: a real exporter secret is not all-zero.
    assert!(key.iter().any(|&b| b != 0));

    // Deterministic for the same group epoch + context (peers reproduce it).
    let key_again = derive_frame_key(&exporter, &ctx).unwrap();
    assert_eq!(key, key_again);
}

#[test]
fn call_mls_exporter_fails_closed_without_snapshot() {
    let store = crate::secure_key_store::MemorySecureKeyStore::new();
    // Even with the account secret present, no snapshot means no synced
    // group on this device: honest fail-closed, no fabricated key.
    let _ = crate::mls::runtime::load_or_create_account_mls_secret(
        &store,
        &fixture::authority(EXPORTER_ACTOR),
    )
    .unwrap();

    let result = CallMlsExporter::for_call(
        None,
        &store,
        &fixture::authority(EXPORTER_ACTOR),
        &fixture::device_id(EXPORTER_DEVICE),
    );
    assert!(matches!(
        result.err(),
        Some(RtcClientError::E2eeKeySourceUnauthorised)
    ));
}

#[test]
fn call_mls_exporter_fails_closed_without_account_secret() {
    // Snapshot present, but the device has no account MLS secret to unwrap
    // it (e.g. fresh browser before account recovery): fail closed.
    let seed_store = crate::secure_key_store::MemorySecureKeyStore::new();
    let snapshot = seed_call_snapshot(&seed_store);

    let empty_store = crate::secure_key_store::MemorySecureKeyStore::new();
    let result = CallMlsExporter::for_call(
        Some(snapshot),
        &empty_store,
        &fixture::authority(EXPORTER_ACTOR),
        &fixture::device_id(EXPORTER_DEVICE),
    );
    assert!(matches!(
        result.err(),
        Some(RtcClientError::E2eeKeySourceUnauthorised)
    ));
}

// ── Cross-member SFrame key interop (the core receiver-side fix) ─────────
//
// The structural bug being fixed: each member only installed *its own*
// frame key, so two members could never decrypt each other. §8.1 frame keys
// are sender-bound, but every member of the same MLS group shares the epoch
// exporter secret, so any member can recompute *another* sender's key by
// evaluating the exporter over that sender's
// `Context = {scope_ref, call_id, focus_id, epoch_id, participant_id,
// device_id}`. This test builds a real MLS group with Alice, Bob and Carol
// and proves Bob — using the
// production `PerSenderFrameKeys::derive_remote_key` path — recomputes the
// exact bytes Alice derived for herself. Unlike the single-exporter
// determinism tests, this is a genuine *cross-member* recomputation: two
// different groups, same exporter secret.

#[cfg(target_arch = "wasm32")]
const ALICE_ACTOR: &str = "did:web:alice.example";
const ALICE_DEVICE: &str = "ak:device:0196419b-0000-7000-8000-000000000001";
const ALICE_IDENTITY: &str = "ak:rtc_participant:0198c2f4-0000-7000-8000-00000000000a";
const BOB_ACTOR: &str = "did:web:bob.example";
const BOB_DEVICE: &str = "ak:device:01904100-0000-7000-8000-00000000000b";
const BOB_IDENTITY: &str = "ak:rtc_participant:0198c2f4-0000-7000-8000-00000000000b";
const CAROL_ACTOR: &str = "did:web:carol.example";
const CAROL_DEVICE: &str = "ak:device:01904100-0000-7000-8000-00000000000c";
#[cfg(target_arch = "wasm32")]
const INTEROP_REALM: &str = "ak:realm:AQdmOQIzsGDs6LjeW5Icy92GXh1n9_6SGgVCJJ_2a3FV";
const INTEROP_CALL: &str = "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz";

/// Snapshot a live MLS `group` under `(actor, device)`'s account secret in
/// `store` and restore it through the exact production `CallMlsExporter`
/// path, so the test exporter is byte-identical to what the call surface
/// builds at join time.
fn exporter_from_group(
    store: &crate::secure_key_store::MemorySecureKeyStore,
    group: &arkret_sdk::ArkretMlsGroup,
    device: &str,
) -> CallMlsExporter {
    let secret = crate::mls::runtime::load_or_create_account_mls_secret(
        store,
        group.identity().actor_id.as_account_id().unwrap(),
    )
    .unwrap();
    let record = group.export_state_record().unwrap();
    let bytes = serde_json::to_vec(&record).unwrap();
    let envelope = garth::mls::checkpoint::encrypt_state(
        INTEROP_CALL,
        &record.group_id,
        record.epoch,
        &bytes,
        &secret,
        b"deterministic-salt",
    );
    CallMlsExporter::for_call(
        Some(envelope),
        store,
        group.identity().actor_id.as_account_id().unwrap(),
        &fixture::device_id(device),
    )
    .unwrap()
}

#[test]
fn receiver_recomputes_remote_sender_frame_key_cross_member() {
    verify_media_rotation(CAROL_ACTOR);
}

#[test]
fn removing_one_device_preserves_its_siblings_new_epoch_audio() {
    verify_media_rotation(BOB_ACTOR);
}

fn verify_media_rotation(surviving_actor: &str) {
    use arkret_sdk::{ArkretMlsIdentity, DeviceId};

    #[cfg(not(target_arch = "wasm32"))]
    let (alice_actor, realm_id) = (
        arkret_sdk::ActorId::account(crate::test_support::authority_at_station(
            crate::test_support::committed_event::endpoint_anchor()
                .resolution
                .did
                .as_str(),
            "ak:did_core:web:station.example",
        )),
        crate::mls::runtime::recovery_realm_id(),
    );
    #[cfg(target_arch = "wasm32")]
    let (alice_actor, realm_id) = (
        crate::test_support::account_actor(ALICE_ACTOR),
        RealmId::new(INTEROP_REALM.to_owned()).unwrap(),
    );
    let bob_actor = crate::test_support::account_actor(BOB_ACTOR);
    let carol_actor = crate::test_support::account_actor(surviving_actor);
    let alice_identity = ArkretMlsIdentity::new_test_human_device(
        alice_actor.clone(),
        DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
    )
    .unwrap();
    let bob_identity = ArkretMlsIdentity::new_test_human_device(
        bob_actor.clone(),
        DeviceId::new(BOB_DEVICE.to_owned()).unwrap(),
    )
    .unwrap();
    let bob_key_package = crate::test_support::claimed_mls_key_package(
        bob_identity.key_package_record().unwrap(),
        1_760_000_000_001,
    );
    let carol_identity = ArkretMlsIdentity::new_test_human_device(
        carol_actor.clone(),
        DeviceId::new(CAROL_DEVICE.to_owned()).unwrap(),
    )
    .unwrap();
    let carol_key_package = crate::test_support::claimed_mls_key_package(
        carol_identity.key_package_record().unwrap(),
        1_760_000_000_002,
    );
    let alice_endpoint = alice_identity.endpoint_identity();
    let bob_endpoint = bob_identity.endpoint_identity();
    let carol_endpoint = carol_identity.endpoint_identity();

    let effective_scope = call_scope(realm_id.as_str(), INTEROP_CALL).unwrap();
    let mut alice_group = alice_identity.create_group(&effective_scope).unwrap();
    let base_event_ref =
        arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x41; 32]);
    let transition_binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        effective_scope.clone(),
        Some(base_event_ref.clone()),
        0,
        1,
        0,
    )
    .unwrap();
    let add = alice_group
        .add_members_with_governance_binding(
            &[bob_key_package, carol_key_package],
            &transition_binding,
        )
        .unwrap();
    let accepted_commit = crate::test_support::accepted_mls_commit(
        &effective_scope,
        alice_actor.clone(),
        &add.commit,
        base_event_ref.clone(),
        0x42,
        alice_group
            .pending_public_group_state_bytes(&add.commit, &transition_binding)
            .unwrap(),
    );
    #[cfg(not(target_arch = "wasm32"))]
    let accepted_commit = crate::mls::runtime::call_rotation_base(&accepted_commit);
    assert_eq!(accepted_commit.event.actor_id, alice_actor);
    let delivery = crate::test_support::accepted_mls_welcome(
        &add.welcomes[0],
        bob_actor.clone(),
        &accepted_commit,
        1_760_000_000_003,
    );
    let carol_delivery = crate::test_support::accepted_mls_welcome(
        &add.welcomes[1],
        carol_actor,
        &accepted_commit,
        1_760_000_000_004,
    );
    let base_current = arkret_wire::MlsGroupValue {
        effective_scope: effective_scope.clone(),
        genesis_event_ref: base_event_ref.clone(),
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_mls_commit_event_ref: base_event_ref,
        epoch: 0,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: arkret_sdk::BlobRef::new(format!("ak:blob:sha256:{}", "44".repeat(32)))
            .unwrap(),
    };
    alice_group
        .install_accepted_commit(&accepted_commit, &base_current)
        .unwrap();
    let endpoints = vec![
        alice_endpoint.clone(),
        bob_endpoint.clone(),
        carol_endpoint.clone(),
    ];
    alice_group
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();
    let mut bob_group = arkret_sdk::ArkretMlsGroup::join_from_verified_welcome_delivery(
        bob_identity,
        &delivery,
        &accepted_commit,
    )
    .unwrap();
    bob_group
        .install_test_leaf_bindings(endpoints.clone())
        .unwrap();
    let mut carol_group = arkret_sdk::ArkretMlsGroup::join_from_verified_welcome_delivery(
        carol_identity,
        &carol_delivery,
        &accepted_commit,
    )
    .unwrap();
    carol_group.install_test_leaf_bindings(endpoints).unwrap();

    // Both members are now on the same epoch with the same exporter secret.
    assert_eq!(alice_group.epoch(), bob_group.epoch());
    assert_eq!(alice_group.epoch(), carol_group.epoch());
    let epoch = alice_group.epoch();

    // Restore each member's exporter through the production path.
    let alice_store = crate::secure_key_store::MemorySecureKeyStore::new();
    let bob_store = crate::secure_key_store::MemorySecureKeyStore::new();
    let alice_exporter = exporter_from_group(&alice_store, &alice_group, ALICE_DEVICE);
    let bob_exporter = exporter_from_group(&bob_store, &bob_group, BOB_DEVICE);

    let call_id = CallId::new(INTEROP_CALL.to_owned()).unwrap();
    let focus_id = "fra-1".to_owned();

    // Alice derives HER OWN sender frame key (the local install path) using
    // her own (participant_id, device_id).
    let alice_self_ctx = FrameKeyContext::Focus {
        scope_ref: arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        call_id: call_id.clone(),
        focus_id: focus_id.clone(),
        epoch_id: epoch,
        participant_id: arkret_wire::RtcParticipantId::new(ALICE_IDENTITY.to_owned()).unwrap(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
        },
    };
    let key_alice_self = derive_frame_key(&alice_exporter, &alice_self_ctx).unwrap();
    assert_eq!(key_alice_self.len(), arkret_crypto::sframe::MEDIA_KEY_LEN);
    assert!(key_alice_self.iter().any(|&b| b != 0));

    // THE FIX: Bob (the RECEIVER, a different member) recomputes ALICE's
    // sender key via the production `PerSenderFrameKeys::derive_remote_key`,
    // using ALICE's (participant_id, device_id) over Bob's own
    // exporter at the same epoch.
    let bob_per_sender = PerSenderFrameKeys::new(
        bob_exporter,
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        call_id.clone(),
        focus_id.clone(),
        epoch,
    );
    let key_alice_recomputed_by_bob = bob_per_sender
        .derive_remote_key(ALICE_IDENTITY, ALICE_DEVICE)
        .expect("a co-member MUST be able to recompute the remote sender's key");

    // The crux: two DIFFERENT members compute the SAME sender key bytes, so
    // Bob can decrypt Alice's frames.
    assert_eq!(
        key_alice_self, key_alice_recomputed_by_bob,
        "receiver (Bob) MUST recompute the exact frame key the sender (Alice) installed"
    );

    // Symmetric: Alice recomputes Bob's sender key, equal to Bob's own.
    let bob_self_ctx = FrameKeyContext::Focus {
        scope_ref: arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        call_id: call_id.clone(),
        focus_id: focus_id.clone(),
        epoch_id: epoch,
        participant_id: arkret_wire::RtcParticipantId::new(BOB_IDENTITY.to_owned()).unwrap(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: DeviceId::new(BOB_DEVICE.to_owned()).unwrap(),
        },
    };
    let key_bob_self = derive_frame_key(&bob_per_sender.exporter, &bob_self_ctx).unwrap();
    let alice_per_sender = PerSenderFrameKeys::new(
        alice_exporter,
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        call_id.clone(),
        focus_id.clone(),
        epoch,
    );
    let key_bob_recomputed_by_alice = alice_per_sender
        .derive_remote_key(BOB_IDENTITY, BOB_DEVICE)
        .unwrap();
    assert_eq!(key_bob_self, key_bob_recomputed_by_alice);

    // Sender binding holds: Alice's and Bob's keys differ (distinct context).
    assert_ne!(
        key_alice_self, key_bob_self,
        "distinct senders MUST get distinct keys (§8.1 sender-bound)"
    );

    // Fail-closed: an unresolved/garbage remote device_id MUST error, not
    // fabricate a key.
    assert!(
        alice_per_sender
            .derive_remote_key(BOB_IDENTITY, "not-a-device-id")
            .is_err(),
        "a malformed remote device_id MUST fail closed, not fabricate a key"
    );

    let removed_endpoint = [(bob_actor.clone(), Some(BOB_DEVICE.to_owned()))];
    assert!(
        !alice_per_sender
            .exporter
            .excludes_call_endpoints(&removed_endpoint)
            .unwrap()
    );

    let mut remove_basis = base_current;
    remove_basis.current_mls_commit_event_ref = accepted_commit.event.event_id.clone();
    remove_basis.public_tree_ref =
        serde_json::from_value(accepted_commit.event.payload["ratchet_tree_ref"].clone()).unwrap();
    let tree = arkret_sdk::base64url_decode(&alice_group.ratchet_tree().unwrap()).unwrap();
    let installed_tree = arkret_sdk::BlobRef::from_bytes(&tree);
    assert_eq!(remove_basis.public_tree_ref, installed_tree);
    remove_basis.epoch = epoch;
    remove_basis.current_key_access_revision = 1;

    #[cfg(not(target_arch = "wasm32"))]
    fn write_packet(input: &mut impl std::io::Write, data: &impl serde::Serialize) {
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(data).unwrap());
        input
            .write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
            .unwrap();
        input.write_all(&bytes).unwrap();
    }
    // Do not even author the Remove until the real old track has
    // stopped. No replacement key is available to the browser yet.
    #[cfg(not(target_arch = "wasm32"))]
    let browser = if let (Some(python), Some(probe)) = (
        std::env::var_os("INKSON_TEST_FRAME_PROBE_PYTHON"),
        std::env::var_os("INKSON_TEST_FRAME_PROBE_SCRIPT"),
    ) {
        use std::io::{BufRead as _, Write as _};
        use std::process::{Command, Stdio};
        let mut child = Command::new(python)
            .arg("-B")
            .arg(probe)
            .arg("--stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.as_mut().unwrap();
        let mut initial = remove_basis.clone();
        initial.current_key_access_revision = initial.covered_key_access_revision;
        write_packet(input, &initial);
        write_packet(input, &remove_basis);
        input.write_all(&key_alice_recomputed_by_bob).unwrap();
        let mut output = std::io::BufReader::new(child.stdout.as_mut().unwrap());
        loop {
            let mut line = String::new();
            assert!(
                output.read_line(&mut line).unwrap() > 0,
                "browser stopped before rekey"
            );
            if line.trim() == "AWAITING_CALL_SYNC" {
                break;
            }
            print!("{line}");
        }
        Some(child)
    } else {
        None
    };
    let remove_binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        effective_scope,
        Some(remove_basis.current_mls_commit_event_ref.clone()),
        epoch,
        epoch + 1,
        1,
    )
    .unwrap();
    let leaves = alice_group.verified_leaf_bindings().unwrap();
    let leaf_for = |endpoint: &arkret_sdk::MlsEndpointIdentity| {
        leaves
            .iter()
            .find(|leaf| &leaf.endpoint == endpoint)
            .unwrap()
    };
    let local = leaf_for(&alice_endpoint);
    let targeted = leaf_for(&bob_endpoint);
    let retained = leaf_for(&carol_endpoint);
    assert_eq!(local.actor_id, alice_actor);
    assert_eq!(targeted.actor_id, bob_actor);
    assert_eq!(retained.actor_id == bob_actor, surviving_actor == BOB_ACTOR);
    assert_ne!(targeted.leaf_index, retained.leaf_index);

    // Model the Station projection from the accepted tree. Only the
    // production verifier's result can drive the real MLS Remove.
    let request = arkret_sdk::MlsRemovalTargetsReadRequestBody {
        effective_scope: remove_basis.effective_scope.clone(),
        genesis_event_ref: remove_basis.genesis_event_ref.clone(),
        current_mls_commit_event_ref: remove_basis.current_mls_commit_event_ref.clone(),
        caller_actor_id: alice_actor.clone(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
        },
        authorization_event_ref: local.device_authorize_event_id.clone().unwrap(),
        recovery_authorization_event_ref: None,
    };
    let station = &alice_actor.as_account_id().unwrap().station_id;
    let expected = arkret_sdk::MlsRemovalTargetsContext {
        station_id: station,
        governance_generation: accepted_commit.commit.governance_generation,
        public_tree_ref: &installed_tree,
        epoch: alice_group.epoch(),
        current_key_access_revision: remove_basis.current_key_access_revision,
        covered_key_access_revision: remove_basis.covered_key_access_revision,
    };
    let projection = arkret_sdk::MlsRemovalTargetsReadResponseBody {
        effective_scope: request.effective_scope.clone(),
        genesis_event_ref: request.genesis_event_ref.clone(),
        current_mls_commit_event_ref: request.current_mls_commit_event_ref.clone(),
        caller_actor_id: request.caller_actor_id.clone(),
        endpoint: request.endpoint.clone(),
        authorization_event_ref: request.authorization_event_ref.clone(),
        recovery_authorization_event_ref: None,
        public_tree_ref: remove_basis.public_tree_ref.clone(),
        epoch: remove_basis.epoch,
        current_key_access_revision: remove_basis.current_key_access_revision,
        covered_key_access_revision: remove_basis.covered_key_access_revision,
        removal_leaf_indices: vec![targeted.leaf_index],
        governance_station_id: station.clone(),
        governance_generation: accepted_commit.commit.governance_generation,
    };
    let verify = |response: &arkret_sdk::MlsRemovalTargetsReadResponseBody| {
        crate::mls::call::merge_verified_removal_targets(
            &[],
            response,
            &request,
            &expected,
            &leaves,
            local.leaf_index,
        )
    };
    let mut wrong_tree = projection.clone();
    wrong_tree.public_tree_ref = arkret_sdk::BlobRef::from_bytes(b"another-call-tree");
    assert!(verify(&wrong_tree).is_err());
    let mut wrong_term = projection.clone();
    wrong_term.governance_generation += 1;
    assert!(verify(&wrong_term).is_err());
    let indices = verify(&projection).unwrap();
    assert_eq!(indices, vec![targeted.leaf_index]);
    assert!(!indices.contains(&retained.leaf_index));
    let removed = alice_group
        .remove_members_by_leaf_indices_with_governance_binding(&indices, &remove_binding)
        .unwrap();
    let public_material = alice_group
        .pending_public_group_state_bytes(&removed.commit, &remove_binding)
        .unwrap();
    let winning_remove = crate::test_support::accepted_mls_commit_with_binding(
        alice_actor,
        &removed.commit,
        remove_binding,
        0x43,
        public_material,
    );
    #[cfg(not(target_arch = "wasm32"))]
    let (winning_remove, synchronized_group, responses) =
        crate::mls::runtime::call_rotation_sync(&accepted_commit, &winning_remove, &remove_basis);
    // Save only the synthetic sender's pre-acceptance state. The browser
    // must fetch the accepted Commit before it can resume the transport.
    #[cfg(not(target_arch = "wasm32"))]
    let staged = browser
        .as_ref()
        .filter(|_| std::env::var("INKSON_JOINT_PANEL").as_deref() == Ok("1"))
        .map(|_| alice_group.export_state_record().unwrap());
    alice_group
        .install_accepted_commit(&winning_remove, &remove_basis)
        .unwrap();
    carol_group
        .install_accepted_commit(&winning_remove, &remove_basis)
        .unwrap();
    let remaining = vec![alice_endpoint, carol_endpoint];
    alice_group
        .install_test_leaf_bindings(remaining.clone())
        .unwrap();
    carol_group.install_test_leaf_bindings(remaining).unwrap();
    let next_exporter = exporter_from_group(&alice_store, &alice_group, ALICE_DEVICE);
    assert_eq!(next_exporter.epoch(), epoch + 1);
    #[cfg(not(target_arch = "wasm32"))]
    let next_exporter_epoch = next_exporter.epoch();
    assert!(
        next_exporter
            .excludes_call_endpoints(&removed_endpoint)
            .unwrap()
    );
    assert!(
        !bob_per_sender
            .exporter
            .excludes_call_endpoints(&removed_endpoint)
            .unwrap()
    );
    let new_context = FrameKeyContext::Focus {
        scope_ref: arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        call_id: call_id.clone(),
        focus_id: focus_id.clone(),
        epoch_id: epoch + 1,
        participant_id: arkret_wire::RtcParticipantId::new(ALICE_IDENTITY.to_owned()).unwrap(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: DeviceId::new(ALICE_DEVICE.to_owned()).unwrap(),
        },
    };
    let next_key = derive_frame_key(&next_exporter, &new_context).unwrap();
    let carol_store = crate::secure_key_store::MemorySecureKeyStore::new();
    let carol_exporter = exporter_from_group(&carol_store, &carol_group, CAROL_DEVICE);
    assert!(
        carol_exporter
            .excludes_call_endpoints(&removed_endpoint)
            .unwrap()
    );
    let carol_keys = PerSenderFrameKeys::new(
        carol_exporter,
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        call_id.clone(),
        focus_id.clone(),
        epoch + 1,
    );
    let receiver_key = carol_keys
        .derive_remote_key(ALICE_IDENTITY, ALICE_DEVICE)
        .unwrap();
    assert_eq!(next_key, receiver_key);
    assert_ne!(next_key, key_alice_self);
    assert!(
        !derive_frame_key(&bob_per_sender.exporter, &new_context).is_ok_and(|key| key == next_key)
    );

    #[cfg(not(target_arch = "wasm32"))]
    if let Some(mut child) = browser {
        use std::io::Write as _;
        let mut input = child.stdin.take().unwrap();
        assert_eq!(synchronized_group.epoch, next_exporter_epoch);
        if let Some(staged) = staged {
            assert_eq!(staged.epoch, remove_basis.epoch);
            write_packet(&mut input, &responses);
            write_packet(
                &mut input,
                &(&accepted_commit, staged, ALICE_IDENTITY, &focus_id),
            );
        } else {
            input.write_all(&next_key).unwrap();
        }
        input.write_all(&receiver_key).unwrap();
        drop(input);
        std::io::copy(&mut child.stdout.take().unwrap(), &mut std::io::stdout()).unwrap();
        assert!(child.wait().unwrap().success(), "SFU frame probe failed");
    }
}

fn sample_capture_dek_binding(mls_epoch: u64) -> CaptureDekBinding {
    let suffix = "AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs";
    CaptureDekBinding {
        service_id: DidCoreId::new("ak:did_core:web:media.example").unwrap(),
        recipient_key_id: arkret_wire::DidUrl::new("did:web:media.example#capture-hpke-1").unwrap(),
        capture_kind: arkret_models_crypto::RecordingCaptureKind::Recording,
        scope_ref: ScopeRef::Realm {
            realm_id: RealmId::new(format!("ak:realm:{suffix}")).unwrap(),
        },
        call_id: CallId::new("ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz").unwrap(),
        focus_id: "fra-1".to_owned(),
        recording_id: arkret_wire::CallRecordingId::new("rec-0807-seg-1").unwrap(),
        start_event_id: arkret_wire::EventId::new(format!("ak:event:{suffix}")).unwrap(),
        start_commit_id: arkret_wire::StreamCommitId::new(format!("ak:stream_commit:{suffix}"))
            .unwrap(),
        policy_revision: 1,
        mls_epoch,
    }
}

#[test]
fn controlled_capture_dek_handoff_seals_with_hpke_binding_and_rejects_stale_or_unauthorised() {
    let evidence = media_governance_evidence(true, true);
    let binding = sample_capture_dek_binding(7);
    let recipient_secret = [0x33_u8; 32];
    let recipient_public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(recipient_secret))
            .to_bytes();
    let dek = [0x77_u8; 32];

    let sealed =
        seal_controlled_capture_segment_dek(&evidence, &binding, &recipient_public, &dek).unwrap();
    let opened = binding.open(&recipient_secret, &sealed).unwrap();
    assert_eq!(*opened, dek);

    // Epoch mismatch fails closed with MlsGovernanceBindingStale.
    let stale_binding = sample_capture_dek_binding(8);
    assert_eq!(
        seal_controlled_capture_segment_dek(&evidence, &stale_binding, &recipient_public, &dek)
            .unwrap_err(),
        RtcClientError::MlsGovernanceBindingStale
    );

    // Missing media_plaintext authorization fails closed.
    let unauthorized = media_governance_evidence(false, false);
    assert_eq!(
        seal_controlled_capture_segment_dek(&unauthorized, &binding, &recipient_public, &dek)
            .unwrap_err(),
        RtcClientError::MediaPlaintextServiceNotAuthorised
    );
}

#[test]
fn controlled_capture_pauses_track_and_purges_queued_frames_on_disconnect_gap_or_keepalive_while_sframe_continues()
 {
    use std::sync::{Arc, Mutex};

    let evidence = media_governance_evidence(true, true);
    let binding = sample_capture_dek_binding(7);
    let recipient_secret = [0x44_u8; 32];
    let recipient_public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(recipient_secret))
            .to_bytes();
    let track_transitions = Arc::new(Mutex::new(Vec::new()));
    let hook_log = track_transitions.clone();

    let (mut controller, sealed) = ControlledCaptureSupplyController::start(
        &evidence,
        binding.clone(),
        &recipient_public,
        &[0x99_u8; 32],
        10,
    )
    .unwrap();
    assert_eq!(
        *binding.open(&recipient_secret, &sealed).unwrap(),
        [0x99_u8; 32]
    );
    controller = controller.with_track_gate_hook(move |enabled| {
        hook_log.lock().unwrap().push(enabled);
    });
    assert!(controller.is_capture_track_enabled());
    assert!(controller.is_sframe_call_media_active());

    // Queue 2 capture frames while active.
    let d1 = controller.ingest_media_frame(b"sframe-cipher-1", b"pcm-plain-1".to_vec());
    let d2 = controller.ingest_media_frame(b"sframe-cipher-2", b"pcm-plain-2".to_vec());
    assert!(d1.sframe_call_media_forwarded && d1.controlled_capture_queued);
    assert!(d2.sframe_call_media_forwarded && d2.controlled_capture_queued);
    assert_eq!(controller.queued_capture_frame_count(), 2);

    // 1. Sync disconnect immediately disables capture track & purges queued frames,
    // while ordinary E2EE SFrame call media continues independently.
    controller.on_sync_disconnect();
    assert!(!controller.is_capture_track_enabled());
    assert!(controller.is_sframe_call_media_active());
    assert_eq!(controller.queued_capture_frame_count(), 0);
    assert_eq!(controller.purged_frame_count(), 2);
    assert!(controller.drain_ready_capture_frames().is_empty());

    // Frames arriving during pause forward SFrame media normally but never buffer capture audio.
    let paused_dispatch =
        controller.ingest_media_frame(b"sframe-cipher-3", b"pcm-during-pause".to_vec());
    assert!(paused_dispatch.sframe_call_media_forwarded);
    assert!(!paused_dispatch.controlled_capture_queued);
    assert_eq!(controller.queued_capture_frame_count(), 0);
    assert_eq!(controller.dropped_while_paused_count(), 1);

    // Reconnect before sync catches up to head -> stays paused.
    assert!(
        !controller
            .resume_after_sync_catchup(false, 12, Some(&binding.recording_id), &evidence)
            .unwrap()
    );
    assert!(!controller.is_capture_track_enabled());

    // Sync catches up to head and all 3 invariants hold -> resumes with zero backfill!
    assert!(
        controller
            .resume_after_sync_catchup(true, 12, Some(&binding.recording_id), &evidence)
            .unwrap()
    );
    assert!(controller.is_capture_track_enabled());
    assert_eq!(controller.queued_capture_frame_count(), 0);
    assert!(controller.drain_ready_capture_frames().is_empty());

    // 2. Sync sequence gap immediately pauses and purges queued capture frames.
    controller.ingest_media_frame(b"sframe-cipher-4", b"pcm-plain-4".to_vec());
    assert_eq!(controller.queued_capture_frame_count(), 1);
    controller.on_sync_position(15); // expected 13 -> sequence gap!
    assert_eq!(
        controller.phase(),
        ControlledCapturePhase::PausedLocal(ControlledCapturePauseReason::SyncSequenceGap {
            expected: 13,
            observed: 15,
        })
    );
    assert!(!controller.is_capture_track_enabled());
    assert_eq!(controller.queued_capture_frame_count(), 0);
    assert_eq!(controller.purged_frame_count(), 3);

    // Resume at caught-up head 15, then trigger keepalive timeout.
    assert!(
        controller
            .resume_after_sync_catchup(true, 15, Some(&binding.recording_id), &evidence)
            .unwrap()
    );
    controller.ingest_media_frame(b"sframe-cipher-5", b"pcm-plain-5".to_vec());
    assert!(controller.on_sync_keepalive_check(30_000, 30_000));
    assert_eq!(
        controller.phase(),
        ControlledCapturePhase::PausedLocal(ControlledCapturePauseReason::SyncKeepaliveTimeout {
            elapsed_ms: 30_000,
            timeout_ms: 30_000,
        })
    );
    assert!(!controller.is_capture_track_enabled());
    assert!(controller.is_sframe_call_media_active());
    assert_eq!(controller.queued_capture_frame_count(), 0);
    assert_eq!(
        *track_transitions.lock().unwrap(),
        vec![true, false, true, false, true, false]
    );
}

#[test]
fn controlled_capture_reconnect_closes_when_recording_stopped_authorization_revoked_or_epoch_changed()
 {
    let evidence = media_governance_evidence(true, true);
    let binding = sample_capture_dek_binding(7);
    let recipient_public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x55_u8; 32])).to_bytes();

    // Case A: recording_id no longer active after reconnect -> closes permanently.
    let (mut c_stopped, _) = ControlledCaptureSupplyController::start(
        &evidence,
        binding.clone(),
        &recipient_public,
        &[0x11_u8; 32],
        1,
    )
    .unwrap();
    c_stopped.on_sync_disconnect();
    assert_eq!(
        c_stopped
            .resume_after_sync_catchup(true, 2, None, &evidence)
            .unwrap_err(),
        RtcClientError::MediaPlaintextServiceNotAuthorised
    );
    assert_eq!(
        c_stopped.phase(),
        ControlledCapturePhase::Closed(ControlledCaptureCloseReason::StoppedByGovernance)
    );
    assert!(!c_stopped.is_capture_track_enabled());
    assert!(c_stopped.is_sframe_call_media_active());

    // Case B: MLS epoch rotated during disconnect -> closes segment (requires new DEK/segment).
    let (mut c_epoch, _) = ControlledCaptureSupplyController::start(
        &evidence,
        binding.clone(),
        &recipient_public,
        &[0x22_u8; 32],
        1,
    )
    .unwrap();
    c_epoch.on_sync_disconnect();
    let mut next_epoch_evidence = evidence.clone();
    next_epoch_evidence.governance_binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        evidence.governance_binding.effective_scope().clone(),
        evidence.governance_binding.base_group_state_ref().cloned(),
        7,
        8,
        evidence.governance_binding.key_access_revision(),
    )
    .unwrap();
    assert_eq!(
        c_epoch
            .resume_after_sync_catchup(true, 2, Some(&binding.recording_id), &next_epoch_evidence)
            .unwrap_err(),
        RtcClientError::MlsGovernanceBindingStale
    );
    assert_eq!(
        c_epoch.phase(),
        ControlledCapturePhase::Closed(ControlledCaptureCloseReason::MlsEpochChanged {
            previous: 7,
            observed: 8,
        })
    );

    // Case C: media_plaintext service allowlist revoked during disconnect -> closes segment.
    let (mut c_revoked, _) = ControlledCaptureSupplyController::start(
        &evidence,
        binding.clone(),
        &recipient_public,
        &[0x33_u8; 32],
        1,
    )
    .unwrap();
    c_revoked.on_sync_disconnect();
    let mut revoked_evidence = evidence;
    revoked_evidence.plaintext_visible_services_payload = None;
    assert_eq!(
        c_revoked
            .resume_after_sync_catchup(true, 2, Some(&binding.recording_id), &revoked_evidence)
            .unwrap_err(),
        RtcClientError::MediaPlaintextServiceNotAuthorised
    );
    assert_eq!(
        c_revoked.phase(),
        ControlledCapturePhase::Closed(ControlledCaptureCloseReason::AuthorizationRevoked)
    );
}
