use super::*;

const EXCHANGE_ACCOUNT: &str = "ak:did_core:web:alice.example";
const EXCHANGE_AGENT: &str = "did:web:agents.example:assistant";

fn controller_account() -> arkret_sdk::AccountId {
    crate::test_support::authority("did:web:alice.example")
}

fn account_data_namespace_key() -> [u8; 32] {
    [7; 32]
}

fn session(pending: bool) -> HostedSidecarState {
    HostedSidecarState {
        trace_id: "019f0000-0000-7000-8000-000000000001".to_owned(),
        controller_account_id: controller_account(),
        addressed_agent_ids: vec!["ak:did_core:web:agents.example:assistant".to_owned()],
        addressed_agent_label: "Assistant".to_owned(),

        source_realm_id: "ak:realm:AUqzNZlfuL-7z087TbZhKOdYyKUNPAa2o_neyoFRh3o2".to_owned(),
        source_strand_id: "ak:strand:AUvEs_-d1tc81yDszBZAVWapgIr3Gs6ofbmtZSLQNejL".to_owned(),
        sidecar_id: arkret_sdk::RealmId::new(
            "ak:realm:Abbk-ALq9nZszIh8qJC26XasNIx9TYjU5-BzXWyqwDVx".to_owned(),
        )
        .unwrap(),
        access_readiness: if !pending {
            arkret_sdk::SidecarAccessReadiness::Ready
        } else {
            arkret_sdk::SidecarAccessReadiness::KeyMaterialPending
        },

        mls_context: Some(arkret_sdk::SidecarMlsContext {
            participant_authority_digest: arkret_sdk::Hash::new(format!(
                "sha256:{}",
                "1".repeat(64)
            ))
            .unwrap(),
            mls_group_id: arkret_sdk::ScopeRef::Realm {
                realm_id: arkret_sdk::RealmId::new(
                    "ak:realm:Abbk-ALq9nZszIh8qJC26XasNIx9TYjU5-BzXWyqwDVx".to_owned(),
                )
                .unwrap(),
            }
            .canonical_mls_group_id()
            .unwrap(),
            epoch: 0,
            genesis_event_ref: arkret_sdk::EventId::from_digest(
                arkret_sdk::DigestSuite::Sha256,
                [55; 32],
            ),
            current_controller_device_ready: false,
        }),
        native_mls_ready: true,
        plaintext_ready: false,
        audience_revision_floor: 0,
        reviewed_audience_revision: None,
        reviewed_audience: None,
        effective_endpoints: vec![],
        migrated_draft: String::new(),
        opened_at: arkret_canonical::Timestamp::now(),
    }
}

fn view_state(
    session: &HostedSidecarState,
    pinned: bool,
    hlc: &str,
    device: &str,
) -> arkret_sdk::SidecarViewState {
    arkret_sdk::SidecarViewState {
        schema: arkret_sdk::SchemaId::SIDECAR_VIEW_STATE_V1.to_owned(),
        controller_account_id: controller_account(),
        realm_id: session.sidecar_id.clone(),
        context_ref: arkret_sdk::SidecarStrandContextRef {
            realm_id: arkret_sdk::RealmId::new(session.source_realm_id.clone()).unwrap(),
            strand_id: arkret_sdk::StrandId::new(session.source_strand_id.clone()).unwrap(),
        },
        pinned: Some(pinned),
        collapsed: None,
        updated_hlc: arkret_sdk::Hlc::new(hlc).unwrap(),
        origin_device_id: arkret_sdk::DeviceId::new(device).unwrap(),
    }
}

fn merge_decision(
    current: &arkret_sdk::SidecarViewState,
    candidate: &arkret_sdk::SidecarViewState,
) -> anyhow::Result<SidecarViewStateMergeDecision> {
    sidecar_view_state_merge_decision(
        Some(&serde_json::to_value(current).unwrap()),
        &account_data_namespace_key(),
        &sidecar_view_state_account_data_key(&account_data_namespace_key(), candidate).unwrap(),
        candidate,
    )
}

#[test]
fn retiring_audience_closes_old_sends_and_rejects_late_views() {
    let mut open = session(false);
    let old_trace = open.trace_id.clone();
    open.reviewed_audience_revision = Some(5);
    open.retire_audience(6);
    assert_ne!(open.trace_id, old_trace);
    assert!(!open.membership_ready());
    assert!(open.reviewed_audience_revision.is_none());
    assert!(open.addressed_agent_ids.is_empty());
    assert!(!open.accepts_audience_revision(5));
    assert!(open.accepts_audience_revision(6));
    open.retire_audience(4);
    assert!(!open.accepts_audience_revision(5));
}

#[test]
fn pending_reconciliation_is_not_ready() {
    let session = session(true);
    assert!(!session.membership_ready());
    assert_eq!(
        session.access_readiness,
        arkret_sdk::SidecarAccessReadiness::KeyMaterialPending
    );
    assert!(
        session
            .diagnostic_summary(
                "Reconciling access",
                "not started",
                "not started",
                "not reported",
                "12:00:00",
            )
            .contains("reconciling")
    );
}

#[test]
fn sidecar_readiness_and_mls_scope_require_the_current_device() {
    let mut session = session(false);
    assert!(!session.membership_ready());
    session
        .mls_context
        .as_mut()
        .unwrap()
        .current_controller_device_ready = true;
    assert!(session.membership_ready());

    let sidecar_id = session.mls_scope_sidecar_id().unwrap();
    assert_eq!(sidecar_id, session.sidecar_id);
}

#[test]
fn private_plaintext_request_authors_a_signed_scoped_message() {
    use arkret_test_kit::signed_event::SignedEventFixtureBuilder;
    let binding = request_binding();
    let track = binding
        .request_context
        .as_ref()
        .unwrap()
        .source_track_ref
        .as_ref()
        .unwrap();
    let mut metadata = arkret_sdk::MessageMetadata::default();
    garth::sidecar_exchange::set_binding(&mut metadata, &binding).unwrap();
    let content = arkret_sdk::ContentBlock::markdown_text("Summarize the open questions");
    let intent = crate::views::chat::model::chat_message_authoring_intent(
        track.strand_id.as_str(),
        arkret_sdk::MessageAuthoringContent::Plaintext {
            content,
            metadata: Some(metadata),
        },
        None,
    )
    .unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: session(false).sidecar_id,
    };
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_sdk::Did::new("did:web:alice.example").unwrap(),
        arkret_sdk::DidUrl::new(
            "did:web:alice.example#ak:device:0196419b-0000-7000-8000-000000000001",
        )
        .unwrap(),
    );
    let actor = arkret_sdk::ActorId::account(controller_account());
    let op = crate::operation::TypedOperationBuilder::new_for_actor::<
        arkret_sdk::event_spec::MessageCreate,
    >(
        scope.clone(),
        actor.clone(),
        intent.payload_for_scope(&scope),
    )
    .target_ref(track.strand_id.as_str())
    .build_sdk_event("inkson")
    .unwrap();
    let event = SignedEventFixtureBuilder::new(
        "ak.message.create",
        scope.clone(),
        actor,
        serde_json::json!(op.intent().payload()),
    )
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    assert_eq!(event.scope_ref, scope);
    let payload: arkret_sdk::MessageCreatePayload =
        serde_json::from_value(serde_json::json!(event.payload)).unwrap();
    assert_eq!(
        (payload.strand_id, payload.track_name),
        (track.strand_id.clone(), "discussion".to_owned())
    );
    assert_eq!(
        payload.metadata.unwrap().sidecar_exchange_binding,
        Some(binding)
    );
}

pub(super) fn request_binding() -> arkret_sdk::SidecarEventExchangeBinding {
    arkret_sdk::SidecarEventExchangeBinding {
        schema: arkret_sdk::SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1.to_owned(),
        exchange_id: "exchange-01964137000000000008".to_owned(),
        role: arkret_sdk::SidecarExchangeRole::Request,
        request_event_id: None,
        completes_exchange: None,
        coordinator_assignment_event_id: None,
        request_context: Some(arkret_sdk::SidecarExchangeRequestContext {
            source_track_ref: Some(arkret_sdk::SidecarSourceTrackRef {
                realm_id: arkret_sdk::RealmId::new(
                    "ak:realm:AUqzNZlfuL-7z087TbZhKOdYyKUNPAa2o_neyoFRh3o2".to_owned(),
                )
                .unwrap(),
                strand_id: arkret_sdk::StrandId::new(
                    "ak:strand:AUvEs_-d1tc81yDszBZAVWapgIr3Gs6ofbmtZSLQNejL".to_owned(),
                )
                .unwrap(),
                track_name: "discussion".to_owned(),
            }),
            source_hlc: arkret_sdk::Hlc::new("019641370000-0000-00000001").unwrap(),
            client_order_key: "01964137-0000-7000-8000-000000000008".to_owned(),
            addressed_agent_ids: vec![
                crate::mls_api_helpers::principal_core_id("did:web:agents.example:assistant")
                    .unwrap(),
            ],
            coordinator_agent_id: None,
            source_event_id: None,
        }),
    }
}

#[test]
fn exchange_binding_survives_the_canonical_metadata_member() {
    let binding = request_binding();
    let mut metadata = arkret_sdk::MessageMetadata::default();
    garth::sidecar_exchange::set_binding(&mut metadata, &binding).unwrap();

    assert_eq!(garth::sidecar_exchange::binding(&metadata), Some(binding));
    assert!(metadata.fields.is_empty());
    assert!(metadata.sidecar_exchange_binding.is_some());
}

#[test]
fn route_match_requires_realm_and_source_strand() {
    let session = session(false);
    assert!(session.matches_route(&session.source_realm_id, &session.source_strand_id));
    assert!(!session.matches_route(
        &session.source_realm_id,
        "ak:strand:AVeCvdcuh1hDJWwYlZJb_1yRzWQwN1-pXxgZYTyd7BGT"
    ));
}

#[test]
fn sidecar_view_state_cache_is_lww_and_context_scoped() {
    let account = controller_account();
    let path = std::env::temp_dir().join(format!(
        "inkson-sidecar-view-state-{}.json",
        crate::operation::uuid_v7()
    ));
    let mut store = crate::state::LocalStateStore::with_path(path);
    let session = session(false);
    let newer = view_state(
        &session,
        true,
        "01970e589d21-0002-a13f9c2e",
        "ak:device:01964137-0000-7000-8000-000000000001",
    );
    let older = view_state(
        &session,
        false,
        "01970e589d21-0001-a13f9c2e",
        "ak:device:01964137-0000-7000-8000-000000000002",
    );

    assert_eq!(
        merge_decision(&newer, &older).unwrap(),
        SidecarViewStateMergeDecision::UseCurrent
    );
    assert_eq!(
        merge_decision(&older, &newer).unwrap(),
        SidecarViewStateMergeDecision::UseCandidate
    );

    assert!(
        cache_sidecar_view_state_with_namespace(
            &mut store,
            &account,
            &account_data_namespace_key(),
            &newer,
        )
        .unwrap()
    );
    assert!(
        !cache_sidecar_view_state_with_namespace(
            &mut store,
            &account,
            &account_data_namespace_key(),
            &older,
        )
        .unwrap()
    );
    assert_eq!(
        store.sidecar_view_state(
            &newer.controller_account_id,
            &newer.context_ref.realm_id,
            &newer.context_ref.strand_id,
        ),
        Some(newer)
    );
}

#[test]
fn sidecar_view_state_lww_uses_device_tie_break_and_is_idempotent() {
    let session = session(false);
    let state = |device| view_state(&session, false, "01970e589d21-0001-a13f9c2e", device);
    let lower = state("ak:device:01964137-0000-7000-8000-000000000001");
    let higher = state("ak:device:01964137-0000-7000-8000-000000000002");

    assert_eq!(
        merge_decision(&lower, &higher).unwrap(),
        SidecarViewStateMergeDecision::UseCandidate
    );
    assert_eq!(
        merge_decision(&higher, &lower).unwrap(),
        SidecarViewStateMergeDecision::UseCurrent
    );
    assert_eq!(
        merge_decision(&lower, &lower).unwrap(),
        SidecarViewStateMergeDecision::UseCurrent
    );

    let mut divergent = lower.clone();
    divergent.pinned = Some(true);
    assert!(merge_decision(&lower, &divergent).is_err());

    let mut wrong_sidecar = higher;
    wrong_sidecar.realm_id = arkret_sdk::RealmId::new(
        "ak:realm:AWk_ywNSTc6WhrGkRSaK84HThnFXKBAy3vQ_RLJZ4kCY".to_owned(),
    )
    .unwrap();
    assert!(merge_decision(&lower, &wrong_sidecar).is_err());

    let dir = tempfile::tempdir().unwrap();
    let mut store = crate::state::LocalStateStore::with_path(dir.path().join("state.json"));
    assert!(
        cache_sidecar_view_state_with_namespace(
            &mut store,
            &controller_account(),
            &account_data_namespace_key(),
            &lower,
        )
        .unwrap()
    );
    assert!(
        cache_sidecar_view_state_with_namespace(
            &mut store,
            &controller_account(),
            &account_data_namespace_key(),
            &divergent,
        )
        .is_err()
    );
    assert!(
        cache_sidecar_view_state_with_namespace(
            &mut store,
            &controller_account(),
            &account_data_namespace_key(),
            &wrong_sidecar,
        )
        .is_err()
    );
    assert_eq!(
        store.sidecar_view_state(
            &lower.controller_account_id,
            &lower.context_ref.realm_id,
            &lower.context_ref.strand_id,
        ),
        Some(lower)
    );
}

#[test]
fn sidecar_view_state_merge_rejects_malformed_remote_plaintext() {
    let session = session(false);
    let candidate = view_state(
        &session,
        false,
        "01970e589d21-0001-a13f9c2e",
        "ak:device:01964137-0000-7000-8000-000000000001",
    );

    assert!(
        sidecar_view_state_merge_decision(
            Some(&serde_json::json!({"updated_hlc": "not-a-complete-view-state"})),
            &account_data_namespace_key(),
            &sidecar_view_state_account_data_key(&account_data_namespace_key(), &candidate)
                .unwrap(),
            &candidate,
        )
        .is_err()
    );
}

/// The evidence surface must answer for exactly one controller and one
/// source Realm, must carry a digest that is stable across two independently
/// built stores holding the same projection, and must not leak a projection
/// belonging to a different Realm.
fn exchange_test_store(label: &str) -> crate::state::LocalStateStore {
    let path = std::env::temp_dir().join(format!(
        "inkson-sidecar-{label}-{}.json",
        crate::operation::uuid_v7()
    ));
    crate::state::LocalStateStore::with_path(path)
}

fn exchange_request_context(
    session: &HostedSidecarState,
) -> arkret_sdk::SidecarExchangeRequestContext {
    arkret_sdk::SidecarExchangeRequestContext {
        source_track_ref: Some(arkret_sdk::SidecarSourceTrackRef {
            realm_id: arkret_sdk::RealmId::new(session.source_realm_id.clone()).unwrap(),
            strand_id: arkret_sdk::StrandId::new(session.source_strand_id.clone()).unwrap(),
            track_name: "discussion".to_owned(),
        }),
        source_hlc: arkret_sdk::Hlc::new("01970e589d21-0001-a13f9c2e").unwrap(),
        client_order_key: "device-1-1".to_owned(),
        addressed_agent_ids: vec![
            crate::mls_api_helpers::principal_core_id(EXCHANGE_AGENT).unwrap(),
        ],
        coordinator_agent_id: None,
        source_event_id: None,
    }
}

fn exchange_pending_submission(session: &HostedSidecarState) -> PendingSidecarSubmission {
    PendingSidecarSubmission {
        access: None,
        controller_account_id: controller_account(),
        sidecar_id: session.sidecar_id.clone(),
        source_strand_id: session.source_strand_id.clone(),
        exchange_id: Some("exchange-01964137000000000008".to_owned()),
        request_context: Some(exchange_request_context(session)),
        message_id: "msg:019f0000-0000-7000-8000-0000000000aa".to_owned(),
        local_operation_id: "op:019f0000-0000-7000-8000-0000000000ab".to_owned(),
    }
}

#[test]
fn pending_sidecar_submission_is_client_local_and_reused_for_retry() {
    let mut store = exchange_test_store("pending");
    let session = session(false);
    let pending = exchange_pending_submission(&session);
    let intent = sidecar_submission_intent_digest(
        &session.source_strand_id,
        "hello @assistant",
        &[EXCHANGE_AGENT.to_owned()],
    );
    save_pending_sidecar_submission(&mut store, &intent, &pending).unwrap();

    // The record is a client-local plain_local_data entry, never an
    // account-data type, and never enters the fold cache.
    assert!(
        store
            .plain_local_data_keys()
            .iter()
            .any(|key| { key.starts_with("org.arkret.inkson.sidecar_pending_submission.v1:") })
    );
    assert!(
        cached_sidecar_exchange_projections(
            &store,
            &controller_account(),
            session.source_realm_id.as_str()
        )
        .is_err()
    );

    // A retry of the same intent resolves the SAME exchange_id.
    let reloaded = load_pending_sidecar_submission(
        &store,
        EXCHANGE_ACCOUNT,
        &session.source_strand_id,
        &intent,
    )
    .unwrap()
    .unwrap();
    assert_eq!(reloaded.exchange_id, pending.exchange_id);
    assert_eq!(reloaded.request_context, pending.request_context);
    let key = pending_sidecar_submission_key(EXCHANGE_ACCOUNT, &session.source_strand_id, &intent);
    store.save_plain_local_data(key, "{".to_owned());
    assert!(
        load_pending_sidecar_submission(
            &store,
            EXCHANGE_ACCOUNT,
            &session.source_strand_id,
            &intent
        )
        .is_err()
    );
    save_pending_sidecar_submission(&mut store, &intent, &pending).unwrap();

    // A different intent (different body) does NOT reuse the record.
    let other_intent = sidecar_submission_intent_digest(
        &session.source_strand_id,
        "different body",
        &[EXCHANGE_AGENT.to_owned()],
    );
    assert!(
        load_pending_sidecar_submission(
            &store,
            EXCHANGE_ACCOUNT,
            &session.source_strand_id,
            &other_intent,
        )
        .unwrap()
        .is_none()
    );

    remove_pending_sidecar_submission(
        &mut store,
        EXCHANGE_ACCOUNT,
        &session.source_strand_id,
        &intent,
    );
    assert!(pending_sidecar_submissions(&store, EXCHANGE_ACCOUNT).is_empty());
}

#[test]
fn unverified_exchange_cache_cannot_supply_current_projection() {
    let mut store = exchange_test_store("unverified-cache");
    let session = session(false);
    store.save_plain_local_data(
        format!(
            "{SIDECAR_EXCHANGE_FOLD_CACHE_PREFIX}:{EXCHANGE_ACCOUNT}:{}:unverified",
            session.sidecar_id
        ),
        serde_json::json!({"status": "complete", "sidecar_id": session.sidecar_id}).to_string(),
    );
    assert!(
        cached_sidecar_exchange_projections(
            &store,
            &controller_account(),
            &session.source_realm_id,
        )
        .is_err()
    );
}

#[cfg(feature = "wasm-localstorage-secrets-test")]
#[test]
fn fold_evidence_rejects_unverified_history() {
    let store = exchange_test_store("unverified-fold");
    let session = session(false);
    assert!(
        sidecar_fold_evidence_canonical_json(
            &store,
            &controller_account(),
            &session.source_realm_id,
        )
        .is_err()
    );
}

#[test]
fn sidecar_submission_guard_blocks_concurrent_same_intent() {
    let strand = "ak:strand:AZTCRuIIAbIOwW3znwmstLFWrufZL_NdCOg0IKmx_ZxU";
    let intent = "guard-test-intent-digest";
    let first = try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, intent);
    assert!(first.is_some());
    assert!(
        try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, intent).is_none(),
        "the same intent cannot start a second concurrent submit"
    );
    assert!(
        try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, "other-intent").is_some(),
        "different intents are independent"
    );
    drop(first);
    assert!(
        try_begin_sidecar_submission(EXCHANGE_ACCOUNT, strand, intent).is_some(),
        "dropping the guard releases the slot"
    );
}

#[test]
fn one_privacy_gate_blocks_private_sidecar_data_on_every_shared_surface() {
    let mut store = exchange_test_store("privacy-gate");
    let session = session(false);
    let pending = exchange_pending_submission(&session);
    save_pending_sidecar_submission(&mut store, "privacy-gate", &pending).unwrap();
    let gate = SidecarPrivacyGate::from_store(&store, EXCHANGE_ACCOUNT);

    for surface in [
        SidecarDisclosureSurface::Search,
        SidecarDisclosureSurface::Unread,
        SidecarDisclosureSurface::Watch,
        SidecarDisclosureSurface::Notification,
        SidecarDisclosureSurface::PublicExport,
        SidecarDisclosureSurface::SharedPublish,
    ] {
        assert!(
            gate.allows_strand(surface, &session.source_strand_id),
            "{surface:?} must keep the attached shared source Strand"
        );
    }

    assert!(
        gate.validate_public_export(&serde_json::json!({
            "body": "ordinary looking preview",
            "internal_locator": "ak:realm:ARtoYyyaAqwT8z7xX2YLO-x_zdkPXEy8ygoDx-tu-5fm",
        }))
        .is_err()
    );
    assert!(!gate.allows_serialized(
        SidecarDisclosureSurface::Notification,
        &serde_json::json!({
            "body": format!("internal locator {}", session.sidecar_id),
        }),
    ));
    assert!(gate.allows_serialized(
        SidecarDisclosureSurface::PublicExport,
        &serde_json::json!({
            "body": "controller-approved shared summary",
            "strand_id": session.source_strand_id,
        }),
    ));
}

#[test]
fn explicit_publish_requires_verified_exchange_current() {
    let mut store = exchange_test_store("explicit-publish");
    let session = session(false);
    let pending = exchange_pending_submission(&session);
    save_pending_sidecar_submission(&mut store, "explicit-publish", &pending).unwrap();
    let gate = SidecarPrivacyGate::from_store(&store, EXCHANGE_ACCOUNT);

    let unconfirmed =
        gate.validate_shared_publish(false, &session.source_strand_id, "approved summary");
    assert!(unconfirmed.is_err());

    let leaked_identifier = gate.validate_shared_publish(
        true,
        &session.source_strand_id,
        &format!("internal {}", session.sidecar_id),
    );
    assert!(leaked_identifier.is_err());

    let blocked = gate.validate_shared_publish(
        true,
        &session.source_strand_id,
        "controller-approved shared summary",
    );
    assert!(blocked.is_err());
}

#[test]
fn sidecar_runtime_key_issuance_enforces_single_realm_and_ninety_day_ceiling() {
    let controller: arkret_sdk::DidCoreId = "ak:did_core:web:alice.example".parse().unwrap();
    let sidecar_a =
        arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
    let sidecar_b = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::canonical::DigestSuite::Sha256,
        [0x51; 32],
    ));
    let agent_pcr = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::canonical::DigestSuite::Sha256,
        [0x52; 32],
    ));
    let issued_at: arkret_canonical::Timestamp = "2026-09-01T00:00:00.000Z".parse().unwrap();
    let valid_expiry = issued_at + jiff::SignedDuration::from_hours(90 * 24);
    let over_90d_expiry = valid_expiry + jiff::SignedDuration::from_secs(1);

    let single_realm_scope = garth::agent_scope::requested_scope_for_sidecar_presets(
        &controller,
        sidecar_a.clone(),
        &[
            garth::agent_scope::AgentGrantPreset::Read,
            garth::agent_scope::AgentGrantPreset::ReplyAsAgent,
        ],
        &garth::agent_scope::AgentServiceScopePreset::DEFAULTS,
    )
    .expect("single-realm Sidecar scope");

    // Valid <= 90d single-Realm scope succeeds for sidecar_a.
    verify_sidecar_runtime_key_scope_for_issuance(
        &single_realm_scope,
        &sidecar_a,
        &agent_pcr,
        issued_at,
        Some(valid_expiry),
    )
    .unwrap();

    // Missing expiry or > 90d expiry fails closed.
    assert!(
        verify_sidecar_runtime_key_scope_for_issuance(
            &single_realm_scope,
            &sidecar_a,
            &agent_pcr,
            issued_at,
            None,
        )
        .is_err()
    );
    assert!(
        verify_sidecar_runtime_key_scope_for_issuance(
            &single_realm_scope,
            &sidecar_a,
            &agent_pcr,
            issued_at,
            Some(over_90d_expiry),
        )
        .is_err()
    );

    // Cross-Sidecar or PCR target fails closed.
    assert!(
        verify_sidecar_runtime_key_scope_for_issuance(
            &single_realm_scope,
            &sidecar_b,
            &agent_pcr,
            issued_at,
            Some(valid_expiry),
        )
        .is_err()
    );
    assert!(
        verify_sidecar_runtime_key_scope_for_issuance(
            &single_realm_scope,
            &agent_pcr,
            &agent_pcr,
            issued_at,
            Some(valid_expiry),
        )
        .is_err()
    );

    // Multi-Realm scope fails closed.
    let mut multi_realm = single_realm_scope;
    multi_realm
        .resources
        .push(arkret_models_collaboration::events_payloads::agent::AgentKeyScopeResource {
            kind: arkret_models_collaboration::events_payloads::agent::AgentKeyScopeResourceKind::Realm,
            realm_id: Some(sidecar_b),
            resource_ref: None,
            schema_ref: None,
            operation: None,
            service_id: None,
        });
    assert!(
        verify_sidecar_runtime_key_scope_for_issuance(
            &multi_realm,
            &sidecar_a,
            &agent_pcr,
            issued_at,
            Some(valid_expiry),
        )
        .is_err()
    );
}

#[test]
fn verified_owner_confirmation_precedes_the_private_epoch_update() {
    use arkret_sdk::SidecarAccessReadiness::*;
    assert!(!needs_project_confirmation(
        true,
        true,
        EpochUpdateRequired,
        true
    ));
    assert!(needs_project_confirmation(
        false,
        true,
        EpochUpdateRequired,
        true
    ));
    assert!(needs_project_confirmation(
        true,
        true,
        EpochUpdateRequired,
        false
    ));
    for state in [Opening, Failed, KeyMaterialPending, Ready] {
        assert!(needs_project_confirmation(true, true, state, true));
    }
    assert!(needs_project_confirmation(false, false, Ready, true));
    assert!(!needs_project_confirmation(true, false, Ready, true));
}
