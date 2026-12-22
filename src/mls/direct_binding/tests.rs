#[tokio::test]
async fn direct_queries_coordinate_same_pair_without_weakening_invalidation() {
    let account = |name: &str| {
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
            arkret_sdk::DidCoreId::new("ak:did_core:web:query-coordination-station.example")
                .unwrap(),
        )
    };
    let owner = account("query-coordination-owner");
    let peer = arkret_sdk::contact_operations::ContactPeer::Human {
        account_id: account("query-coordination-peer"),
    };
    let other = arkret_sdk::contact_operations::ContactPeer::Human {
        account_id: account("query-coordination-other-peer"),
    };
    let first = coordinate_query(&owner, &peer).await.unwrap();
    let sequence = begin_query(&owner, &peer).unwrap();
    let waiting = coordinate_query(&owner, &peer);
    tokio::pin!(waiting);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), &mut waiting)
            .await
            .is_err()
    );
    assert!(query_is_current(&owner, &peer, sequence));
    let independent = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        coordinate_query(&owner, &other),
    )
    .await
    .unwrap()
    .unwrap();
    drop(independent);
    drop(first);
    let second = waiting.await.unwrap();
    let next = begin_query(&owner, &peer).unwrap();
    assert!(!query_is_current(&owner, &peer, sequence));
    assert!(query_is_current(&owner, &peer, next));
    invalidate_query(&owner, &peer);
    assert!(!query_is_current(&owner, &peer, next));
    drop(second);
}

use serde_json::json;

use super::*;

#[tokio::test]
async fn direct_queries_serialize_same_pair_without_masking_invalidation() {
    let account = crate::test_support::authority_at_station(
        "ak:did_core:web:query-lock.example",
        crate::test_support::SERVER_STATION_ID,
    );
    let peer = arkret_sdk::contact_operations::ContactPeer::Human {
        account_id: crate::test_support::authority_at_station(
            "ak:did_core:web:query-peer.example",
            crate::test_support::SERVER_STATION_ID,
        ),
    };
    let foreground = query_lock(&account, &peer).unwrap();
    let background = query_lock(&account, &peer).unwrap();
    assert!(std::sync::Arc::ptr_eq(&foreground, &background));
    let guard = foreground.lock().await;
    let first = begin_query(&account, &peer).unwrap();
    let waiting = background.lock();
    tokio::pin!(waiting);
    assert!(futures_util::poll!(&mut waiting).is_pending());
    assert!(query_is_current(&account, &peer, first));

    let mut other_station = account.clone();
    other_station.station_id =
        arkret_sdk::DidCoreId::new("ak:did_core:web:query-other-station.example").unwrap();
    assert!(
        query_lock(&other_station, &peer)
            .unwrap()
            .try_lock()
            .is_ok()
    );
    invalidate_query(&account, &peer);
    assert!(!query_is_current(&account, &peer, first));
    drop(guard);
    let _next_guard = waiting.await;
    let second = begin_query(&account, &peer).unwrap();
    assert!(query_is_current(&account, &peer, second));
    assert!(!query_is_current(&account, &peer, first));
}

#[tokio::test]
async fn cold_agent_chat_waits_for_binding_and_durable_peer_closes_human_bootstrap() {
    use arkret_sdk::direct_conversation::{
        DirectConversationPeerMlsAdmission as Admission,
        DirectConversationResolveResponseBody as Outcome,
    };
    let directory = tempfile::tempdir().unwrap();
    let account = crate::test_support::authority_at_station(
        "ak:did_core:web:cold-controller.example",
        crate::test_support::SERVER_STATION_ID,
    );
    let agent = crate::test_support::authority_at_station(
        "ak:did_core:web:cold-agent.example",
        crate::test_support::SERVER_STATION_ID,
    );
    let path = directory.path().join("state.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&crate::state::RootIndex {
            active_profile_id: Some("cold".into()),
            known_profiles: vec![crate::state::AccountIndexEntry {
                profile_id: "cold".into(),
                authority: account.clone(),
            }],
            ..Default::default()
        })
        .unwrap(),
    )
    .unwrap();
    let state = crate::state::LocalStateStore::with_path(path);
    let state = std::sync::Arc::new(std::sync::Mutex::new(state));
    let read = state.clone();
    let write = state.clone();
    let handle = crate::runtime::input::StateStoreHandle::new(
        move |callback| callback(&read.lock().unwrap()),
        move |callback| callback(&mut write.lock().unwrap()),
    );
    // No server is listening: completion must not fetch a founding prefix
    // and accidentally reinstall bootstrap application authority.
    let http = arkret_sdk::http_client::Client::builder("http://127.0.0.1:9/".parse().unwrap())
        .allow_insecure_localhost()
        .build()
        .unwrap();
    let realm = "ak:realm:ASOv-EoZPg5yuM1Pv__u1K8vD3Q9342GxwoWmkKwjqOn";
    let founding =
        arkret_sdk::EventId::new("ak:event:ASOv-EoZPg5yuM1Pv__u1K8vD3Q9342GxwoWmkKwjqOn").unwrap();
    let group = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [21; 32]);
    let binding = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [22; 32]);
    let actor = arkret_sdk::ActorId::account(account.clone());
    let epoch = crate::identity::device_directory::session_cache_epoch();
    for (peer, admission) in [
        (
            arkret_sdk::contact_operations::ContactPeer::Agent {
                actor_id: arkret_sdk::ActorId::account(agent.clone()),
                controller_account_id: account.clone(),
            },
            Admission::Pending,
        ),
        (
            arkret_sdk::contact_operations::ContactPeer::Agent {
                actor_id: arkret_sdk::ActorId::account(agent.clone()),
                controller_account_id: account.clone(),
            },
            Admission::Durable,
        ),
        (
            arkret_sdk::contact_operations::ContactPeer::Human {
                account_id: agent.clone(),
            },
            Admission::Durable,
        ),
    ] {
        handle
            .write(|state| state.save_direct_conversation_peer(realm.into(), peer.clone()))
            .unwrap();
        let sequence = begin_query(&account, &peer).unwrap();
        handle.write(|state| {
            state.set_direct_message_context(
                realm.into(),
                Some(crate::state::DirectMessageContext {
                    account: account.clone(),
                    session_epoch: epoch,
                    query_sequence: sequence,
                    authority_source:
                        arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1,
                    authority_event_ref: founding.clone(),
                    main_strand_id: arkret_sdk::StrandId::from_event_id(&founding),
                    group_state_ref: group.clone(),
                    structure_only: false,
                }),
            )
        });
        let coordinates = serde_json::from_value(json!({
            "pair_key":format!("sha256:{}", "ab".repeat(32)), "realm_id":realm,
            "main_strand_id":"ak:strand:AcoR1oH31En1_7UqsmGtCAr0ByQ_638Axv43HIC06sGg"
        }))
        .unwrap();
        let provisional = Outcome::Provisional {
            coordinates,
            authorization_basis: arkret_sdk::DirectConversationAuthorizationBasis::agent_controller(
                vec![founding.clone(), binding.clone()],
            ),
            group_state_ref: Some(group.clone()),
            initial_exact_pair_group_state_ref: Some(group.clone()),
            peer_mls_admission: admission,
        };
        install_resolved_message_context(
            &http,
            &handle,
            &account,
            epoch,
            sequence,
            peer.clone(),
            &provisional,
        )
        .await
        .unwrap();
        assert!(
            handle
                .read(|state| state.direct_message_context(realm, &actor))
                .is_none()
        );
        let mut coordinates = provisional.coordinates().unwrap().clone();
        coordinates.binding_event_ref = Some(binding.clone());
        let found = Outcome::Found {
            coordinates,
            group_state_ref: group.clone(),
            send_blockers: vec![],
        };
        install_resolved_message_context(&http, &handle, &account, epoch, sequence, peer, &found)
            .await
            .unwrap();
        let context = handle
            .read(|state| state.direct_message_context(realm, &actor))
            .unwrap();
        assert_eq!(
            context.authority_source,
            arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
        );
        assert_eq!(context.authority_event_ref, binding);
        assert_eq!(
            context.main_strand_id,
            found.coordinates().unwrap().main_strand_id,
        );
    }
}

fn founding_fixture() -> (
    arkret_sdk::RealmAuthorityBundle,
    arkret_identity::RealmAuthorityKeyMap,
    arkret_identity::RealmAuthorityFreshness,
    crate::models::BackfillView,
) {
    let realm =
        arkret_sdk::RealmId::new("ak:realm:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3").unwrap();
    let (bundle, keys, items) = crate::test_support::committed_event::verified_realm_fixture_as(
        realm,
        vec![
            ("ak.member.state".into(), json!({"membership":"join"})),
            ("ak.member.state".into(), json!({"membership":"join"})),
            ("ak.strand.create".into(), json!({})),
        ],
        "alice.example",
        "ak:device:0196419b-0000-7000-8000-000000000001",
    );
    let freshness = arkret_identity::RealmAuthorityFreshness::new(
        crate::test_support::committed_event::fixture_time(100),
        bundle.current_assertion.nonce.clone(),
    );
    let backfill = crate::models::BackfillView(arkret_wire::StreamScanResponseBody {
        endpoint_auth_bundles: vec![],
        committed_events: items
            .into_iter()
            .map(arkret_wire::CommittedEventView::Full)
            .collect(),
        readable_floor: None,
        truncated: false,
    });
    (bundle, keys, freshness, backfill)
}

#[test]
fn direct_founding_combines_verified_genesis_with_the_readable_signed_chain() {
    let (bundle, keys, freshness, backfill) = founding_fixture();
    assert_eq!(backfill.0.committed_events[0].commit().stream_position, 1);
    let exact = founding_genesis_prefix(
        &backfill,
        bundle.realm_id.as_str(),
        &bundle,
        &freshness,
        &keys,
    )
    .unwrap();
    assert_eq!(exact[0], bundle.genesis_event);
    for (event, committed) in exact[1..].iter().zip(&backfill.0.committed_events) {
        assert_eq!(Some(event), committed.reducer_input());
    }
    let mut with_genesis = backfill.clone();
    with_genesis.0.committed_events.insert(
        0,
        arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView {
            commit: bundle.genesis_commit.clone(),
            event: bundle.genesis_event.clone(),
        }),
    );
    assert_eq!(
        founding_genesis_prefix(
            &with_genesis,
            bundle.realm_id.as_str(),
            &bundle,
            &freshness,
            &keys
        )
        .unwrap(),
        exact
    );
}

#[test]
fn direct_founding_rejects_missing_reordered_tampered_and_signed_forked_history() {
    let (bundle, keys, freshness, backfill) = founding_fixture();
    let mut candidates = Vec::new();
    let mut missing = backfill.clone();
    missing.0.committed_events.remove(0);
    candidates.push(missing);
    let mut reversed = backfill.clone();
    reversed.0.committed_events.swap(0, 1);
    candidates.push(reversed);
    let mut tampered = backfill.clone();
    if let arkret_wire::CommittedEventView::Full(item) = &mut tampered.0.committed_events[1] {
        item.event
            .payload
            .insert("membership".into(), json!("leave"));
    }
    candidates.push(tampered);
    let mut invalid_commit = backfill.clone();
    if let arkret_wire::CommittedEventView::Full(item) = &mut invalid_commit.0.committed_events[2] {
        item.commit.commit_id = arkret_sdk::StreamCommitId::from_digest([99; 32]);
    }
    candidates.push(invalid_commit);
    let mut fork = backfill.clone();
    if let arkret_wire::CommittedEventView::Full(item) = &mut fork.0.committed_events[1] {
        item.commit.previous_commit_ref = Some(arkret_sdk::StreamCommitId::from_digest([98; 32]));
        item.commit = crate::test_support::committed_event::FixtureStation::did_web()
            .seal_commit(item.commit.clone());
    }
    candidates.push(fork);
    for candidate in candidates {
        assert!(
            founding_genesis_prefix(
                &candidate,
                bundle.realm_id.as_str(),
                &bundle,
                &freshness,
                &keys
            )
            .is_err()
        );
    }
    let mut replay = freshness.clone();
    replay.expected_nonce =
        arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode([9; 32])).unwrap();
    assert!(
        founding_genesis_prefix(&backfill, bundle.realm_id.as_str(), &bundle, &replay, &keys)
            .is_err()
    );
    assert!(
        founding_genesis_prefix(
            &backfill,
            "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            &bundle,
            &freshness,
            &keys
        )
        .is_err()
    );
}

#[test]
fn direct_mls_authority_tracks_founder_and_committed_binding_before_addressing() {
    let station = crate::test_support::committed_event::FixtureStation::did_web();
    let genesis = arkret_sdk::RealmGenesis::new(
        arkret_sdk::RealmPurpose::DirectConversation,
        arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_sdk::SecurityClass::Standard,
        station.service_id().clone(),
        arkret_sdk::JoinRule::Closed,
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::InviteOnly,
        None,
        None,
    )
    .unwrap();
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_sdk::Did::new("did:web:alice.example").unwrap(),
        arkret_sdk::DidUrl::new("did:web:alice.example#device").unwrap(),
    );
    let founder = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        station.service_id().clone(),
    ));
    let create = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        "ak.realm.create",
        arkret_sdk::ScopeRef::RealmGenesis,
        founder.clone(),
        json!({"object":genesis}),
    )
    .with_created_at(crate::test_support::committed_event::fixture_time(0))
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    let governance = arkret_sdk::MlsGovernanceBindingPayload::realm(
        create.require_realm_id().unwrap(),
        Some(create.event_id.clone()),
        0,
        1,
        0,
    )
    .unwrap();
    let bytes = [1_u8, 2, 3, 4];
    let envelope = arkret_sdk::MlsCommitEnvelope {
        group_id: governance.mls_group_id().unwrap(),
        epoch: 1,
        commit: arkret_sdk::base64url_encode(bytes),
        commit_digest: arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(bytes)).unwrap(),
        ratchet_tree: None,
    };
    let (info, tree) = crate::test_support::content::public_refs(b"group info", b"tree");
    let commit = arkret_sdk::MlsCommitPayload::new(
        create.event_id.clone(),
        0,
        &envelope,
        governance,
        info,
        tree,
    )
    .unwrap();
    let intent: crate::operation::EventIntent = serde_json::from_value(json!({
        "kind":"ak.mls.commit", "scope_ref":{"kind":"realm","realm_id":create.require_realm_id().unwrap()},
        "actor_id":founder, "created_at":"2026-05-19T00:00:00.000Z", "payload":commit
    }))
    .unwrap();
    let coordinates: arkret_sdk::direct_conversation::DirectConversationCoordinates =
        serde_json::from_value(json!({
            "pair_key": format!("sha256:{}", "ab".repeat(32)), "realm_id":create.require_realm_id().unwrap(),
            "main_strand_id":"ak:strand:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3"
        }))
        .unwrap();
    let provisional =
        arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Provisional {
            coordinates: coordinates.clone(),
            authorization_basis: arkret_sdk::DirectConversationAuthorizationBasis::accepted_contact(
                vec![
                    create.event_id.clone(),
                    arkret_sdk::EventId::new(
                        "ak:event:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3",
                    )
                    .unwrap(),
                ],
            ),
            group_state_ref: Some(create.event_id.clone()),
            initial_exact_pair_group_state_ref: None,
            peer_mls_admission:
                arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Missing,
        };
    let authorized = mls_authoring_intent(&intent, &create, &provisional).unwrap();
    assert_eq!(
        authorized.authorization_ref().unwrap().as_str(),
        arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1
    );
    assert_eq!(
        authorized.semantic_refs()[0],
        arkret_sdk::SemanticRef::new(
            create.event_id.to_string(),
            "direct_conversation_founding_unit"
        )
    );
    assert_ne!(
        authorized
            .clone()
            .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap()
            .event_id,
        intent
            .clone()
            .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap()
            .event_id
    );
    let revalidated = mls_authoring_intent(&authorized, &create, &provisional).unwrap();
    assert_eq!(
        revalidated
            .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap()
            .event_id,
        authorized
            .clone()
            .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap()
            .event_id
    );
    let mut completing = provisional.clone();
    if let arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Provisional {
        initial_exact_pair_group_state_ref,
        peer_mls_admission,
        ..
    } = &mut completing
    {
        *initial_exact_pair_group_state_ref = Some(create.event_id.clone());
        *peer_mls_admission =
            arkret_sdk::direct_conversation::DirectConversationPeerMlsAdmission::Durable;
    }
    assert!(mls_authoring_intent(&intent, &create, &completing).is_err());
    let mut other = create.clone();
    other.actor_id = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        station.service_id().clone(),
    ));
    assert!(mls_authoring_intent(&intent, &other, &provisional).is_err());
    let binding = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [3; 32]);
    let strand = coordinates.main_strand_id.clone();
    let mut bound_coordinates = coordinates;
    bound_coordinates.binding_event_ref = Some(binding.clone());
    let found = arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Found {
        coordinates: bound_coordinates,
        group_state_ref: binding.clone(),
        send_blockers: vec![],
    };
    let authorized = mls_authoring_intent(&intent, &create, &found).unwrap();
    assert_eq!(
        authorized.authorization_ref().unwrap().as_str(),
        arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_PARTICIPANT_V1
    );
    assert_eq!(
        authorized.semantic_refs()[0],
        arkret_sdk::SemanticRef::new(binding.to_string(), "direct_conversation_binding")
    );
    let mut message = serde_json::to_value(&intent).unwrap();
    message["kind"] = json!("ak.message.create");
    message["payload"] = json!(arkret_sdk::MessageCreatePayload::with_content(
        strand,
        "discussion",
        arkret_sdk::ContentBlock::text("message"),
    ));
    let message: crate::operation::EventIntent = serde_json::from_value(message).unwrap();
    let provisional_message = participant_authoring_intent(
        &message,
        arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1,
        &create.event_id,
    )
    .unwrap();
    let stable_message = participant_authoring_intent(
        &message,
        arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
        &binding,
    )
    .unwrap();
    assert!(needs_new_message_material(&provisional_message, &stable_message).unwrap());
    assert!(!needs_new_message_material(&provisional_message, &provisional_message).unwrap());
    assert!(needs_new_message_material(&stable_message, &provisional_message).is_err());
    assert!(needs_new_message_material(&provisional_message, &message).is_err());
    for (source, reference, role) in [
        (
            arkret_wire::AuthoritySourceId::DirectConversationParticipantV1,
            binding.clone(),
            "direct_conversation_binding",
        ),
        (
            arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1,
            create.event_id.clone(),
            "direct_conversation_founding_unit",
        ),
    ] {
        let prepared = participant_authoring_intent(&message, source, &reference).unwrap();
        let frozen = prepared.pre_encryption_outer_event().unwrap();
        let revalidated = participant_authoring_intent(&prepared, source, &reference).unwrap();
        assert_eq!(revalidated, prepared);
        assert_eq!(revalidated.pre_encryption_outer_event().unwrap(), frozen);
        let stale = arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [79; 32]);
        assert!(participant_authoring_intent(&prepared, source, &stale).is_err());
        let other_source =
            if source == arkret_wire::AuthoritySourceId::DirectConversationParticipantV1 {
                arkret_wire::AuthoritySourceId::DirectConversationBootstrapParticipantV1
            } else {
                arkret_wire::AuthoritySourceId::DirectConversationParticipantV1
            };
        assert!(participant_authoring_intent(&prepared, other_source, &reference).is_err());
        assert!(
            participant_authoring_intent(
                &prepared.clone().with_optional_authorization_ref(None),
                source,
                &reference,
            )
            .is_err()
        );
        assert!(
            participant_authoring_intent(
                &prepared
                    .clone()
                    .with_semantic_ref(arkret_sdk::SemanticRef::new(reference.to_string(), role)),
                source,
                &reference,
            )
            .is_err()
        );
        let signed_content = revalidated
            .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
            .unwrap();
        assert_eq!(
            arkret_models_crypto::EventContentMaterial::outer_event_for(signed_content.event())
                .unwrap(),
            frozen
        );
        assert_eq!(
            signed_content.authorization_ref.as_ref().unwrap().as_str(),
            source.as_str()
        );
        assert_eq!(
            signed_content.semantic_refs,
            vec![arkret_sdk::SemanticRef::new(reference.to_string(), role)]
        );
        assert!(
            participant_authoring_intent(
                &message.clone().with_executed_by(create.actor_id.clone()),
                source,
                &reference
            )
            .is_err()
        );
    }
    assert!(
        participant_authoring_intent(
            &message,
            arkret_wire::AuthoritySourceId::DirectConversationRepairV1,
            &binding
        )
        .is_err()
    );
    let unavailable = arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::TemporarilyUnavailable { retry_after_ms:None };
    assert!(mls_authoring_intent(&intent, &create, &unavailable).is_err());
    let mut wrong = found;
    if let arkret_sdk::direct_conversation::DirectConversationResolveResponseBody::Found {
        coordinates,
        ..
    } = &mut wrong
    {
        coordinates.realm_id =
            arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap();
    }
    assert!(mls_authoring_intent(&intent, &create, &wrong).is_err());
}

#[test]
fn direct_binding_never_invents_a_missing_founding_prefix() {
    let (bundle, keys, freshness, _) = founding_fixture();
    let empty = crate::models::BackfillView(arkret_wire::StreamScanResponseBody {
        endpoint_auth_bundles: vec![],
        committed_events: Vec::new(),
        readable_floor: None,
        truncated: false,
    });
    assert!(
        super::founding_genesis_prefix(
            &empty,
            "ak:realm:AWgGCEbMHnelRQfzqg1C_onV9Ej_FdpdAZyM_JoFgAd3",
            &bundle,
            &freshness,
            &keys,
        )
        .is_err()
    );
}
