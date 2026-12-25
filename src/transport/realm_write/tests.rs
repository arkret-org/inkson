use super::*;

const REALM_ID: &str = "ak:realm:AT3p9polsnQ_WOix32QZimMdE2zPe62HptJu2PaO3V1h";
const ACTOR_ID: &str = "ak:did_core:web:alice.example";
const SERVICE_DID: &str = "did:web:server.example";

fn committed_row(event: arkret_sdk::Event) -> arkret_wire::CommittedEventView {
    let commit = arkret_wire::StreamCommit {
        commit_id: arkret_wire::StreamCommitId::from_digest([1; 32]),

        stream_ref: arkret_wire::StreamRef::from_scope(
            &event.scope_ref,
            Some(event.require_realm_id().unwrap().clone()),
        )
        .unwrap(),
        stream_position: 0,
        previous_commit_ref: None,
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            arkret_wire::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [9; 32]),
        ),
        committed_at: "2026-09-20T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap(),
        producer_signer_fact_digest: None,
        signature: arkret_wire::DetachedObjectSignature {
            verification_method: arkret_wire::DidUrl::new("did:web:authority.example#key-1")
                .unwrap(),
            created_at: "2026-09-20T00:00:00Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap(),
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        },
    };
    arkret_wire::CommittedEventView::Full(arkret_wire::CommittedEventFullView { commit, event })
}

#[test]
fn latest_alias_payload_folds_accepted_declaration_and_tombstone() {
    let declaration =
        build_realm_alias_event(REALM_ID, ACTOR_ID, SERVICE_DID, "engineering").unwrap();
    let tombstone = build_realm_alias_tombstone_event(REALM_ID, ACTOR_ID).unwrap();
    let rows = vec![
        committed_row(crate::operation::author_for_test(&declaration).into_event()),
        committed_row(crate::operation::author_for_test(&tombstone).into_event()),
    ];
    let latest = latest_realm_alias_payload(&rows)
        .unwrap()
        .expect("alias history has a current value");
    let payload = serde_json::from_value::<arkret_sdk::RealmAliasPayload>(latest).unwrap();
    assert!(payload.alias().is_none());
}

#[test]
fn latest_alias_payload_ignores_unrelated_events() {
    let alias = build_realm_alias_event(REALM_ID, ACTOR_ID, SERVICE_DID, "engineering").unwrap();
    let unrelated = build_realm_state_event_for_station::<arkret_sdk::event_spec::RealmProfile>(
        crate::test_support::core_id(crate::test_support::STATION_ID),
        REALM_ID,
        ACTOR_ID,
        arkret_sdk::DigestSuite::Sha256,
        arkret_sdk::RealmProfilePayload::new(
            None,
            arkret_sdk::RealmProfile::new("Engineering").unwrap(),
        ),
    )
    .unwrap();
    let latest = latest_realm_alias_payload(&[
        committed_row(crate::operation::author_for_test(&alias).into_event()),
        committed_row(crate::operation::author_for_test(&unrelated).into_event()),
    ])
    .unwrap()
    .expect("alias remains current");
    let payload = serde_json::from_value::<arkret_sdk::RealmAliasPayload>(latest).unwrap();
    assert_eq!(
        payload.alias().map(arkret_sdk::RealmAlias::canonical),
        Some("engineering:server.example")
    );
}

#[test]
fn realm_profile_replacement_is_a_closed_typed_event() {
    let replacement = build_realm_profile_replacement_event(
        REALM_ID,
        ACTOR_ID,
        arkret_sdk::DigestSuite::Sha256,
        None,
        arkret_sdk::RealmProfile::new("Platform").unwrap(),
    )
    .unwrap();
    let authored = crate::operation::author_for_test(&replacement);
    assert_eq!(authored.kind, arkret_sdk::EventKind::RealmProfile);
    let payload = serde_json::from_value::<arkret_sdk::RealmProfilePayload>(Value::Object(
        authored.payload.clone().into_iter().collect(),
    ))
    .unwrap();
    assert!(payload.expected_commit_id.is_none());
    assert_eq!(payload.profile.title, "Platform");

    arkret_event_draft::validate_event_payload(
        &authored.kind,
        &serde_json::to_value(&authored.payload).unwrap(),
    )
    .unwrap();
}

#[test]
fn realm_profile_update_ui_emits_the_same_closed_replacement_carrier() {
    let cid = arkret_sdk::StreamCommitId::from_digest([7; 32]);
    let update = build_realm_profile_update_event(
        REALM_ID,
        ACTOR_ID,
        arkret_sdk::DigestSuite::Sha256,
        Some(cid.clone()),
        arkret_sdk::RealmProfile::new("Product").unwrap(),
    )
    .unwrap();
    let event = crate::operation::author_for_test(&update);
    assert_eq!(event.kind, arkret_sdk::EventKind::RealmProfile);
    assert_eq!(event.payload["expected_commit_id"], serde_json::json!(cid));
    assert_eq!(
        event.payload["profile"]["title"],
        serde_json::json!("Product")
    );
}
