use arkret_wire::{CurrentRevision, StreamCommitId};

use super::*;

const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

#[test]
fn local_authorization_preview_binds_the_owner_to_its_exact_station() {
    use arkret_wire::{
        AccountId, ActorId, CapabilityActionId, RealmAuthorityRootValue, WireResourceSelector,
    };

    let principal = "ak:did_core:web:owner.example".parse().unwrap();
    let owner = ActorId::account(AccountId::new(
        principal,
        "ak:did_core:web:station.example".parse().unwrap(),
    ));
    let foreign = ActorId::account(AccountId::new(
        owner.signing_principal_id().unwrap().clone(),
        "ak:did_core:web:foreign.example".parse().unwrap(),
    ));
    let root = entry(
        CurrentSelector::RealmAuthorityRoot,
        0,
        serde_json::to_value(RealmAuthorityRootValue {
            controller_actor_id: owner.clone(),
            controller_epoch: 0,
            authority_generation: 0,
            authority_event_ref: arkret_wire::EventId::from_digest(
                arkret_sdk::canonical::DigestSuite::Sha256,
                [8; 32],
            ),
        })
        .unwrap(),
    );
    let target = WireResourceSelector::realm(REALM.parse().unwrap());
    let now = "2026-12-05T18:00:00Z".parse().unwrap();
    let action = CapabilityActionId::REALM_OWNER;
    assert_eq!(
        local_authorization_preview(&[], &owner, action, &target, now),
        None
    );
    assert_eq!(
        local_authorization_preview(std::slice::from_ref(&root), &foreign, action, &target, now),
        None
    );
    assert_eq!(
        local_authorization_preview(&[root], &owner, action, &target, now),
        Some(vec![])
    );
}

#[test]
fn cold_call_roster_retains_leave_and_rejects_wrong_axis_provenance() {
    use serde_json::json;
    let call = arkret_sdk::CallId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::canonical::DigestSuite::Sha256,
        [8; 32],
    ));
    let actor = json!({"kind":"account","account_id":{"principal_id":"ak:did_core:web:participant.example","station_id":"ak:did_core:web:station.example"}});
    let device = "ak:device:01904100-0000-7000-8000-00000000000a";
    // Trusted-storage fixture: signatures were verified before publication.
    // This test exercises the consumer fold and provenance, not cryptography.
    let assertion = |position, previous: StreamCommitId, value| {
        let event = arkret_sdk::EventId::from_digest(
            arkret_sdk::canonical::DigestSuite::Sha256,
            [position as u8; 32],
        );
        let rev = revision(position);
        let mut result = json!({"tag_id":format!("{event}:7"),"value":value,"source_commit":{
            "commit_id":rev.commit_id,
            "stream_ref":{"kind":"realm","realm_id":REALM},
            "stream_position":position,"previous_commit_id":previous,
            "event_id":event,"governance_generation":"0","authority_ref":event,
            "committed_at":"2026-10-15T00:00:00.000Z",
            "signature":{
                "verification_method":"did:web:authority.example#key-1",
                "created_at":"2026-10-15T00:00:00.000Z",
                "signature":arkret_sdk::canonical::base64url_encode([0;64])}
        }});
        let mut unsigned = result["source_commit"].clone();
        unsigned.as_object_mut().unwrap().remove("commit_id");
        unsigned.as_object_mut().unwrap().remove("signature");
        result["source_commit"]["commit_id"] = json!(StreamCommitId::from_digest(
            arkret_sdk::canonical::sha256_bytes(
                arkret_sdk::canonical::canonical_json_bytes(&unsigned).unwrap()
            )
        ));
        result
    };
    let joined = assertion(
        1,
        revision(0).commit_id,
        json!({"operation":"join","participant":{"actor_id":actor,"endpoint":{"kind":"device","device_id":device}}}),
    );
    let join_revision = CurrentRevision {
        commit_id: serde_json::from_value(joined["source_commit"]["commit_id"].clone()).unwrap(),
        stream_position: 1,
    };
    let left = assertion(
        2,
        join_revision.commit_id.clone(),
        json!({"operation":"leave","actor_id":actor,"endpoint":{"kind":"device","device_id":device},"expected_commit_id":join_revision.commit_id}),
    );
    let roster_revision = CurrentRevision {
        commit_id: serde_json::from_value(left["source_commit"]["commit_id"].clone()).unwrap(),
        stream_position: 2,
    };
    let mut rows = vec![
        entry(
            CurrentSelector::CallState {
                call_id: call.clone(),
            },
            0,
            json!({"from":null,"to":"ringing"}),
        ),
        entry(
            CurrentSelector::CallRoster {
                call_id: call.clone(),
            },
            2,
            json!({"entries":[],"last_source":left}),
        ),
    ];
    let CurrentState::Value { revision, .. } = &mut rows[1];
    *revision = roster_revision;
    assert!(
        RealmCurrentView::new(REALM, rows.clone(), false)
            .unwrap()
            .into_call_view()
            .is_none()
    );
    assert!(
        RealmCurrentView::new(REALM, rows.clone(), true)
            .unwrap()
            .into_call_view()
            .unwrap()
            .call_roster(&call)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    let mut bad = rows;
    let CurrentState::Value { value, .. } = &mut bad[1];
    value["last_source"]["tag_id"] = json!("wrong-axis:7");
    assert!(
        RealmCurrentView::new(REALM, bad, true)
            .unwrap()
            .into_call_view()
            .unwrap()
            .call_roster(&call)
            .is_err()
    );
}

#[test]
fn membership_reconciliation_requires_a_complete_verified_cut() {
    let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:member.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    let rows = vec![entry(
        CurrentSelector::MemberState {
            actor_id: actor.clone(),
        },
        1,
        serde_json::json!({"membership":"join"}),
    )];
    assert_eq!(
        RealmCurrentView::new(REALM, rows.clone(), false)
            .unwrap()
            .complete_joined_members()
            .unwrap(),
        None,
    );
    assert_eq!(
        RealmCurrentView::new(REALM, rows, true)
            .unwrap()
            .complete_joined_members()
            .unwrap(),
        Some(std::collections::BTreeSet::from([actor])),
    );
}

fn revision(position: u64) -> CurrentRevision {
    let mut digest = [0; 32];
    digest[..8].copy_from_slice(&position.to_be_bytes());
    CurrentRevision {
        commit_id: StreamCommitId::from_digest(digest),
        stream_position: position,
    }
}

fn entry(selector: CurrentSelector, position: u64, value: Value) -> CurrentState {
    CurrentState::Value {
        selector,
        revision: revision(position),
        value,
    }
}

fn realm_scope() -> arkret_sdk::ScopeRef {
    arkret_sdk::ScopeRef::Realm {
        realm_id: RealmId::new(REALM).unwrap(),
    }
}

fn mls_group_value() -> Value {
    serde_json::json!({
        "effective_scope": {"kind": "realm", "realm_id": REALM},
        "genesis_event_id": "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        "current_mls_commit_event_id":
            "ak:event:AQM8rE4gp8l4axkSbbb9_dkqwWE8ZPYHwFsC24o2mrIL",
        "epoch": "4",
        "current_key_access_revision": "2",
        "covered_key_access_revision": "2",
        "public_tree_ref":
            "ak:blob:sha256:431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460"
    })
}

#[test]
fn a_realm_view_is_ready_once_profile_and_policy_are_current() {
    let profile = entry(
        CurrentSelector::RealmProfile,
        3,
        serde_json::json!({"schema": "ak.schema.realm_profile.v1", "title": "Launch"}),
    );
    let policy = entry(
        CurrentSelector::RealmSettings,
        4,
        crate::test_support::realm_settings(),
    );
    assert!(!required_realm_values_ready(std::slice::from_ref(&profile)));
    let entries = vec![profile, policy];
    assert!(required_realm_values_ready(&entries));
    assert!(
        RealmCurrentView::new(REALM, entries.clone(), true)
            .unwrap()
            .ready()
    );
    assert!(
        !RealmCurrentView::new(REALM, entries, false)
            .unwrap()
            .ready()
    );
}

#[test]
fn direct_current_uses_fixed_genesis_policy_only_at_a_complete_cut() {
    let genesis = arkret_sdk::RealmGenesis::new(
        arkret_sdk::RealmPurpose::DirectConversation,
        arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_sdk::SecurityClass::Standard,
        arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        arkret_sdk::JoinRule::Closed,
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::InviteOnly,
        None,
        None,
    )
    .unwrap();
    let value = serde_json::to_value(&genesis).unwrap();
    let entries = vec![entry(CurrentSelector::RealmGenesis, 0, value.clone())];
    let baseline = RealmCurrentView::new(REALM, entries.clone(), true).unwrap();
    assert_eq!(
        baseline.effective_schema_refs(),
        Some(vec![arkret_sdk::SchemaId::RealmV1])
    );
    assert_eq!(baseline.entries.len(), 1);
    assert!(
        RealmCurrentView::new(REALM, entries.clone(), false)
            .unwrap()
            .effective_schema_refs()
            .is_none()
    );
    let mut written = entries.clone();
    written.push(entry(
        CurrentSelector::RealmSettings,
        1,
        {let mut value=crate::test_support::realm_settings(); value["schema_refs"]=serde_json::json!(["ak.schema.strand.v1","ak.schema.realm.v1"]);value},
    ));
    assert_eq!(
        RealmCurrentView::new(REALM, written, true)
            .unwrap()
            .effective_schema_refs(),
        Some(vec![
            arkret_sdk::SchemaId::StrandV1,
            arkret_sdk::SchemaId::RealmV1
        ])
    );
    assert!(
        RealmCurrentView::new(REALM, entries.clone(), true)
            .unwrap()
            .ready()
    );
    assert!(
        !RealmCurrentView::new(REALM, entries, false)
            .unwrap()
            .ready()
    );
    for (field, invalid) in [
        ("purpose", serde_json::json!("collaboration")),
        ("initial_join_rule", serde_json::json!("invite")),
        (
            "initial_history_access",
            serde_json::json!("all_history_for_current_members"),
        ),
        ("initial_discoverability", serde_json::json!("listed")),
        ("unexpected", serde_json::json!(true)),
    ] {
        let mut invalid_genesis = value.clone();
        invalid_genesis[field] = invalid;
        let entries = vec![entry(CurrentSelector::RealmGenesis, 0, invalid_genesis)];
        assert!(
            !RealmCurrentView::new(REALM, entries, true).unwrap().ready(),
            "{field}"
        );
    }
}

#[test]
fn a_scope_is_encrypted_exactly_when_it_has_an_accepted_mls_genesis() {
    let plaintext = vec![entry(
        CurrentSelector::RealmProfile,
        1,
        serde_json::json!({"schema": "ak.schema.realm_profile.v1", "title": "Open"}),
    )];
    let complete = RealmCurrentView::new(REALM, plaintext.clone(), true).unwrap();
    assert_eq!(
        complete.scope_mls_current(&realm_scope()),
        ScopeMlsCurrent::NotActivated
    );

    let activated = vec![entry(
        CurrentSelector::MlsGroup {
            scope_ref: realm_scope(),
        },
        9,
        mls_group_value(),
    )];
    let group = current_mls_group(&activated, &realm_scope()).expect("current MLS group");
    assert_eq!(group.epoch, 4);
    let view = RealmCurrentView::new(REALM, activated, false).unwrap();
    assert_eq!(
        crate::views::helpers::scope_mls_activation(
            &std::collections::BTreeMap::<String, serde_json::Value>::new(),
            Some(&view),
            REALM,
        ),
        Some(true),
        "accepted Realm MLS does not require a navigation projection"
    );
    assert_eq!(
        view.scope_mls_current(&realm_scope()),
        ScopeMlsCurrent::Activated(group)
    );
}

#[test]
fn an_incomplete_cut_never_answers_plaintext() {
    let rows = vec![entry(
        CurrentSelector::RealmProfile,
        1,
        serde_json::json!({"schema": "ak.schema.realm_profile.v1", "title": "Open"}),
    )];
    let partial = RealmCurrentView::new(REALM, rows, false).unwrap();
    assert_eq!(
        partial.scope_mls_current(&realm_scope()),
        ScopeMlsCurrent::Unknown
    );
    assert_eq!(partial.scope_mls_current(&realm_scope()).activated(), None);
    let other = arkret_sdk::ScopeRef::Realm {
        realm_id: RealmId::new("ak:realm:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM").unwrap(),
    };
    let complete = RealmCurrentView::new(REALM, Vec::new(), true).unwrap();
    assert_eq!(complete.scope_mls_current(&other), ScopeMlsCurrent::Unknown);
}

#[test]
fn a_mls_value_for_another_scope_cannot_activate_this_scope() {
    let mut wrong_scope = mls_group_value();
    wrong_scope["effective_scope"]["realm_id"] =
        serde_json::json!("ak:realm:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM");
    let entries = [entry(
        CurrentSelector::MlsGroup {
            scope_ref: realm_scope(),
        },
        9,
        wrong_scope,
    )];
    assert!(current_mls_group(&entries, &realm_scope()).is_none());
}

#[test]
fn a_current_mls_group_for_another_realm_is_refused_by_the_bounded_view() {
    let other = arkret_sdk::ScopeRef::Realm {
        realm_id: RealmId::new("ak:realm:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM").unwrap(),
    };
    let entries = vec![entry(
        CurrentSelector::MlsGroup { scope_ref: other },
        2,
        mls_group_value(),
    )];
    let error = RealmCurrentView::new(REALM, entries, true).unwrap_err();
    assert!(
        error.to_string().contains("belongs to another Realm"),
        "unexpected error: {error}"
    );
}

#[test]
fn the_profile_summary_is_copied_without_the_typed_rows() {
    let entries = vec![entry(
        CurrentSelector::RealmProfile,
        5,
        serde_json::json!({
            "schema": "ak.schema.realm_profile.v1",
            "title": "Launch planning",
            "summary": "Q4"
        }),
    )];
    let mut projection = serde_json::json!({});
    apply_profile_summary(&mut projection, &entries).unwrap();
    assert_eq!(projection["summary"]["title"], "Launch planning");
    assert_eq!(projection["summary"]["summary"], "Q4");
    assert!(projection.get("current").is_none());
}

#[test]
fn a_view_answers_only_for_its_own_realm() {
    let view = RealmCurrentView::new(REALM, Vec::new(), true).unwrap();
    assert_eq!(view.entries_for(REALM), Some(&[][..]));
    assert_eq!(
        view.entries_for("ak:realm:AV1bzsPGpTD74Cq12d9EOrCkieTddiSndS0kDtK1W2hM"),
        None
    );
}

#[test]
fn reactions_use_active_current_without_historical_add_or_epoch_plaintext() {
    let realm: RealmId = REALM.parse().unwrap();
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let target = arkret_sdk::MessageId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [91; 32],
    ));
    let actor = arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ));
    let target_row = entry(
        CurrentSelector::MessageRevision {
            message_id: target.clone(),
        },
        10,
        serde_json::json!({}),
    );
    let reaction = entry(
        CurrentSelector::MessageReactions {
            target_ref: target.to_string(),
        },
        10,
        serde_json::json!({"entries":[{"actor_id":actor,"key":"👍","source":{
            "event_id":arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256,[92;32]),
            "commit_id":arkret_sdk::StreamCommitId::from_digest([2;32]),
            "stream_ref":{"kind":"realm","realm_id":realm},"stream_position":2
        }}]}),
    );
    let view =
        RealmCurrentView::new(REALM, vec![target_row.clone(), reaction.clone()], true).unwrap();
    let members = view.message_reactions(&target, &scope).unwrap().unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].actor_id, actor);
    assert_eq!(members[0].source.stream_position, 2);
    let empty = entry(
        CurrentSelector::MessageReactions {
            target_ref: target.to_string(),
        },
        11,
        serde_json::json!({"entries":[]}),
    );
    let cleared = RealmCurrentView::new(REALM, vec![target_row.clone(), empty], true).unwrap();
    assert!(
        cleared
            .message_reactions(&target, &scope)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    let partial =
        RealmCurrentView::new(REALM, vec![target_row.clone(), reaction.clone()], false).unwrap();
    assert!(
        partial
            .message_reactions(&target, &scope)
            .unwrap()
            .is_none()
    );
    let recovery = RealmCurrentView::new(REALM, vec![reaction.clone()], true).unwrap();
    let recovered = recovery
        .message_reactions(&target, &scope)
        .unwrap()
        .unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].actor_id, actor);
    assert_eq!(recovered[0].source.stream_position, 2);
    let redacted = RealmCurrentView::new(
        REALM,
        vec![
            target_row,
            reaction,
            entry(
                CurrentSelector::ObjectRedaction {
                    target_ref: target.to_string(),
                },
                11,
                serde_json::json!({}),
            ),
        ],
        true,
    )
    .unwrap();
    assert!(
        redacted
            .message_reactions(&target, &scope)
            .unwrap()
            .is_none()
    );
}
