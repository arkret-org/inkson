// Shared signed originals and current cuts for SQLite and IndexedDB searches.
use arkret_sdk::*;
use arkret_test_kit::signed_event::SignedEventFixtureBuilder;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

pub fn at(seconds: i64) -> arkret_canonical::Timestamp {
    arkret_canonical::Timestamp::from_parts(1_800_000_000 + seconds, 0).unwrap()
}

// Only used before computing the content address. Both seals replace it
// with an Ed25519 signature over the final ID and check the resulting object.
fn unsigned_placeholder() -> DetachedObjectSignature {
    DetachedObjectSignature {
        verification_method: DidUrl::new("did:web:station.example#realm-authority").unwrap(),
        created_at: at(50),
        signature: arkret_wire::Base64UrlString::new(arkret_sdk::base64url_encode([0u8; 64]))
            .unwrap(),
    }
}

fn signature(value: &Value, context: DetachedSignatureContext) -> DetachedObjectSignature {
    arkret_signatures::detached_object::sign_detached_object(
        value,
        context,
        DidUrl::new("did:web:station.example#realm-authority").unwrap(),
        at(50),
        &SigningKey::from_bytes(&[0x71; 32]),
    )
    .unwrap()
}

pub fn state_projection(snapshot: &RealmStateSnapshot) -> RealmStateSnapshot {
    let mut state = snapshot.clone();
    state.current_state_entries.retain(|row| {
        !matches!(
            row,
            CurrentState::Value {
                selector: CurrentSelector::MessageRevision { .. },
                ..
            }
        )
    });
    state.current_state_entries.sort_by_key(|row| {
        let CurrentState::Value { selector, .. } = row;
        let sel = serde_json::to_value(selector).unwrap();
        (
            sel["kind"].as_str().unwrap().to_string(),
            canonical::canonical_json_bytes(&sel).unwrap(),
        )
    });
    state
}

pub(super) fn state_pages(snapshot: &RealmStateSnapshot) -> String {
    let state = state_projection(snapshot);
    let pages = state.compact_pages().unwrap();
    serde_json::to_string(&json!({"manifest":state,"pages":pages})).unwrap()
}

pub fn seal(snapshot: &mut RealmStateSnapshot) {
    // The local account frame also carries exact-read test rows. Sign only
    // the state projection that can appear on a snapshot page.
    let mut state = state_projection(snapshot);
    let mut identity = serde_json::to_value(&state).unwrap();
    identity.as_object_mut().unwrap().remove("signature");
    identity.as_object_mut().unwrap().remove("snapshot_id");
    snapshot.snapshot_id = RealmSnapshotId::from_digest(canonical::sha256_bytes(
        canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    state.snapshot_id = snapshot.snapshot_id.clone();
    let unsigned = canonical::canonical::unsigned_value(&state, &["signature"]).unwrap();
    snapshot.signature = signature(&unsigned, DetachedSignatureContext::RealmSnapshot);
    arkret_signatures::detached_object::verify_detached_object_signature(
        &snapshot.signature,
        &unsigned,
        DetachedSignatureContext::RealmSnapshot,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: SigningKey::from_bytes(&[0x71; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
        },
    )
    .unwrap();
}

fn accepted(event: Event, previous: Option<&CommittedEventFullView>) -> CommittedEventFullView {
    let mut commit = StreamCommit {
        commit_id: StreamCommitId::from_digest([0; 32]),

        stream_ref: StreamRef::from_scope(&event.scope_ref, None).unwrap(),
        stream_position: previous.map_or(0, |full| full.commit.stream_position + 1),
        previous_commit_ref: previous.map(|full| full.commit.commit_id.clone()),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone()),
        committed_at: at(50),
        producer_signer_fact_digest: None,
        signature: unsigned_placeholder(),
    };
    let identity =
        canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = StreamCommitId::from_digest(canonical::sha256_bytes(
        canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    let unsigned = canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
    commit.signature = signature(&unsigned, DetachedSignatureContext::StreamCommit);
    let full = CommittedEventFullView { commit, event };
    full.validate_shape().unwrap();
    full.event
        .verify_producer_proof_self_consistency(DigestSuite::Sha256)
        .unwrap();
    full
}

fn row(full: &CommittedEventFullView, selector: CurrentSelector, value: Value) -> CurrentState {
    CurrentState::Value {
        selector,
        revision: CurrentRevision {
            commit_id: full.commit.commit_id.clone(),
            stream_position: full.commit.stream_position,
        },
        value,
    }
}

pub fn redaction_value(
    original: &CommittedEventFullView,
    full: &CommittedEventFullView,
    target: &str,
) -> Value {
    let mut value = json!({"assertions":[{"tag_id":format!("{}:0",full.event.event_id),"value":full.event.payload}]});
    if target.starts_with("ak:message:") {
        value["redacted_message"] = json!({
            "schema":arkret_wire::SchemaId::MESSAGE_V1,
            "id":target,"revision_root_id":target,
            "effective_scope":original.event.scope_ref,
            "strand_id":original.event.payload["strand_id"],
            "state":"redacted","state_changed_at":full.commit.committed_at,
            "redaction_event_id":full.event.event_id
        });
        if let Some(fields) = full.event.payload.get("preserve").and_then(Value::as_array) {
            for field in fields {
                match field.as_str() {
                    Some("created_by") => {
                        value["redacted_message"]["created_by"] = json!(original.event.actor_id)
                    }
                    Some("created_at") => {
                        value["redacted_message"]["created_at"] = json!(original.event.created_at)
                    }
                    _ => {}
                }
            }
        }
    } else {
        let mut stub = json!({"event_id":target,"kind":original.event.kind,"scope_ref":original.event.scope_ref,
            "redaction_revision":{"commit_id":full.commit.commit_id,"stream_position":full.commit.stream_position}});
        if let Some(fields) = full.event.payload.get("preserve").and_then(Value::as_array) {
            for field in fields {
                match field.as_str() {
                    Some("actor_id") => stub["actor_id"] = json!(original.event.actor_id),
                    Some("created_at") => stub["created_at"] = json!(original.event.created_at),
                    _ => {}
                }
            }
        }
        value["redacted_event_stub"] = stub;
    }
    value
}

pub struct Fixture {
    pub snapshot: RealmStateSnapshot,
    pub originals: Vec<CommittedEventFullView>,
    pub actor: ActorId,
    pub message: CommittedEventFullView,
}

pub fn account_scope_removal_frame(realm: &RealmId) -> String {
    // The account list counter deliberately exceeds every Realm stream position.
    json!({"kind":"delta", "cursor":"ak:cursor:YQ", "realm_list_changes":{
        "upserts":[], "removals":[{"realm_id":realm, "revision":100_000}]
    }})
    .to_string()
}

pub fn account_scope_rejoin_frame(realm: &RealmId) -> String {
    json!({"kind":"delta", "cursor":"ak:cursor:Yg", "realm_list_changes":{
        "upserts":[{"realm_id":realm,"revision":100_001,"activity_position":1,"membership":"join"}],
        "removals":[]
    }})
    .to_string()
}

pub struct DisclosureStep {
    pub frame: String,
    pub snapshot: String,
    pub expected: Vec<CommittedEventFullView>,
}

pub struct PolicyCheck {
    pub now: arkret_canonical::Timestamp,
    pub expected: Vec<CommittedEventFullView>,
    pub recheck_at: Option<arkret_canonical::Timestamp>,
}

pub fn policy_cases() -> Vec<(&'static str, Fixture, Vec<PolicyCheck>)> {
    let mut cases = Vec::new();
    for scenario in [
        "allow",
        "deny",
        "unknown",
        "other_action",
        "other_strand",
        "equal_priority",
        "quarantine",
        "review",
        "window",
        "history_floor",
    ] {
        let mut fixture = Fixture::new();
        let mut value = json!({
            "id":"ak:policy:0198ff00-0000-7000-8000-000000000001",
            "schema":"ak.schema.policy.v1", "realm_id":&fixture.snapshot.realm_id,
            "policy_kind":"retention", "default_effect":"allow",
            "created_by":fixture.actor, "created_at":canonical::format_timestamp_canonical(at(6)),
            "rules":[{"rule_key":"read","kind":"action","effect":"deny","actions":["ak.strand.read"]}]
        });
        match scenario {
            "allow" | "history_floor" => {
                value["default_effect"] = json!("deny");
                value["rules"][0]["effect"] = json!("allow");
            }
            "unknown" => value["rules"][0]["conditions"] = json!({"unavailable_fact":true}),
            "other_action" => value["rules"][0]["actions"] = json!(["ak.message.create"]),
            "other_strand" => {
                value["rules"][0]["resources"] = json!([{
                    "kind":"strand", "realm_id":&fixture.snapshot.realm_id,
                    "resource_ref":StrandId::from_event_id(&fixture.originals[0].event.event_id)
                }])
            }
            "equal_priority" => value["rules"].as_array_mut().unwrap().push(json!({
                "rule_key":"also_allow","kind":"action","effect":"allow","actions":["ak.strand.read"]
            })),
            "quarantine" => value["rules"][0]["effect"] = json!("quarantine"),
            "review" => value["rules"][0]["effect"] = json!("require_review"),
            "window" => {
                value["not_before"] = json!(canonical::format_timestamp_canonical(at(20)));
                value["expires_at"] = json!(canonical::format_timestamp_canonical(at(30)));
            }
            _ => {}
        }
        let policy: arkret_models_kernel::governance::operation_wire::Policy =
            serde_json::from_value(value).unwrap();
        policy.validate().unwrap();
        fixture.install_policy(&policy);
        if scenario == "history_floor" {
            // A real later revision advances the Realm stream. A repeated
            // join would be an illegal same-state membership transition.
            fixture.revise_message();
            fixture
                .snapshot
                .retention_and_history_floor
                .stream_floors
                .iter_mut()
                .find(|floor| floor.stream_ref == fixture.message.commit.stream_ref)
                .unwrap()
                .oldest_position = fixture.message.commit.stream_position + 1;
            seal(&mut fixture.snapshot);
        }
        let checks = if scenario == "window" {
            [
                (19, true, Some(20)),
                (20, false, Some(30)),
                (29, false, Some(30)),
                (30, true, None),
            ]
            .into_iter()
            .map(|(now, visible, next)| PolicyCheck {
                now: at(now),
                expected: visible
                    .then(|| fixture.message.clone())
                    .into_iter()
                    .collect(),
                recheck_at: next.map(at),
            })
            .collect()
        } else {
            vec![PolicyCheck {
                now: at(20),
                expected: match scenario {
                    "allow" | "other_action" | "other_strand" => vec![fixture.message.clone()],
                    "history_floor" => vec![fixture.originals.last().unwrap().clone()],
                    _ => vec![],
                },
                recheck_at: None,
            }]
        };
        cases.push((scenario, fixture, checks));
    }
    cases
}

/// Event cropping is independent of the Message terminal state. The client
/// omits an unavailable complete signed source rather than editing its bytes.
pub fn event_redaction_cases() -> Vec<(&'static str, Vec<DisclosureStep>)> {
    let mut cases = Vec::new();
    for scenario in [
        "create",
        "create_empty_preserve",
        "create_metadata_preserve",
        "redaction_first",
        "revised_create",
        "revision",
        "other_event",
    ] {
        let mut fixture = Fixture::new();
        if matches!(scenario, "revised_create" | "revision") {
            fixture.revise_message();
        }
        let originals = fixture
            .originals
            .iter()
            .filter(|full| {
                matches!(
                    full.event.kind,
                    EventKind::MessageCreate | EventKind::MessageRevise
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        let target = match scenario {
            "revision" => originals.last().unwrap().event.event_id.clone(),
            "other_event" => EventId::from_digest(DigestSuite::Sha256, [111; 32]),
            _ => fixture.message.event.event_id.clone(),
        };
        let preserve = match scenario {
            "create_empty_preserve" => Some(vec![]),
            "create_metadata_preserve" => Some(vec!["actor_id".into(), "created_at".into()]),
            _ => None,
        };
        let mut steps = vec![DisclosureStep {
            frame: fixture.frame(scenario != "redaction_first"),
            snapshot: state_pages(&fixture.snapshot),
            expected: if scenario == "redaction_first" {
                vec![]
            } else {
                originals.clone()
            },
        }];
        fixture.redact_event_current(&target, preserve);
        // Cropping a create cannot withdraw an independently visible signed replacement.
        let expected = match scenario {
            "other_event" => originals,
            "revised_create" => vec![originals.last().unwrap().clone()],
            _ => vec![],
        };
        for full in [false, true, true] {
            steps.push(DisclosureStep {
                frame: fixture.frame(full),
                snapshot: state_pages(&fixture.snapshot),
                expected: expected.clone(),
            });
        }
        // Even a stale cut omitting the assertion cannot reopen an already
        // observed terminal crop when its old Full source is replayed.
        fixture.snapshot.current_state_entries.retain(|row| {
            !matches!(
                row,
                CurrentState::Value {
                    selector: CurrentSelector::ObjectRedaction { .. },
                    ..
                }
            )
        });
        seal(&mut fixture.snapshot);
        steps.push(DisclosureStep {
            frame: fixture.frame(true),
            snapshot: state_pages(&fixture.snapshot),
            expected,
        });
        cases.push((scenario, steps));
    }
    cases
}

/// Identical signed inputs and observations for SQLite and IndexedDB.
pub fn disclosure_cases() -> Vec<(&'static str, Vec<DisclosureStep>)> {
    let mut cases = Vec::new();
    for scenario in ["create", "withheld_first", "revised_create", "revision"] {
        let mut fixture = Fixture::new();
        if matches!(scenario, "revised_create" | "revision") {
            fixture.revise_message();
        }
        let expected = fixture
            .originals
            .iter()
            .filter(|full| {
                matches!(
                    full.event.kind,
                    EventKind::MessageCreate | EventKind::MessageRevise
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        let target = if scenario == "revision" {
            expected.last().unwrap().clone()
        } else {
            fixture.message.clone()
        };
        let full = CommittedEventView::Full(target.clone());
        let withheld: CommittedEventView = serde_json::from_value(json!({
            "commit":target.commit,"event_disclosure":{"status":"withheld"}
        }))
        .unwrap();
        let unrelated = fixture
            .originals
            .iter()
            .filter(|row| row.event.event_id != target.event.event_id)
            .cloned()
            .map(CommittedEventView::Full)
            .collect::<Vec<_>>();
        let mut steps = Vec::new();
        let mut push = |views: Vec<CommittedEventView>, visible: bool| {
            let mut frame: Value = serde_json::from_str(&fixture.frame(false)).unwrap();
            frame["realms_page"][fixture.snapshot.realm_id.as_str()]["committed_events"] =
                json!(views);
            steps.push(DisclosureStep {
                frame: frame.to_string(),
                snapshot: state_pages(&fixture.snapshot),
                expected: if visible {
                    expected.clone()
                } else if scenario == "revised_create" {
                    vec![expected.last().unwrap().clone()]
                } else {
                    vec![]
                },
            });
        };
        if scenario == "withheld_first" {
            let mut first = unrelated.clone();
            first.push(withheld.clone());
            push(first, false);
        } else {
            push(
                fixture
                    .originals
                    .iter()
                    .cloned()
                    .map(CommittedEventView::Full)
                    .collect(),
                true,
            );
        }
        push(vec![withheld.clone()], false);
        push(vec![], false);
        push(unrelated, false);
        push(vec![full.clone()], true);
        push(vec![full.clone()], true);
        push(vec![full.clone(), withheld.clone()], false);
        push(vec![full.clone()], true);
        push(vec![withheld.clone(), full.clone()], false);
        push(vec![full.clone()], true);
        push(vec![withheld], false);

        // Advance the signed head past all message rows before tightening the floor.
        let policy = serde_json::from_value(json!({
            "id":"ak:policy:0198ff00-0000-7000-8000-000000000002",
            "schema":"ak.schema.policy.v1", "realm_id":&fixture.snapshot.realm_id,
            "policy_kind":"retention", "default_effect":"allow",
            "created_by":fixture.actor, "created_at":canonical::format_timestamp_canonical(at(6)),
            "rules":[{"rule_key":"read","kind":"action","effect":"allow","actions":["ak.strand.read"]}]
        })).unwrap();
        fixture.install_policy(&policy);
        fixture
            .snapshot
            .retention_and_history_floor
            .stream_floors
            .iter_mut()
            .find(|floor| floor.stream_ref == target.commit.stream_ref)
            .unwrap()
            .oldest_position = fixture.originals.last().unwrap().commit.stream_position;
        seal(&mut fixture.snapshot);
        let mut frame: Value = serde_json::from_str(&fixture.frame(true)).unwrap();
        steps.push(DisclosureStep {
            frame: frame.to_string(),
            snapshot: state_pages(&fixture.snapshot),
            expected: vec![],
        });
        // Even a later disclosure under a readable floor cannot undo redaction.
        fixture
            .snapshot
            .retention_and_history_floor
            .stream_floors
            .iter_mut()
            .find(|floor| floor.stream_ref == target.commit.stream_ref)
            .unwrap()
            .oldest_position = 0;
        let message = MessageId::from_event_id(&fixture.message.event.event_id);
        fixture.redact_message_current(message.as_str());
        frame = serde_json::from_str(&fixture.frame(true)).unwrap();
        steps.push(DisclosureStep {
            frame: frame.to_string(),
            snapshot: state_pages(&fixture.snapshot),
            expected: vec![],
        });
        cases.push((scenario, steps));
    }
    cases
}

impl Fixture {
    pub fn install_policy(
        &mut self,
        policy: &arkret_models_kernel::governance::operation_wire::Policy,
    ) {
        let signer = arkret_test_kit::keys::seeded_signer(
            "did:web:alice.example".parse().unwrap(),
            DidUrl::new("did:web:alice.example#ak:device:0196419b-0000-7000-8000-000000000001")
                .unwrap(),
        );
        let event = SignedEventFixtureBuilder::new(
            "ak.policy.set",
            ScopeRef::Realm {
                realm_id: self.snapshot.realm_id.clone(),
            },
            self.actor.clone(),
            json!({"policy_id":policy.id,"value":policy}),
        )
        .with_created_at(at(6))
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        let previous = self
            .originals
            .iter()
            .rev()
            .find(|full| matches!(full.commit.stream_ref, StreamRef::Realm { .. }))
            .unwrap();
        let full = accepted(event, Some(previous));
        let head = self
            .snapshot
            .visible_stream_heads
            .iter_mut()
            .find(|head| head.stream_ref == full.commit.stream_ref)
            .unwrap();
        head.stream_position = full.commit.stream_position;
        head.commit_id = full.commit.commit_id.clone();
        self.snapshot.current_state_entries.push(row(
            &full,
            CurrentSelector::Policy {
                policy_id: policy.id.clone(),
            },
            json!(policy),
        ));
        self.originals.push(full);
        seal(&mut self.snapshot);
    }

    pub fn redact_event_current(&mut self, target: &EventId, preserve: Option<Vec<String>>) {
        let signer = arkret_test_kit::keys::seeded_signer(
            "did:web:alice.example".parse().unwrap(),
            DidUrl::new("did:web:alice.example#ak:device:0196419b-0000-7000-8000-000000000001")
                .unwrap(),
        );
        let mut payload = json!({"target_ref": target});
        if let Some(preserve) = preserve {
            payload["preserve"] = json!(preserve);
        }
        let event = SignedEventFixtureBuilder::new(
            "ak.redaction",
            self.message.event.scope_ref.clone(),
            self.actor.clone(),
            payload.clone(),
        )
        .with_created_at(at(7))
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        let full = accepted(event, self.originals.last());
        let head = self
            .snapshot
            .visible_stream_heads
            .iter_mut()
            .find(|head| head.stream_ref == full.commit.stream_ref)
            .unwrap();
        head.stream_position = full.commit.stream_position;
        head.commit_id = full.commit.commit_id.clone();
        self.snapshot.current_state_entries.push(row(
            &full,
            CurrentSelector::ObjectRedaction {
                target_ref: target.to_string(),
            },
            redaction_value(
                self.originals
                    .iter()
                    .find(|row| &row.event.event_id == target)
                    .unwrap_or(&self.message),
                &full,
                target.as_str(),
            ),
        ));
        seal(&mut self.snapshot);
    }

    pub fn change_revision(&mut self, scenario: &str) {
        let message_id = MessageId::from_event_id(&self.message.event.event_id);
        let position = self
            .snapshot
            .current_state_entries
            .iter()
            .position(|current| {
                matches!(current, CurrentState::Value {
                selector: CurrentSelector::MessageRevision { message_id: key }, ..
            } if key == &message_id)
            })
            .unwrap();
        if scenario == "missing" {
            self.snapshot.current_state_entries.remove(position);
        } else {
            let CurrentState::Value {
                selector,
                revision,
                value,
            } = &mut self.snapshot.current_state_entries[position];
            match scenario {
                "wrong_commit" => revision.commit_id = StreamCommitId::from_digest([91; 32]),
                "wrong_position" => revision.stream_position -= 1,
                "wrong_payload" => value["content"]["body"] = json!("different current body"),
                "wrong_target" => {
                    *selector = CurrentSelector::MessageRevision {
                        message_id: MessageId::from_event_id(&EventId::from_digest(
                            DigestSuite::Sha256,
                            [92; 32],
                        )),
                    }
                }
                "older_current" => {
                    self.snapshot.current_state_entries[position] = row(
                        &self.message,
                        CurrentSelector::MessageRevision { message_id },
                        json!(self.message.event.payload),
                    );
                }
                _ => panic!("unknown revision scenario"),
            }
        }
        seal(&mut self.snapshot);
    }

    pub fn revise_message(&mut self) {
        let signer = arkret_test_kit::keys::seeded_signer(
            "did:web:alice.example".parse().unwrap(),
            DidUrl::new("did:web:alice.example#ak:device:0196419b-0000-7000-8000-000000000001")
                .unwrap(),
        );
        let event = SignedEventFixtureBuilder::new(
            "ak.message.revise",
            self.message.event.scope_ref.clone(),
            self.actor.clone(),
            json!({
                "message_id": MessageId::from_event_id(&self.message.event.event_id),
                "creation_context": {
                    "strand_id": self.message.event.payload["strand_id"],
                    "created_by": self.message.event.actor_id,
                    "created_at": self.message.event.created_at
                },
                "expected_commit_id": self.message.commit.commit_id,
                "content": {"kind": "ak.content.text", "format": "plain", "body": "revised private realm needle"}
            }),
        )
        .with_created_at(at(6))
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        let previous = self
            .originals
            .iter()
            .rev()
            .find(|full| full.commit.stream_ref == self.message.commit.stream_ref)
            .unwrap();
        let full = accepted(event, Some(previous));
        let head = self
            .snapshot
            .visible_stream_heads
            .iter_mut()
            .find(|head| head.stream_ref == full.commit.stream_ref)
            .unwrap();
        head.stream_position = full.commit.stream_position;
        head.commit_id = full.commit.commit_id.clone();
        let selector = CurrentSelector::MessageRevision {
            message_id: MessageId::from_event_id(&self.message.event.event_id),
        };
        let current = self.snapshot.current_state_entries.iter_mut().find(|current| {
            matches!(current, CurrentState::Value { selector: key, .. } if key == &selector)
        }).unwrap();
        *current = row(&full, selector, json!(full.event.payload));
        self.originals.push(full);
        seal(&mut self.snapshot);
    }

    pub fn redact_message_current(&mut self, target: &str) {
        let payload = json!({"message_id":target});
        let signer = arkret_test_kit::keys::seeded_signer(
            "did:web:alice.example".parse().unwrap(),
            DidUrl::new("did:web:alice.example#ak:device:0196419b-0000-7000-8000-000000000001")
                .unwrap(),
        );
        let event = SignedEventFixtureBuilder::new(
            "ak.message.redact",
            self.message.event.scope_ref.clone(),
            self.actor.clone(),
            payload.clone(),
        )
        .with_created_at(at(7))
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        let full = accepted(event, self.originals.last());
        let head = self
            .snapshot
            .visible_stream_heads
            .iter_mut()
            .find(|head| head.stream_ref == full.commit.stream_ref)
            .unwrap();
        head.stream_position = full.commit.stream_position;
        head.commit_id = full.commit.commit_id.clone();
        self.snapshot.current_state_entries.push(row(
            &full,
            CurrentSelector::ObjectRedaction {
                target_ref: target.to_owned(),
            },
            redaction_value(&self.message, &full, target),
        ));
        self.snapshot.created_at = at(12);
        seal(&mut self.snapshot);
    }

    pub fn new() -> Self {
        let realm: RealmId = "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI"
            .parse()
            .unwrap();
        let actor = ActorId::account(AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ));
        let signer = arkret_test_kit::keys::seeded_signer(
            "did:web:alice.example".parse().unwrap(),
            DidUrl::new("did:web:alice.example#ak:device:0196419b-0000-7000-8000-000000000001")
                .unwrap(),
        );
        let event = |kind: &str, scope: ScopeRef, payload: Value, seconds| {
            let event = SignedEventFixtureBuilder::new(kind, scope, actor.clone(), payload)
                .with_created_at(at(seconds))
                .sign_verifiable(&signer)
                .unwrap()
                .expect_verifiable();
            arkret_signatures::proof::verify_ed25519_event_proof(
                event.producer_proof.as_ref().unwrap(),
                &canonical::canonical_json_bytes(&event.digest_payload().unwrap()).unwrap(),
                &actor,
                &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: signer.verifying_key().to_bytes().to_vec(),
                },
            )
            .unwrap();
            event
        };
        let realm_scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let parent = accepted(
            event(
                "ak.member.state",
                realm_scope.clone(),
                json!({"member_id":actor,"membership":"join"}),
                1,
            ),
            None,
        );
        let scope = realm_scope;
        let mut strand = Strand::new_create(realm.clone(), "Discussion", actor.clone());
        strand.created_at = Some(at(4));
        strand.state = Some(ObjectState::Active);
        strand.tracks = serde_json::from_value(json!({"discussion":{}})).unwrap();
        let strand_create = accepted(
            event(
                "ak.strand.create",
                scope.clone(),
                json!({"object":strand}),
                4,
            ),
            Some(&parent),
        );
        let strand_id = StrandId::from_event_id(&strand_create.event.event_id);
        strand.id = Some(strand_id.clone());
        let message = accepted(
            event(
                "ak.message.create",
                scope,
                json!({"strand_id":strand_id,"track_name":"discussion","content":{"kind":"ak.content.text","format":"plain","body":"private realm search needle"}}),
                5,
            ),
            Some(&strand_create),
        );
        let mut snapshot = RealmStateSnapshot {
            snapshot_id: RealmSnapshotId::from_digest([0; 32]),
            realm_id: realm,
            governance_generation: 0,
            visible_stream_heads: [&message]
                .map(|full| CommitStreamHead {
                    stream_ref: full.commit.stream_ref.clone(),
                    commit_id: full.commit.commit_id.clone(),
                    stream_position: full.commit.stream_position,
                })
                .into(),
            current_state_entries: vec![
                row(
                    &parent,
                    CurrentSelector::MemberState {
                        actor_id: actor.clone(),
                    },
                    json!({"membership":"join"}),
                ),
                row(
                    &strand_create,
                    CurrentSelector::Strand { strand_id },
                    json!(strand),
                ),
                row(
                    &message,
                    CurrentSelector::MessageRevision {
                        message_id: MessageId::from_event_id(&message.event.event_id),
                    },
                    json!(message.event.payload),
                ),
            ],
            retention_and_history_floor: RetentionAndHistoryFloor {
                history_access: HistoryAccess::SinceJoin,
                stream_floors: [&message]
                    .map(|full| StreamHistoryFloor {
                        stream_ref: full.commit.stream_ref.clone(),
                        oldest_position: 0,
                    })
                    .into(),
            },
            created_at: at(10),
            signature: unsigned_placeholder(),
        };
        seal(&mut snapshot);
        Self {
            snapshot,
            originals: vec![parent, strand_create, message.clone()],
            actor,
            message,
        }
    }

    pub fn frame(&self, include_originals: bool) -> String {
        let realm = self.snapshot.realm_id.to_string();
        json!({"kind":"delta","cursor":"ak:cursor:YQ","realms_page":{realm:{
            "current":{"realm_id":&self.snapshot.realm_id,"governance_generation":"0","stream_heads":self.snapshot.visible_stream_heads,"entries":self.snapshot.current_state_entries.iter().map(|entry| entry.compact_for_realm(&self.snapshot.realm_id).unwrap()).collect::<Vec<_>>()},
            "committed_events":if include_originals { self.originals.clone() } else { vec![] }
        }}}).to_string()
    }

    pub fn change(&mut self, scenario: &str) {
        // Replace the Strand current while retaining the accepted Message.
        let head = &mut self.snapshot.visible_stream_heads[0];
        head.stream_position += 1;
        head.commit_id = StreamCommitId::from_digest([91; 32]);
        let CurrentState::Value {
            value, revision, ..
        } = &mut self.snapshot.current_state_entries[1];
        revision.stream_position = head.stream_position;
        revision.commit_id = head.commit_id.clone();
        match scenario {
            "archived" => value["state"] = json!(ObjectState::Archived),
            "redacted" => {
                value["state"] = json!(ObjectState::Redacted);
                value["state_changed_at"] = json!(canonical::format_timestamp_canonical(at(11)));
                value.as_object_mut().unwrap().remove("metadata");
                serde_json::from_value::<Strand>(value.clone()).unwrap();
            }
            "wrong_id" => {
                value["id"] = json!(StrandId::from_event_id(&EventId::from_digest(
                    DigestSuite::Sha256,
                    [92; 32]
                )))
            }
            "wrong_realm" => {
                value["realm_id"] = json!("ak:realm:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD")
            }
            "wrong_schema" => value["schema"] = json!("ak.schema.message.v1"),
            "missing" => {
                self.snapshot.current_state_entries.remove(1);
            }
            _ => panic!("unknown Strand search scenario"),
        }
        self.snapshot.created_at = at(11);
        if matches!(scenario, "wrong_id" | "wrong_realm" | "wrong_schema") {
            assert!(serde_json::to_value(&self.snapshot).is_err());
            return;
        }
        seal(&mut self.snapshot);
    }
}

pub fn expected_search_result<T>(scenario: &str, hidden: T) -> std::result::Result<T, String> {
    match scenario {
        "wrong_id" | "wrong_realm" | "wrong_schema" => {
            Err("Strand current differs from its selected subject".into())
        }
        _ => Ok(hidden),
    }
}

pub const SCENARIOS: [&str; 6] = [
    "archived",
    "redacted",
    "missing",
    "wrong_id",
    "wrong_realm",
    "wrong_schema",
];

pub struct SearchAuthorizationCase {
    pub name: &'static str,
    pub fixture: Fixture,
    pub requester: ActorId,
    pub visible: bool,
    pub malformed_current: bool,
}

impl SearchAuthorizationCase {
    pub fn assert_search_result<T: PartialEq + std::fmt::Debug>(
        &self,
        result: std::result::Result<T, String>,
        expected: T,
        phase: &str,
    ) {
        let expected_error = match self.name {
            "wrong_strand_id" | "wrong_strand_realm" => {
                Some("Strand current differs from its selected subject")
            }
            _ => None,
        };
        match expected_error {
            Some(error) => assert_eq!(result, Err(error.to_owned()), "{phase} {}", self.name),
            None => assert_eq!(result, Ok(expected), "{phase} {}", self.name),
        }
    }

    pub fn cached_originals_frame(&self) -> String {
        let mut frame: Value = serde_json::from_str(&self.fixture.frame(true)).unwrap();
        frame["realms_page"][self.fixture.snapshot.realm_id.as_str()]
            .as_object_mut()
            .unwrap()
            .remove("current");
        frame.to_string()
    }
}

pub fn authorization_cases() -> Vec<SearchAuthorizationCase> {
    [
        "matched",
        "wrong_principal",
        "wrong_station",
        "missing_strand",
        "wrong_strand_id",
        "wrong_strand_realm",
    ]
    .into_iter()
    .filter_map(|name| {
        let mut fixture = Fixture::new();
        let mut requester = fixture.actor.clone();
        let malformed_current = name == "missing_strand" || name.starts_with("wrong_strand_");
        match name {
            "wrong_principal" => {
                requester = ActorId::account(AccountId::new(
                    "ak:did_core:web:bob.example".parse().unwrap(),
                    fixture.actor.as_account_id().unwrap().station_id.clone(),
                ));
            }
            "wrong_station" => {
                requester = ActorId::account(AccountId::new(
                    fixture.actor.signing_principal_id().unwrap().clone(),
                    "ak:did_core:web:other-station.example".parse().unwrap(),
                ));
            }
            _ if malformed_current => {
                let position = fixture
                    .snapshot
                    .current_state_entries
                    .iter()
                    .position(|entry| {
                        matches!(
                            entry,
                            CurrentState::Value {
                                selector: CurrentSelector::Strand { .. },
                                ..
                            }
                        )
                    })
                    .unwrap();
                if name == "missing_strand" {
                    fixture.snapshot.current_state_entries.remove(position);
                } else {
                    let CurrentState::Value { value, .. } =
                        &mut fixture.snapshot.current_state_entries[position];
                    match name {
                        "wrong_strand_id" => {
                            value["id"] = json!(StrandId::from_event_id(&EventId::from_digest(
                                DigestSuite::Sha256,
                                [93; 32]
                            )))
                        }
                        "wrong_strand_realm" => {
                            value["realm_id"] =
                                json!("ak:realm:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD")
                        }
                        _ => unreachable!(),
                    }
                }
                if name.starts_with("wrong_strand_") {
                    assert!(serde_json::to_value(&fixture.snapshot).is_err());
                    return None;
                }
                seal(&mut fixture.snapshot);
            }
            "matched" => {}
            _ => unreachable!(),
        }
        Some(SearchAuthorizationCase {
            name,
            fixture,
            requester,
            visible: name == "matched",
            malformed_current,
        })
    })
    .collect()
}
