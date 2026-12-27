use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use arkret_sdk::contact_operations::*;
use serde_json::json;

use super::*;

fn local_signer() -> crate::event_signer::InksonEventSigner {
    crate::event_signer::build_ed25519_device_signer(
        [17; 32],
        "did:web:alice.example",
        "ak:device:01964137-0000-7000-8000-0000000000a1",
    )
}

fn domain() -> arkret_wire::TrustDomainId {
    arkret_wire::TrustDomainId::new("ak:trust_domain:contact.test").unwrap()
}
fn round_id() -> arkret_sdk::Hash {
    arkret_sdk::Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap()
}
fn receipt_for(
    event: &arkret_sdk::Event,
    producer: ContactProducerSigner,
) -> RequestAcceptanceReceipt {
    RequestAcceptanceReceipt::sign_with(
        RequestAcceptanceReceiptCore {
            trust_domain_id: domain(),
            holder: ContactPeer::Human {
                account_id: event.actor_id.as_account_id().unwrap().clone(),
            },
            peer: serde_json::from_value(event.payload["peer"].clone()).unwrap(),
            revision: 1,
            predecessor_event_ref: None,
            initial_contact_round_digest: None,
            request_event_ref: event.event_id.clone(),
            producer_signer: producer,
            accepted_at: event.created_at,
            issuer_id: event.actor_id.as_account_id().unwrap().station_id.clone(),
        },
        |bytes| {
            use ed25519_dalek::Signer as _;
            Ok(arkret_wire::DetachedObjectSignature {
                verification_method: arkret_sdk::DidUrl::new("did:web:principal.example#key")
                    .unwrap(),
                created_at: event.created_at,
                signature: arkret_wire::Base64UrlString::new(arkret_sdk::base64url_encode(
                    ed25519_dalek::SigningKey::from_bytes(&[31; 32])
                        .sign(bytes)
                        .to_bytes(),
                ))
                .map_err(|err| arkret_wire::WireError::Protocol(err.to_string()))?,
            })
        },
    )
    .unwrap()
}
pub(super) fn event(kind: &str) -> arkret_sdk::Event {
    let actor = crate::test_support::account_actor("did:web:alice.example");
    let peer = ContactPeer::Human {
        account_id: crate::test_support::authority("did:web:bob.example"),
    };
    let mut payload = json!({"trust_domain_id":domain(),"peer":peer,"revision":1});
    if kind != arkret_wire::event_kind_str::CONTACT_TOMBSTONE
        && kind != arkret_wire::event_kind_str::CONTACT_REJECTED
    {
        payload["granted_to_peer_scopes"] = json!(["direct_message"]);
    }
    if kind == arkret_wire::event_kind_str::CONTACT_REQUESTED {
        payload["introduction_evidence_digest"] = json!(round_id());
    } else if kind == arkret_wire::event_kind_str::CONTACT_ACCEPTED
        || kind == arkret_wire::event_kind_str::CONTACT_REJECTED
    {
        let (request, producer) = peer_request();
        let receipt = receipt_for(&request, producer);
        payload["request_event_id"] = json!(request.event_id);
        payload["request_acceptance_receipt_digest"] =
            json!(receipt.computed_receipt_digest().unwrap());
        if kind == arkret_wire::event_kind_str::CONTACT_ACCEPTED {
            payload["contact_round_digest"] = json!(
                ContactRound::normal_from_request_receipt(&receipt)
                    .unwrap()
                    .compute_id()
                    .unwrap()
            );
        }
    } else {
        if kind == arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE {
            payload["schema"] = json!("ak.schema.contact_scope_update.v1");
        }
        payload["contact_round_digest"] = json!(round_id());
        payload["initial_contact_round_digest"] = json!(round_id());
        payload["revision"] = json!(2);
        payload["predecessor_event_id"] =
            json!(event(arkret_wire::event_kind_str::CONTACT_REQUESTED).event_id);
    }
    let event: arkret_sdk::Event = serde_json::from_value(json!({
        "event_id":"ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
        "kind":kind,
        "scope_ref":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
        "actor_id":actor,"created_at":"2026-09-12T12:00:00.000Z",
        "payload":payload
    })).unwrap();
    let mut event = arkret_sdk::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap();
    local_signer()
        .sign_sdk_event_with_context(
            &mut event,
            crate::event_signer::ProducerProofContext::for_native_unit(
                arkret_sdk::DigestSuite::Sha256,
            ),
        )
        .unwrap();
    event.into_event()
}

fn direct_producer(
    event: &arkret_sdk::Event,
    signer: &crate::event_signer::InksonEventSigner,
) -> ContactProducerSigner {
    let (method, key) = local_contact_producer(event, signer).unwrap();
    ContactProducerSigner::direct(method, key).unwrap()
}

fn peer_request() -> (arkret_sdk::Event, ContactProducerSigner) {
    let signer = crate::event_signer::build_ed25519_device_signer(
        [18; 32],
        "did:web:bob.example",
        "ak:device:01964137-0000-7000-8000-0000000000b1",
    );
    let mut request = event(arkret_wire::event_kind_str::CONTACT_REQUESTED);
    request.actor_id = crate::test_support::account_actor("did:web:bob.example");
    request.payload.insert(
        "peer".into(),
        serde_json::to_value(ContactPeer::Human {
            account_id: crate::test_support::authority("did:web:alice.example"),
        })
        .unwrap(),
    );
    request.producer_proof = None;
    let mut authored = arkret_sdk::AuthoredEvent::finalize_with_digest_suite(
        request,
        arkret_sdk::DigestSuite::Sha256,
    )
    .unwrap();
    signer
        .sign_sdk_event_with_context(
            &mut authored,
            crate::event_signer::ProducerProofContext::for_native_unit(
                arkret_sdk::DigestSuite::Sha256,
            ),
        )
        .unwrap();
    let event = authored.into_event();
    let producer = direct_producer(&event, &signer);
    (event, producer)
}

#[test]
fn first_contact_write_requires_explicit_absence_and_later_revisions_preserve_the_head() {
    let mut state = json!({
        "trust_domain": domain(),
        "peer": {"kind":"human","account_id":{"principal_id":"ak:did_core:web:bob.example","station_id":"ak:did_core:web:station.example"}},
        "state":"never_written"
    });
    let make =
        |value: &serde_json::Value| direction(&serde_json::from_value(value.clone()).unwrap());
    let first = make(&state).unwrap();
    assert_eq!(first.revision, 1);
    assert!(first.predecessor.is_none());
    state["state"] = json!("written_pending");
    assert!(make(&state).is_err());
    let predecessor = event(arkret_wire::event_kind_str::CONTACT_REJECTED).event_id;
    state["own_direction_head"] = json!({"revision":6,"head_event_id":predecessor});
    let next = make(&state).unwrap();
    assert_eq!(next.revision, 7);
    assert_eq!(next.predecessor, Some(predecessor));
    state["state"] = json!("never_written");
    assert!(make(&state).is_err());
}

#[test]
fn scope_replacements_are_canonical_and_may_be_empty() {
    assert_eq!(
        canonical_scopes(vec![
            ContactScope::Presence,
            ContactScope::Invite,
            ContactScope::Presence
        ]),
        vec![ContactScope::Invite, ContactScope::Presence]
    );
    assert!(canonical_scopes(vec![]).is_empty());
}

#[test]
fn request_success_exit_rejects_terminal_failure_and_another_preparation() {
    let request = event(arkret_wire::event_kind_str::CONTACT_REQUESTED);
    assert!(successful_contact_request(accepted(&request)).is_ok());
    let failed = ContactCommandOutcome::Failed {
        reason_code: ContactOperationRejectReason::ContactRoundConflict,
    };
    assert!(
        successful_contact_request(failed)
            .unwrap_err()
            .to_string()
            .contains("ContactRoundConflict")
    );
    assert!(
        serde_json::from_value::<ContactRequestResponseBody>(json!({"status":"prepared"})).is_err()
    );
}

fn accepted(event: &arkret_sdk::Event) -> ContactCommandOutcome {
    use ContactAcceptedProjection as Accepted;
    let head_event_id = event.event_id.clone();
    let revision = event.payload["revision"].as_u64().unwrap();
    let acceptance_receipt_digest = round_id();
    let outcome = match event.kind {
        arkret_sdk::EventKind::ContactRequested => Accepted::Request {
            acceptance_receipt_digest,
        },
        arkret_sdk::EventKind::ContactAccepted => Accepted::Response {
            acceptance_receipt_digest,
            head_event_id,
            revision,
        },
        arkret_sdk::EventKind::ContactRejected => Accepted::Reject {
            acceptance_receipt_digest,
        },
        arkret_sdk::EventKind::ContactScopeUpdate => Accepted::ScopeUpdate {
            head_event_id,
            revision,
        },
        arkret_sdk::EventKind::ContactTombstone => Accepted::Tombstone {
            head_event_id,
            revision,
        },
        _ => panic!("invalid test event"),
    };
    ContactCommandOutcome::Accepted { outcome }
}

fn problem(status: u16, code: &str) -> arkret_sdk::http_client::Error {
    arkret_sdk::http_client::Error::Api {
        status,
        error: Box::new(arkret_sdk::Problem::new(code, status, "fixture")),
        retry_after: None,
    }
}

#[tokio::test]
async fn all_five_contacts_retry_only_the_exact_commit() {
    for kind in [
        arkret_wire::event_kind_str::CONTACT_REQUESTED,
        arkret_wire::event_kind_str::CONTACT_ACCEPTED,
        arkret_wire::event_kind_str::CONTACT_REJECTED,
        arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE,
        arkret_wire::event_kind_str::CONTACT_TOMBSTONE,
    ] {
        let event = event(kind);
        let calls = RefCell::new(Vec::new());
        let responses = RefCell::new(VecDeque::from([
            Err(problem(503, "temporarily_unavailable")),
            Ok(accepted(&event)),
        ]));
        drive_contact_commit(
            || Ok(()),
            || {
                calls.borrow_mut().push("same_commit");
                std::future::ready(responses.borrow_mut().pop_front().unwrap())
            },
            |outcome| validate_contact_commit_outcome(outcome, &event, &local_signer()),
        )
        .await
        .unwrap();
        assert_eq!(*calls.borrow(), ["same_commit", "same_commit"]);
    }
}

#[tokio::test]
async fn terminal_success_failure_and_permission_denial_are_not_retried() {
    let event = event(arkret_wire::event_kind_str::CONTACT_REQUESTED);
    let failed = ContactCommandOutcome::Failed {
        reason_code: ContactOperationRejectReason::ContactTerminal,
    };
    for response in [
        Ok(accepted(&event)),
        Ok(failed),
        Err(problem(403, "forbidden")),
        Err(problem(409, "failed_precondition")),
        Err(problem(409, "contact_scope_stale")),
        Err(problem(409, "contact_lineage_conflict")),
    ] {
        let response = RefCell::new(Some(response));
        let _ = drive_contact_commit(
            || Ok(()),
            || std::future::ready(response.borrow_mut().take().unwrap()),
            |outcome| validate_contact_commit_outcome(outcome, &event, &local_signer()),
        )
        .await;
    }
}

#[tokio::test]
async fn lost_commit_response_retries_original_and_session_switch_aborts() {
    let responses = RefCell::new(VecDeque::from([
        Err(arkret_sdk::http_client::Error::Http("lost response".into())),
        Err(problem(503, "temporarily_unavailable")),
    ]));
    let submits = Cell::new(0);
    assert!(
        drive_contact_commit(
            || Ok(()),
            || {
                submits.set(submits.get() + 1);
                std::future::ready(responses.borrow_mut().pop_front().unwrap())
            },
            |_| Ok(()),
        )
        .await
        .is_err()
    );
    assert_eq!(submits.get(), 2);
    let active = Cell::new(true);
    assert!(
        drive_contact_commit(
            || {
                anyhow::ensure!(active.get(), "session replaced");
                Ok(())
            },
            || {
                active.set(false);
                std::future::ready(Err(problem(503, "temporarily_unavailable")))
            },
            |_| Ok(())
        )
        .await
        .is_err()
    );
}

#[test]
fn compact_contact_result_requires_matching_branch_head_revision_and_local_signature() {
    let signer = local_signer();
    for kind in [
        arkret_wire::event_kind_str::CONTACT_REQUESTED,
        arkret_wire::event_kind_str::CONTACT_ACCEPTED,
        arkret_wire::event_kind_str::CONTACT_REJECTED,
        arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE,
        arkret_wire::event_kind_str::CONTACT_TOMBSTONE,
    ] {
        let original = event(kind);
        let result = accepted(&original);
        validate_contact_commit_outcome(&result, &original, &signer).unwrap();
        let other_key = crate::event_signer::build_ed25519_device_signer(
            [23; 32],
            "did:web:alice.example",
            "ak:device:01964137-0000-7000-8000-0000000000a1",
        );
        assert!(validate_contact_commit_outcome(&result, &original, &other_key).is_err());
        let mut no_proof = original.clone();
        no_proof.producer_proof = None;
        assert!(validate_contact_commit_outcome(&result, &no_proof, &signer).is_err());
        let mut changed = original.clone();
        changed.payload.insert("revision".into(), json!(42));
        assert!(validate_contact_commit_outcome(&result, &changed, &signer).is_err());
        let other = if kind == arkret_wire::event_kind_str::CONTACT_REQUESTED {
            event(arkret_wire::event_kind_str::CONTACT_REJECTED)
        } else {
            event(arkret_wire::event_kind_str::CONTACT_REQUESTED)
        };
        assert!(validate_contact_commit_outcome(&accepted(&other), &original, &signer).is_err());
        let mut wire = serde_json::to_value(&result).unwrap();
        if wire.get("head_event_id").is_some() {
            let decode = |wire| -> ContactCommandOutcome {
                match kind {
                    arkret_wire::event_kind_str::CONTACT_ACCEPTED => {
                        serde_json::from_value::<ContactRespondResponseBody>(wire)
                            .unwrap()
                            .into()
                    }
                    arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE => {
                        serde_json::from_value::<ContactScopeUpdateResponseBody>(wire)
                            .unwrap()
                            .into()
                    }
                    arkret_wire::event_kind_str::CONTACT_TOMBSTONE => {
                        serde_json::from_value::<ContactTombstoneResponseBody>(wire)
                            .unwrap()
                            .into()
                    }
                    _ => unreachable!(),
                }
            };
            wire["revision"] = json!(777);
            assert!(
                validate_contact_commit_outcome(&decode(wire.clone()), &original, &signer).is_err()
            );
            wire["revision"] = original.payload["revision"].clone();
            wire["head_event_id"] = json!(other.event_id);
            assert!(validate_contact_commit_outcome(&decode(wire), &original, &signer).is_err());
        }
    }
}

#[test]
fn session_fence_survives_device_refresh_but_rejects_session_account_or_signer_replacement() {
    let account = crate::test_support::authority("did:web:alice.example");
    let device =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-0000000000a1").unwrap();
    let _scope =
        crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((&account, &device)));
    let signer = std::sync::Arc::new(crate::event_signer::build_ed25519_device_signer(
        [21; 32],
        "did:web:alice.example",
        device.as_str(),
    ));
    let _signer = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer.clone()));
    let fence = AuthoringSessionFence::capture().unwrap();
    fence.check().unwrap();
    crate::identity::device_directory::fence_device_refresh();
    fence.check().unwrap();
    crate::identity::device_directory::reset_session_cache();
    assert!(
        fence.check().is_err(),
        "the same signer cannot cross a replaced session"
    );
    let fence = AuthoringSessionFence::capture().unwrap();
    fence.check().unwrap();
    fence.check_session_identity().unwrap();
    let other = crate::test_support::authority_at_station(
        "did:web:alice.example",
        "did:web:another.example",
    );
    crate::secure_key_store::set_active_device_seed_scope(Some((&other, &device)));
    assert!(fence.check().is_err());
    assert!(fence.check_session_identity().is_err());
    crate::secure_key_store::set_active_device_seed_scope(Some((&account, &device)));
    crate::event_signer::replace_active_signer(Some(std::sync::Arc::new(
        crate::event_signer::build_ed25519_device_signer(
            [22; 32],
            "did:web:alice.example",
            device.as_str(),
        ),
    )));
    assert!(fence.check().is_err());
    assert!(fence.check_session_identity().is_err());
}
