use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use super::*;

fn attach_request() -> arkret_sdk::SidecarEnsureRequestBody {
    let realm = "ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5";
    let owner = serde_json::to_value(local_fixture_actor("did:web:alice.example")).unwrap();
    let create_event: arkret_sdk::Event = serde_json::from_value(signed_chat_event_in_scope(
        "ak.sidecar.create",
        json!(arkret_sdk::ScopeRef::SidecarGenesis),
        owner.clone(),
        "2026-07-08T01:44:38.000Z",
        json!({"source_realm_id":realm, "encryption_mode":"mls_required",
            "encryption_backup_strategy":arkret_sdk::EncryptionBackupStrategy::EpochContentRoots}),
    ))
    .unwrap();
    let sidecar_id = arkret_sdk::SidecarId::from_event_id(&create_event.event_id);
    let context_attach_event = serde_json::from_value(signed_chat_event_in_scope(
        "ak.sidecar.context.attach",
        json!(arkret_sdk::ScopeRef::Sidecar{sidecar_id}),
        owner,
        "2026-07-08T01:44:39.000Z",
        json!({
            "source_context_ref":{"kind":"strand","strand_id":"ak:strand:ARbUzETAsZ3suuQ0GSmBWTsNjmUnTEEl_ZnDOUWRPm-N"},
            "version":1
        }),
    )).unwrap();
    arkret_sdk::SidecarEnsureRequestBody {
        idempotency_key: arkret_sdk::IdempotencyKey::new("sidecar-frozen-fixture").unwrap(),
        create_event,
        context_attach_event,
    }
}

fn accepted(
    request: &arkret_sdk::SidecarEnsureRequestBody,
) -> arkret_sdk::SidecarEnsureResponseBody {
    let committed = |event: &arkret_sdk::Event, position: u8| arkret_sdk::CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: arkret_sdk::StreamCommitId::from_digest([position + 1; 32]),
        stream_ref: event.stream_ref().unwrap(),
        stream_position: u64::from(position),
    };
    arkret_sdk::SidecarEnsureResponseBody::Committed {
        committed_event_refs: [
            committed(&request.create_event, 0),
            committed(&request.context_attach_event, 1),
        ],
    }
}

fn problem(status: u16, code: &str) -> arkret_sdk::http_client::Error {
    arkret_sdk::http_client::Error::Api {
        status,
        error: Box::new(arkret_sdk::Problem::new(code, status, "fixture")),
    }
}

#[test]
fn private_creation_restores_both_original_proofs_and_idempotency_key() {
    let pending = PendingNativeSidecarCommit {
        request: attach_request(),
    };
    let bytes = serde_json::to_vec(&pending).unwrap();
    let restored: PendingNativeSidecarCommit = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);
    restored.request.validate_shape().unwrap();
    accepted(&restored.request)
        .validate_for_request(&pending.request)
        .unwrap();
}

#[tokio::test]
async fn sidecar_cut_conflict_and_lost_response_replay_the_original_proofs_and_keys() {
    let request = attach_request();
    let expected = serde_json::to_vec(&request).unwrap();
    let calls = RefCell::new(Vec::new());
    let responses = RefCell::new(VecDeque::from([
        Err(problem(503, "temporarily_unavailable")),
        Err(arkret_sdk::http_client::Error::Http(
            "lost accepted response".into(),
        )),
        Ok(accepted(&request)),
    ]));
    let outcome = submit_frozen_sidecar_ensure(
        &request,
        || Ok(()),
        |request| {
            calls
                .borrow_mut()
                .push(serde_json::to_vec(request).unwrap());
            std::future::ready(responses.borrow_mut().pop_front().unwrap())
        },
    )
    .await
    .unwrap();
    assert_eq!(
        *calls.borrow(),
        vec![expected.clone(), expected.clone(), expected]
    );
    outcome.validate_for_request(&request).unwrap();
}

#[tokio::test]
async fn sidecar_replay_stops_on_terminal_problems_and_after_its_bounded_attempts() {
    for (status, code, expected_calls) in [
        (403, "forbidden", 1),
        (409, "failed_precondition", 1),
        (503, "internal_error", 1),
        (503, "temporarily_unavailable", 3),
    ] {
        let request = attach_request();
        let calls = Cell::new(0);
        assert!(
            submit_frozen_sidecar_ensure(
                &request,
                || Ok(()),
                |_| {
                    calls.set(calls.get() + 1);
                    std::future::ready(Err(problem(status, code)))
                },
            )
            .await
            .is_err()
        );
        assert_eq!(calls.get(), expected_calls);
    }
}

#[tokio::test]
async fn sidecar_replay_stops_before_sending_after_session_replacement() {
    let request = attach_request();
    let active = Cell::new(true);
    let calls = Cell::new(0);
    assert!(
        submit_frozen_sidecar_ensure(
            &request,
            || {
                anyhow::ensure!(active.get(), "session replaced");
                Ok(())
            },
            |_| {
                calls.set(calls.get() + 1);
                active.set(false);
                std::future::ready(Err(problem(503, "temporarily_unavailable")))
            },
        )
        .await
        .is_err()
    );
    assert_eq!(calls.get(), 1);
}
