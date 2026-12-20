use super::*;

fn scopes() -> (ScopeRef, ScopeRef) {
    let realm_id = RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [11; 32],
    ));
    let other_realm = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
        arkret_sdk::DigestSuite::Sha256,
        [14; 32],
    ));
    (
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        ScopeRef::Realm {
            realm_id: other_realm,
        },
    )
}

fn signed_policy() -> arkret_sdk::AuthoredEvent {
    let (scope, _) = scopes();
    let ScopeRef::Realm { realm_id } = &scope else {
        unreachable!()
    };
    let account = AccountId::new(
        arkret_sdk::DidCoreId::new("ak:did_core:web:admin.example").unwrap(),
        arkret_sdk::DidCoreId::new("ak:did_core:web:home.example").unwrap(),
    );
    let payload = Draft::default()
        .build(realm_id, &account, None, None)
        .unwrap();
    let operation = crate::operation::TypedOperationBuilder::new_for_station::<
        arkret_sdk::event_spec::PolicySet,
    >(
        realm_id.as_str(),
        account.principal_id.as_str(),
        account.station_id.clone(),
        payload,
    )
    .effective_scope(scope)
    .build_sdk_event("inkson")
    .unwrap();
    let mut event = operation
        .intent()
        .clone()
        .author_with_digest_suite(arkret_sdk::DigestSuite::Sha256)
        .unwrap();
    crate::event_signer::build_ed25519_device_signer(
        [73; 32],
        "did:web:admin.example",
        "ak:device:01904100-0000-7000-8000-000000000001",
    )
    .sign_sdk_event_with_context(
        &mut event,
        crate::event_signer::ProducerProofContext::new()
            .with_digest_suite(arkret_sdk::DigestSuite::Sha256),
    )
    .unwrap();
    event
}

#[test]
fn explicit_policy_cas_refusal_is_terminal_but_unavailability_is_unknown() {
    for (status, code, expected) in [
        (409, "failed_precondition", true),
        (403, "capability_denied", true),
        (503, "policy_unavailable", false),
    ] {
        let error = anyhow::Error::new(arkret_sdk::http_client::Error::Api {
            status,
            error: Box::new(arkret_sdk::Problem::new(code, status, "test refusal")),
            retry_after: None,
        })
        .context("original signed Policy request");
        assert_eq!(definitive_policy_refusal(&error), expected);
    }
    assert!(!definitive_policy_refusal(&anyhow::anyhow!(
        "failed_precondition"
    )));
}

#[test]
fn present_policy_cannot_be_resaved_in_a_different_realm() {
    let (realm, other_realm) = scopes();
    assert!(ensure_editor_scope(true, &other_realm, &realm).is_err());
    assert!(ensure_editor_scope(true, &other_realm, &other_realm).is_ok());
    assert!(ensure_editor_scope(false, &realm, &other_realm).is_ok());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn pending_retry_preserves_original_proof_and_restored_queue_request() {
    let original = signed_policy();
    let mut retained = None;
    author_policy_once(&mut retained, || async { Ok(original.clone()) })
        .await
        .unwrap();
    let frozen = crate::event_submit::event_submission(retained.as_ref().unwrap()).unwrap();
    let mut queue = garth::SendQueue::default();
    queue
        .enqueue(frozen.clone(), crate::clock::now_utc())
        .unwrap();
    let restored = garth::SendQueue::from_snapshot(
        serde_json::from_value(serde_json::to_value(queue.snapshot()).unwrap()).unwrap(),
    );
    // A retry author would issue a fresh proof; the production gate must never call it.
    author_policy_once(&mut retained, || async {
        anyhow::bail!("retry attempted to re-sign")
    })
    .await
    .unwrap();
    let retry = crate::event_submit::event_submission(retained.as_ref().unwrap()).unwrap();
    assert_eq!(retry.request, frozen.request);
    assert_eq!(restored.items()[0].request(), &retry.request);
    assert_eq!(retained.unwrap(), original);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn failed_initial_authoring_never_creates_a_pending_signed_submission() {
    let mut retained = None;
    assert!(
        author_policy_once(&mut retained, || async {
            anyhow::bail!("pre-authoring failure")
        })
        .await
        .is_err()
    );
    assert!(retained.is_none());
    author_policy_once(&mut retained, || async { Ok(signed_policy()) })
        .await
        .unwrap();
    assert!(retained.is_some());
}
