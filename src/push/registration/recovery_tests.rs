//! Interrupt each write boundary in a separate process with a test-only vault.
use std::sync::Arc;

use arkret_wire::{ActorId, RealmId, ScopeRef};

use super::*;
use crate::secure_key_store::DefaultSecureKeyStoreTestGuard;

#[tokio::test]
async fn interrupted_rebase_reloads_only_durable_intent_and_one_retry() {
    let realm = RealmId::new("ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-").unwrap();
    let ctx = super::tests::ctx("ak:device:01904100-0000-7000-8000-000000000004");
    let id = "ak:request:01904100-0000-7000-8000-000000000020";
    let intent = |token| {
        let mut request = build_register_request(&ctx, token).unwrap();
        request.request_id = Some(arkret_wire::RequestId::new(id).unwrap());
        request.registration_intent_digest().unwrap()
    };
    let digest = intent("apns:01234567890abcdef");
    let rotated = intent("apns:01234567890fedcba");
    let event = |revision: u64| {
        let account = ctx.account_id.clone().unwrap();
        let payload = serde_json::json!({
            "expected_server_revision": revision.to_string(),
            "registration_intent_digest": digest,
            "account_id": account,
            "device_id": ctx.device_id,
            "push_route": "gateway:test",
            "push_gateway_id": "ak:did_core:web:push.example",
            "encryption_key": "public-key",
            "capabilities": ["blind_wakeup"]
        });
        let raw = arkret_wire::test_support::raw_event_for_actor_at(
            "ak.device.push_route",
            ScopeRef::realm(realm.clone()),
            ActorId::account(account.clone()),
            payload,
            "2026-04-26T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap();
        let signer = arkret_test_kit::keys::seeded_signer(
            "did:web:alice.example".parse().unwrap(),
            arkret_sdk::DidUrl::new(format!("did:web:alice.example#{}", ctx.device_id)).unwrap(),
        );
        arkret_test_kit::signed_event::sign_verifiable_event(
            raw,
            &signer,
            arkret_sdk::DigestSuite::Sha256,
        )
        .unwrap()
        .expect_verifiable()
    };
    let conflict = |revision: u64| {
        let mut problem = arkret_wire::Problem::from_code("cas_conflict", "route advanced");
        problem
            .extensions
            .insert("current_revision".into(), revision.to_string().into());
        chime::PushRegistrationError::HttpStatus {
            status: 409,
            kind: chime::PushErrorKind::HttpStatus,
            error: Some(Box::new(problem)),
            body: String::new(),
            retry_after: None,
            retry_hint: arkret_wire::problem_details::RetryHint::Absent,
            request_id: None,
        }
    };
    let child = std::env::var("INKSON_PUSH_CRASH_FIXTURE").ok();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/push-recovery");
    std::fs::create_dir_all(&root).unwrap();
    for (step, key) in ["decision", "persisted", "authored", "before-send"]
        .into_iter()
        .enumerate()
    {
        let directory;
        let path = if let Some(name) = &child {
            if !name.starts_with(&format!("{key}-")) {
                continue;
            }
            assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
            root.join(name)
        } else {
            directory = tempfile::Builder::new()
                .prefix(&format!("{key}-"))
                .tempdir_in(&root)
                .unwrap();
            let test_name = std::thread::current().name().unwrap().to_owned();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test_name, "--nocapture"])
                .env(
                    "INKSON_PUSH_CRASH_FIXTURE",
                    directory.path().file_name().unwrap(),
                )
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(86), "child did not reach {key}");
            directory.path().to_path_buf()
        };
        let vault = arkret_keystore::EncryptedFileKeyStore::new(
            path.join("route.v1"),
            "inkson-push-test",
            [42; 32],
        )
        .unwrap();
        let _guard = DefaultSecureKeyStoreTestGuard::replace(Arc::new(
            garth::SdkKeyStoreSecureAdapter::new(vault),
        ));
        let reopen = || PendingWrite::read_route(key.into(), realm.clone());
        let original = event(3);
        if child.is_some() {
            let mut pending = reopen().await.unwrap();
            pending.route.revision = 3;
            pending
                .route
                .stage(original.clone(), Some(id.into()))
                .unwrap();
            pending.save().await.unwrap();
            let mut candidate = pending.rebase_candidate(&conflict(7), None).unwrap();
            if step >= 1 {
                candidate.save().await.unwrap();
            }
            if step >= 2 {
                let replacement = event(candidate.route.revision());
                candidate
                    .route
                    .stage(replacement.clone(), Some(id.into()))
                    .unwrap();
            }
            if step >= 3 {
                candidate.save().await.unwrap();
            }
            // Deliberately bypass Drop, acknowledgements and runtime teardown.
            std::process::exit(86);
        }
        let replacement = event(7);
        let mut restored = reopen().await.unwrap();
        assert!(!String::from_utf8_lossy(restored.previous.as_ref().unwrap()).contains("apns:"));
        assert!(restored.route.pending(Some(id), &rotated).is_err());
        assert!(restored.route.pending(None, &digest).is_err());
        assert!(restored.route.pending(Some("other"), &digest).is_err());
        assert_eq!(
            restored.route.pending(Some(id), &digest).unwrap(),
            match step {
                0 => Some(&original),
                3 => Some(&replacement),
                _ => None,
            }
        );
        if step == 0 {
            assert!(restored.rebase_after_conflict(&conflict(7), None).await);
        }
        assert_eq!(restored.route.retry_from_revision, Some(3));
        assert_eq!(restored.route.revision(), 7);
        if step < 3 {
            restored
                .route
                .stage(replacement.clone(), Some(id.into()))
                .unwrap();
            restored.save().await.unwrap();
        }
        let mut stale = reopen().await.unwrap();
        assert!(!restored.rebase_after_conflict(&conflict(9), None).await);
        assert_eq!(reopen().await.unwrap().route.event, Some(replacement));
        restored.commit().await.unwrap();
        assert!(stale.save().await.is_err());
        let committed = reopen().await.unwrap();
        assert_eq!(committed.route.revision(), 8);
        assert!(
            committed.route.retry_from_revision.is_none()
                && committed.route.retry_intent_digest.is_none()
                && committed.route.request_id.is_none()
                && committed.route.event.is_none()
        );
    }
}
