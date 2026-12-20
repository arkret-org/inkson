use serde_json::json;

use super::*;
use crate::test_support as fixture;

#[test]
fn result_snippet_prefers_body_then_summary_then_title() {
    let with_body = json!({"content": {"body": "hello world"}});
    assert_eq!(result_snippet(&with_body).as_deref(), Some("hello world"));

    let with_summary = json!({"summary": "matched query"});
    assert_eq!(
        result_snippet(&with_summary).as_deref(),
        Some("matched query")
    );

    let with_title = json!({"title": "Demo Realm"});
    assert_eq!(result_snippet(&with_title).as_deref(), Some("Demo Realm"));

    let empty = json!({});
    assert_eq!(result_snippet(&empty), None);
}

#[test]
fn result_text_provenance_preserves_empty_keys_and_braces() {
    for literal in ["", "search.no_body", "{query} / 原文"] {
        let body = json!({"content": {"body": literal}, "summary": "ignored", "title": "ignored"});
        let summary = json!({"summary": literal, "title": "ignored"});
        let title = json!({"title": literal});
        for row in [body, summary, title] {
            assert_eq!(result_snippet(&row).as_deref(), Some(literal));
        }
    }
    assert_eq!(result_snippet(&json!({"content": {"body": null}})), None);

    let realm_id = "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE";
    let task = result_destination(
        &json!({"realm_id": realm_id, "task_id": "task{seal}", "message_id": "ignored"}),
    )
    .unwrap();
    assert_eq!(task.label_key, "search.open_task");
    assert_eq!(task.seal.as_deref(), Some("task{seal}"));
    assert_eq!(
        task.route,
        Route::KanbanTask {
            realm_id: realm_id.to_owned(),
            task_id: "task{seal}".to_owned(),
            tab: String::new()
        }
    );
    let fallback = result_destination(
        &json!({"realm_id": realm_id, "surface": "unknown", "seal": "search.open"}),
    )
    .unwrap();
    assert_eq!(fallback.label_key, "search.open");
    assert_eq!(fallback.seal.as_deref(), Some("search.open"));
    assert_eq!(
        fallback.route,
        Route::Realm {
            realm_id: realm_id.to_owned()
        }
    );
    assert!(result_destination(&json!({"task_id": "missing-realm"})).is_none());
}

#[test]
fn result_actor_id_ignores_deprecated_sender_field() {
    let row = json!({
        "sender": "did:web:removed.example",
        "actor_id": "ak:did_core:web:alice.example"
    });
    assert_eq!(result_actor_id(&row), "ak:did_core:web:alice.example");

    let removed_only = json!({"sender": "did:web:removed.example"});
    assert!(result_actor_id(&removed_only).is_empty());
}

#[test]
fn result_destination_prefers_message_anchor() {
    let row = json!({
        "realm_id": "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE",
        "event_id": "ak:event:AMRFFcIrNlRzkEP8vLsl4eBWTFBOBX6eR89IhQWPENxE",
        "content": {"body": "hit"}
    });
    let destination = result_destination(&row).expect("destination");
    assert_eq!(
        destination.seal.as_deref(),
        Some("ak:event:AMRFFcIrNlRzkEP8vLsl4eBWTFBOBX6eR89IhQWPENxE")
    );
    match destination.route {
        Route::Chat { realm_id, message } => {
            assert_eq!(
                realm_id,
                "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE"
            );
            assert_eq!(
                message,
                "ak:event:AMRFFcIrNlRzkEP8vLsl4eBWTFBOBX6eR89IhQWPENxE"
            );
        }
        other => panic!("expected Chat, got {other:?}"),
    }
}

#[tokio::test]
async fn local_index_search_without_current_holder_evidence_is_empty() {
    let store = LocalStateStore::default();
    let response = local_decrypted_index_search(
        &store,
        &fixture::authority("did:web:alice.example"),
        &fixture::device_id("ak:device:01904100-0000-7000-8000-000000000904"),
        "needle",
        &[],
        Some(&["message"]),
        10,
    )
    .await
    .unwrap();
    assert!(response.results.is_empty());
}
