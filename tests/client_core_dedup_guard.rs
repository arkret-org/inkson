#![cfg(not(target_arch = "wasm32"))]

//! Verify the Inkson integration with Garth transport, outbound delivery, and MLS.

use std::fs;
use std::path::Path;

#[test]
fn realm_runner_keeps_session_recovery_inside_transport_provider() {
    let source_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/realm_events_engine.rs");
    let source = fs::read_to_string(&source_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", source_path.display()));
    assert!(
        source.contains("provide_authenticated_sdk_client")
            && source.contains("refresh_authenticated_session_after_unauthorized")
            && source
                .contains("garth::classify_error(&error) == garth::RunErrorClass::Unauthorized"),
        "Inkson Realm transport provider must own unauthorized refresh and credential rebuild"
    );
    assert!(
        !source.contains("clear_cursor"),
        "Inkson Realm host must not clear a cursor after Garth scan/checkpoint recovery"
    );
}

#[test]
fn ordinary_event_submit_uses_garth_durable_outbound() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let submit_path = manifest.join("src/event_submit.rs");
    let submit = fs::read_to_string(&submit_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", submit_path.display()));
    assert!(
        submit.contains("OutboundEngine::new(")
            && submit.contains("InksonOutboundStore::open(")
            && submit.contains(".persist_queued_write_checked(&write, &outbound, &check)")
            && submit
                .split_whitespace()
                .collect::<String>()
                .contains("queue.enqueue_with_local_operation(write.submission.clone(),")
            && submit.contains("drain_outbound"),
        "ordinary Inkson SDK events must enter Garth's durable queue and resume after restart"
    );
    assert!(
        submit.contains("QueuedSubmission::new(")
            && submit.contains(".submit_next_checked(&authority_client, &options,")
            && submit.contains("ensure_queued_application_send_gate(&request)"),
        "the durable Garth queue must own the frozen submission's HTTP tail"
    );
    let outbound_store_path = manifest.join("src/outbound_store.rs");
    let outbound_store = fs::read_to_string(&outbound_store_path).unwrap_or_else(|error| {
        panic!("failed to read {}: {error}", outbound_store_path.display())
    });
    assert!(
        outbound_store.contains("MlsCommit") && outbound_store.contains("\"mls-commit\""),
        "the durable MLS admission lane must remain distinct from ordinary outbound delivery"
    );
}

#[test]
fn mls_readiness_remains_commit_proven() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let submit_path = manifest.join("src/event_submit.rs");
    let submit = fs::read_to_string(&submit_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", submit_path.display()));
    assert!(
        submit.contains("PostAccept::InstallMlsCommit")
            && submit.contains("AuthoritySubmitRequestBody::MlsCommit")
            && submit.contains("drain_mls_outbound")
            && submit.contains("install_accepted_transition("),
        "MLS admission must remain durable without treating ingress acceptance as group readiness"
    );

    let consumer_path = manifest.join("src/mls/runtime/artifact_consumer.rs");
    let consumer = fs::read_to_string(&consumer_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", consumer_path.display()));
    assert!(
        consumer.contains("accepted_commit_for_welcome(api, &delivery)")
            && consumer.contains(".scan_commit_stream(&arkret_wire::StreamScanRequestBody")
            && consumer.contains("consume_bound_scan_row(&client, &reference, exact)")
            && consumer.contains("client.check_session()")
            && consumer.contains("install_accepted_welcome(")
            && consumer.contains("converge_accepted_mls_artifacts"),
        "only an authority-committed MLS transition may publish ready MLS state"
    );

    let kanban_path = manifest.join("src/views/kanban/mls_encrypt.rs");
    let kanban = fs::read_to_string(&kanban_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", kanban_path.display()));
    assert!(
        kanban.contains("checkpoint-proven MLS group state is pending")
            && !kanban.contains("save_mls_checkpoint("),
        "Kanban must wait for checkpoint-proven group state instead of installing a staged snapshot"
    );
}
