#![cfg(not(target_arch = "wasm32"))]

//! Guard session recovery ownership at the Realm transport boundary.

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
