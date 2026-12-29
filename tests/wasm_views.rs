//! Shared browser instance for tests without a cold storage requirement.
#![cfg(all(target_arch = "wasm32", feature = "web"))]

use wasm_bindgen_test::wasm_bindgen_test_configure;
wasm_bindgen_test_configure!(run_in_browser);

#[path = "support/glory_web.rs"]
mod glory_web;
#[path = "browser_views/invite_locator.rs"]
mod invite_locator;
#[path = "browser_views/reactive_group.rs"]
mod reactive_group;
#[cfg(feature = "spec-conformance")]
#[path = "browser_views/read_receipts.rs"]
mod read_receipts;
#[path = "browser_views/realm_picker.rs"]
mod realm_picker;
#[path = "browser_views/write_state.rs"]
mod write_state;
