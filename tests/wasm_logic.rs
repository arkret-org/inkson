//! Shared browser instance for tests without a cold storage requirement.
#![cfg(target_arch = "wasm32")]

use wasm_bindgen_test::wasm_bindgen_test_configure;
wasm_bindgen_test_configure!(run_in_browser);

#[path = "browser_logic/hosted_station.rs"]
mod hosted_station;
#[path = "browser_logic/mls_data_plane.rs"]
mod mls_data_plane;
#[path = "browser_logic/welcome_consume.rs"]
mod welcome_consume;
