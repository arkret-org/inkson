pub mod registration;

mod binding;
mod gateway;
mod request;
mod token_provider;
pub(crate) mod wakeup;

// Expose the push API as the module's public surface.
// Imports kept at the module root so the (glob-importing) `tests`
// submodule resolves `std::sync::Arc`.
#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
use arkret_push::PushRegisterDeviceResponseBody;
pub use binding::*;
pub use gateway::*;
pub use request::*;
pub use token_provider::*;
#[cfg(not(target_arch = "wasm32"))]
pub use wakeup::receive_blind_wakeup;

#[cfg(test)]
use crate::secure_key_store::SecureKeyStore;

/// Application identifier stamped into every register-device request.
pub(crate) const APP_ID: &str = "inkson";

fn current_platform() -> chime::PushPlatform {
    if cfg!(target_arch = "wasm32") {
        chime::PushPlatform::Web
    } else if cfg!(target_os = "android") {
        chime::PushPlatform::Android
    } else if cfg!(target_os = "ios") {
        chime::PushPlatform::Ios
    } else {
        chime::PushPlatform::Desktop
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)] // inner gateway field needs a separate type literal.
mod tests;
