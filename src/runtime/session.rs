//! Platform cleanup for Garth's session lifetime.

use garth::session::SessionTransition;
pub use garth::session::{CurrentSessionRefresh, LocalRefreshFuture};

#[derive(Clone)]
pub struct SessionCoordinator(garth::session::SessionCoordinator);

impl SessionCoordinator {
    pub fn new(refresher: impl Fn() -> LocalRefreshFuture + 'static) -> Self {
        Self(garth::session::SessionCoordinator::with_transition_hook(
            refresher,
            |change| {
                crate::identity::device_directory::reset_session_cache();
                crate::identity::contact_profile::reset_session_cache();
                if matches!(
                    change,
                    SessionTransition::Suspended | SessionTransition::Invalidated
                ) {
                    crate::identity::session_refresh::reset_session_grant_runtime();
                }
            },
        ))
    }
}

impl std::ops::Deref for SessionCoordinator {
    type Target = garth::session::SessionCoordinator;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::identity::device_directory::session_cache_epoch;

    #[test]
    fn suspension_retires_media_leases_before_same_device_relogin() {
        let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
        let session = SessionCoordinator::new(|| Box::pin(std::future::pending()));
        session.replace("grant");
        let old = session_cache_epoch();
        session.suspend();
        let suspended = session_cache_epoch();
        assert_ne!(old, suspended);
        assert!(session.credential().is_none());
        session.replace("grant");
        assert_ne!(suspended, session_cache_epoch());
        assert_ne!(old, session_cache_epoch());
    }
}
