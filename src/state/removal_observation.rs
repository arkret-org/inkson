//! A verified MLS transition can arrive before the initiating HTTP request
//! returns. The request owns the observation. A cancelled or rejected request
//! leaves no history or gate in the account store.
use std::sync::Weak;

use super::*;

const MAX_IN_FLIGHT: usize = 32;
pub(super) type RemovalObservers = Arc<Mutex<Vec<Weak<RemovalObservation>>>>;

pub(crate) struct RemovalObservation {
    realm: String,
    account: arkret_sdk::AccountId,
    session: u64,
    grant: Option<arkret_sdk::SessionGrantRef>,
    pub(crate) target: arkret_sdk::ActorId,
    pub(crate) history: Mutex<Option<RemovalHistory>>,
}

impl LocalStateStore {
    pub(crate) fn observe_member_removal(
        &self,
        realm: &str,
        target: &str,
    ) -> Option<Arc<RemovalObservation>> {
        let watch = Arc::new(RemovalObservation {
            realm: realm.to_owned(),
            account: self.active_authority()?,
            session: crate::identity::device_directory::session_cache_epoch(),
            grant: self.session_grant().map(|g| g.grant_ref),
            target: serde_json::from_str(target).ok()?,
            history: Default::default(),
        });
        let mut observers = self.removal_observers.lock().ok()?;
        observers.retain(|weak| weak.strong_count() > 0);
        if observers.len() >= MAX_IN_FLIGHT {
            return None;
        }
        observers.push(Arc::downgrade(&watch));
        Some(watch)
    }

    pub(crate) fn observed_removals(&self, realm: &str) -> Vec<Arc<RemovalObservation>> {
        let Ok(observers) = self.removal_observers.lock() else {
            return Vec::new();
        };
        let mut active: Vec<_> = observers
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|watch| watch.realm == realm)
            .collect();
        drop(observers);
        if !active.is_empty() {
            let account = self.active_authority();
            let session = crate::identity::device_directory::session_cache_epoch();
            let grant = self.session_grant().map(|g| g.grant_ref);
            active.retain(|watch| {
                Some(&watch.account) == account.as_ref()
                    && watch.session == session
                    && watch.grant == grant
            });
        }
        active
    }

    pub(crate) fn observed_removal_history(
        &self,
        watch: &Arc<RemovalObservation>,
        realm: &str,
        target: &arkret_sdk::ActorId,
        position: u64,
    ) -> Option<RemovalHistory> {
        if target != &watch.target
            || !self
                .observed_removals(realm)
                .iter()
                .any(|w| Arc::ptr_eq(w, watch))
        {
            return None;
        }
        let history = watch.history.lock().ok()?.clone()?;
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm.parse().ok()?,
        };
        let group = scope.canonical_mls_group_id().ok()?;
        let installed = self.mls_checkpoint_for_scope_and_group(&scope, group.as_str())?;
        (position < history.excluded_at
            && installed.epoch == history.epoch
            && installed.group_state_event_id.as_ref() == Some(&history.event))
        .then_some(history)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[test]
fn removal_observation_is_bounded_and_disappears_on_cancellation() {
    let _session = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    use crate::test_support as fixture;
    let mut store = super::isolated_store_for_tests("removal-observation");
    store
        .switch_active_account(&fixture::AccountFixture::new("did:web:alice.example").build())
        .unwrap();
    let target = serde_json::to_string(&fixture::account_actor("did:web:bob.example")).unwrap();
    let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    let watches: Vec<_> = (0..MAX_IN_FLIGHT)
        .map(|_| store.observe_member_removal(realm, &target).unwrap())
        .collect();
    assert!(store.observe_member_removal(realm, &target).is_none());
    assert!(store.observed_removals("other").is_empty());
    drop(watches);
    assert!(store.observed_removals(realm).is_empty());
    let _active = store.observe_member_removal(realm, &target).unwrap();
    store
        .switch_active_account(
            &fixture::AccountFixture::new("did:web:carol.example")
                .profile_id("ak:profile:019b0000-0000-7000-8000-000000000002".into())
                .build(),
        )
        .unwrap();
    assert!(store.observed_removals(realm).is_empty());
    assert!(!store.realm_has_pending_mls_binding(realm));
}
