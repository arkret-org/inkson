//! A competing device can finish a removal after our last Account frame.
//! Retire local reconciliation markers and covered removal receipts only.
//! Outbound candidates and admissions retain their independent lifecycle.

use super::*;
use crate::mls::send_gate::{MlsSendGate, MlsSendGateInput, resolve_restorable_mls_send_gate};

impl InksonAccountProjector {
    /// At most one selected Realm per maintenance tick. No authoring, queue
    /// mutation, network retry or wait for an in-flight authoring lock.
    pub(super) async fn recheck_installed_removal(&self) {
        let ctx = &self.ctx;
        let Ok(realm) = arkret_sdk::RealmId::new(ctx.selected_realm_id.get()) else {
            return;
        };
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let Ok(group) = scope.canonical_mls_group_id() else {
            return;
        };
        let current_session = || {
            self.fence()
                && ctx.selected_realm_id.get() == realm.as_str()
                && removal_session_current(self.start_generation, &self.generation, ctx)
        };
        let Some(read) = ctx.state_store.read(|store| {
            if !store.pending_removal_reconciliation(realm.as_str(), group.as_str())
                || !store.current_product_view_ready(realm.as_str())
            {
                return None;
            }
            store.capture_committed_account_read().ok()
        }) else {
            return;
        };
        if !current_session() {
            return;
        }
        let input = MlsSendGateInput::capture(&ctx.state_store, &scope);
        let Ok(MlsSendGate::Encrypted(current)) =
            resolve_restorable_mls_send_gate(&input, &scope, &ctx.account.device_id).await
        else {
            return;
        };
        if !current_session() {
            return;
        }
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        // Match the existing schedule-before-store lock order. Neither
        // guard spans an await or the UI notification below.
        let Some(mut schedule) = removal_schedule_lock(&self.removal_schedule) else {
            return;
        };
        let changed = ctx.state_store.write(|store| {
            let changed = read.matches(store)
                && current.effective_scope == scope
                && finish_installed_removal(
                    store,
                    secure.as_ref(),
                    &ctx.account.authority,
                    &ctx.account.device_id,
                    &current,
                );
            if changed && !store.has_pending_member_removal(realm.as_str()) {
                schedule.pending.remove(&realm);
                schedule.scopes.remove(&realm);
            }
            changed
        });
        drop(schedule);
        if changed {
            ctx.realm_live_epoch
                .update(|epoch| *epoch = epoch.wrapping_add(1));
        }
    }
}

/// Recheck the exact installed cut under the write guard. The durable gate
/// can have completed before the product view or the private group changed.
pub(crate) fn finish_installed_removal(
    store: &mut LocalStateStore,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    current: &arkret_wire::MlsGroupValue,
) -> bool {
    let scope = &current.effective_scope;
    let arkret_sdk::ScopeRef::Realm { realm_id } = scope else {
        return false;
    };
    let realm = realm_id.as_str();
    let Ok(group) = scope.canonical_mls_group_id() else {
        return false;
    };
    let lock = crate::mls::admission::mls_admission_authoring_lock(realm);
    let Ok(_guard) = lock.try_lock() else {
        return false;
    };
    if store.active_authority().as_ref() != Some(authority)
        || store.current_reset_required()
        || store.persist_error().is_some()
        || !store.current_product_view_ready(realm)
        || store.is_known_sidecar(realm)
        || !store.pending_removal_reconciliation(realm, group.as_str())
        || store.current_mls_group_for_scope(scope).as_ref() != Some(current)
    {
        return false;
    }
    let Ok(Some(desired)) = store.complete_joined_member_hint_for_realm(realm) else {
        return false;
    };
    if removal_scope_stamp(store, scope, &desired).is_none()
        || crate::mls::runtime::realm_mls_roster_matches_complete_membership_hint(
            store, secure, realm, authority, device,
        ) != Some(true)
    {
        return false;
    }
    store.resolve_removal_reconciliation(realm, group.as_str())
}
