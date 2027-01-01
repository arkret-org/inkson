//! Supply the authenticated store cut and host clocks to the Garth lease engine.
use arkret_models_collaboration::SignalStreamFrame;
use garth::call_media_lease::{DeviceSession, MediaCut};

use crate::identity::device_directory::session_cache_epoch;
use crate::state::LocalStateStore;

#[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
fn admission_stage(stage: &'static str) {
    thread_local! {
        static LAST: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
    }
    if LAST.with(|last| last.replace(stage) != stage) {
        tracing::warn!(stage, "Call media admission");
    }
}

pub(crate) fn observe(
    ctx: &crate::signal_receive_engine::SignalReceiveEngineContext,
    epoch: u64,
    frame: SignalStreamFrame,
) {
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    admission_stage("lease_received");
    ctx.state_store.read(|store| {
        let Some(device) =
            store.with_unoverlaid_account_fields(|state| state.device_authoring_authority.clone())
        else {
            return;
        };
        if device.account_id != ctx.account.authority
            || device.device_id != ctx.account.device_id
            || store.active_authority().as_ref() != Some(&device.account_id)
            || store.current_reset_required()
        {
            return;
        }
        let Ok(mut leases) = store.call_leases.lock() else {
            return;
        };
        if epoch != session_cache_epoch() {
            return;
        }
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        admission_stage("lease_session_matched");
        leases.observe(
            DeviceSession {
                epoch,
                account: &device.account_id,
                device: &device.device_id,
                authorization: &device.device_projection.device_authorize_event_id,
            },
            frame,
            crate::clock::now_utc(),
            web_time::Instant::now(),
        );
    });
}

pub(crate) fn current(
    store: &LocalStateStore,
    realm: &str,
    call: &str,
) -> Option<arkret_sdk::CallInvitationMedia> {
    read_grant(store, realm, call, session_cache_epoch(), None)
}

pub(crate) fn current_bound(
    store: &LocalStateStore,
    realm: &str,
    call: &str,
    epoch: u64,
    join: &arkret_wire::StreamCommitId,
) -> Option<arkret_sdk::CallInvitationMedia> {
    read_grant(store, realm, call, epoch, Some(join))
}

fn read_grant(
    store: &LocalStateStore,
    realm: &str,
    call: &str,
    epoch: u64,
    expected_join: Option<&arkret_wire::StreamCommitId>,
) -> Option<arkret_sdk::CallInvitationMedia> {
    if epoch != session_cache_epoch() {
        return None;
    }
    let Some(device) =
        store.with_unoverlaid_account_fields(|state| state.device_authoring_authority.clone())
    else {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        admission_stage("device_missing");
        return None;
    };
    let now = crate::clock::now_utc();
    if store.active_authority().as_ref() != Some(&device.account_id)
        || store.local_device_refresh_pending()
        || !crate::identity::device_directory::projection_observation_is_fresh(
            &device.device_projection,
            now,
        )
    {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        admission_stage("device_observation_not_current");
        return None;
    }
    let Some(view) = store.call_product_view(realm) else {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        admission_stage("call_view_missing");
        return None;
    };
    let id = arkret_sdk::CallId::new(call.to_owned()).ok()?;
    let group = arkret_sdk::ScopeRef::call(view.scope.clone(), id.clone()).ok()?;
    let Some(checkpoint) = store.mls_checkpoint_for_scope(&group) else {
        #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
        admission_stage("call_checkpoint_missing");
        return None;
    };
    let grant = store.call_leases.lock().ok()?.current(
        MediaCut {
            session: DeviceSession {
                epoch,
                account: &device.account_id,
                device: &device.device_id,
                authorization: &device.device_projection.device_authorize_event_id,
            },
            projection: &device.device_projection,
            scope: &view.scope,
            call: &id,
            entries: &view.entries,
            checkpoint: &checkpoint,
            expected_join,
        },
        crate::clock::now_utc(),
        web_time::Instant::now(),
    );
    #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
    admission_stage(if grant.is_some() {
        "granted"
    } else {
        "lease_or_cut_mismatch"
    });
    grant.filter(|_| epoch == session_cache_epoch())
}
