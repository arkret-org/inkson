//! Supply the authenticated store cut and host clocks to the Garth lease engine.
use arkret_models_collaboration::SignalStreamFrame;
use garth::call_media_lease::{DeviceSession, MediaCut};

use crate::identity::device_directory::session_cache_epoch;
use crate::state::LocalStateStore;

pub(crate) fn observe(
    ctx: &crate::signal_receive_engine::SignalReceiveEngineContext,
    epoch: u64,
    frame: SignalStreamFrame,
) {
    ctx.state_store.read(|store| {
        let Some(device) = store.load().device_authoring_authority else {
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
    let device = store.load().device_authoring_authority?;
    if store.active_authority().as_ref() != Some(&device.account_id) {
        return None;
    }
    let view = store.call_product_view(realm)?;
    let id = arkret_sdk::CallId::new(call.to_owned()).ok()?;
    let group = arkret_sdk::ScopeRef::call(view.scope.clone(), id.clone()).ok()?;
    let checkpoint = store.mls_checkpoint_for_scope(&group)?;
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
    )?;
    (epoch == session_cache_epoch()).then_some(grant)
}
