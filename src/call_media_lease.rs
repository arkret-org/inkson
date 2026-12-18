//! A Station lease never survives a process, a device authorization or a roster leg.
use std::sync::Mutex;

use arkret_models_collaboration::SignalStreamFrame;
use arkret_wire::EndpointId;
use web_time::Instant;

struct LiveLease {
    frame: SignalStreamFrame,
    deadline: Instant,
    session_epoch: u64,
}

// Owned by the authenticated receiver. UI reads may occur on a different thread.
static LIVE: Mutex<Vec<LiveLease>> = Mutex::new(Vec::new());

pub(crate) fn observe(
    ctx: &crate::signal_receive_engine::SignalReceiveEngineContext,
    frame: SignalStreamFrame,
) {
    if frame.validate().is_err() {
        return;
    }
    let SignalStreamFrame::CallMediaLease {
        scope_ref,
        call_id,
        actor_id,
        endpoint,
        roster_join_commit_id,
        authorization_event_ref,
        issued_at,
        authority_valid_until,
        ..
    } = &frame
    else {
        return;
    };
    if actor_id.as_account_id() != Some(&ctx.account.authority)
        || !matches!(endpoint,EndpointId::Device{device_id} if device_id==&ctx.account.device_id)
        || !ctx.state_store.read(|s| {
            s.load().device_authoring_authority.is_some_and(|device| {
                device.account_id == ctx.account.authority
                    && device.device_id == ctx.account.device_id
                    && &device.device_projection.device_authorize_event_id
                        == authorization_event_ref
            })
        })
    {
        return;
    }
    let now = crate::clock::now_utc();
    // Reserve a second for local wall-clock uncertainty before switching to monotonic time.
    if *issued_at > now + jiff::SignedDuration::from_secs(1) {
        return;
    }
    let tick = Instant::now();
    let deadline = tick
        + std::time::Duration::try_from(
            *authority_valid_until - now - jiff::SignedDuration::from_secs(1),
        )
        .unwrap_or_default();
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let Ok(mut leases) = LIVE.lock() else {
        return;
    };
    leases.retain(|lease| {
        lease.session_epoch == epoch && lease.deadline + std::time::Duration::from_secs(60) > tick
    });
    if let Some(prior)=leases.iter_mut().find(|lease| matches!(&lease.frame,
        SignalStreamFrame::CallMediaLease{scope_ref:s,call_id:c,actor_id:a,endpoint:e,roster_join_commit_id:join,..}
        if s==scope_ref && c==call_id && a==actor_id && e==endpoint && join==roster_join_commit_id)){
        if let SignalStreamFrame::CallMediaLease{issued_at:old,..}=&prior.frame {
            if old>issued_at{return;}
            if old==issued_at {
                if prior.frame!=frame {prior.deadline=tick;}
                return;
            }
        }
        *prior=LiveLease{frame,deadline,session_epoch:epoch};
    }else{
        leases.push(LiveLease{frame,deadline,session_epoch:epoch});
    }
}

pub(crate) fn current(
    store: &crate::state::LocalStateStore,
    realm: &str,
    call: &str,
) -> Option<arkret_sdk::CallInvitationMedia> {
    let device = store.load().device_authoring_authority?;
    let now = crate::clock::now_utc();
    let projection = &device.device_projection;
    if store.active_authority().as_ref() != Some(&device.account_id)
        || store.current_reset_required()
        || !projection.device_status.is_active()
        || projection.attested_at > now
        || projection.expires_at <= now
        || projection.authorization_window.not_before > now
        || projection
            .authorization_window
            .expires_at
            .is_some_and(|until| until <= now)
    {
        return None;
    }
    let view = store.call_product_view(realm)?;
    let id = arkret_sdk::CallId::new(call.to_owned()).ok()?;
    let roster = view.call_roster_current(&id).ok()??;
    let lifecycle = view.entries.iter().find_map(
        |arkret_wire::CurrentState::Value {
             selector, value, ..
         }| {
            matches!(selector, arkret_wire::CurrentSelector::CallState { call_id } if call_id==&id)
                .then(|| {
                    serde_json::from_value::<arkret_sdk::CallStateCurrentValue>(value.clone()).ok()
                })
                .flatten()
        },
    )?;
    if !matches!(
        lifecycle.to,
        arkret_sdk::CallLifecycleState::Ringing
            | arkret_sdk::CallLifecycleState::Connecting
            | arkret_sdk::CallLifecycleState::Active
    ) {
        return None;
    }
    let epoch = crate::identity::device_directory::session_cache_epoch();
    let leases = LIVE.lock().ok()?;
    for lease in leases.iter() {
        let SignalStreamFrame::CallMediaLease {
            scope_ref,
            call_id,
            actor_id,
            endpoint,
            roster_join_commit_id,
            authorization_event_ref,
            call_key_access_revision,
            granted_media,
            ..
        } = &lease.frame
        else {
            continue;
        };
        if lease.session_epoch!=epoch || Instant::now()>=lease.deadline || call_id!=&id || scope_ref != &view.scope
            || actor_id.as_account_id()!=Some(&device.account_id)
            || !matches!(endpoint,EndpointId::Device{device_id} if device_id==&device.device_id)
            || authorization_event_ref!=&device.device_projection.device_authorize_event_id
            || !roster.entries.iter().any(|entry|&entry.source_commit.commit_id==roster_join_commit_id
            && matches!(&entry.value,arkret_sdk::CallRosterDelta::Join{participant} if &participant.actor_id==actor_id && &participant.endpoint==endpoint)){continue;}
        let group_scope = arkret_sdk::ScopeRef::call(scope_ref.clone(), id.clone()).ok()?;
        let group = crate::current_projection::current_mls_group(&view.entries, &group_scope)?;
        let local = store.mls_checkpoint_for_scope(&group_scope)?;
        if group.covered_key_access_revision == *call_key_access_revision
            && group.covered_key_access_revision == group.current_key_access_revision
            && local.group_id == group_scope.canonical_mls_group_id().ok()?.as_str()
            && local.group_state_event_id.as_ref() == Some(&group.current_mls_commit_event_ref)
            && local.epoch == group.epoch
        {
            return Some(granted_media.clone());
        }
    }
    None
}
