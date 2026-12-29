//! Resolve private presentation evidence even when the Realm is not open.
//! The Station receives no blocklist entries, target identities or filter result.
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::InksonAccountProjector;
use crate::state::StoredNotification;

pub(super) async fn resolve_pending(projector: &InksonAccountProjector) {
    let mut retry_after = BTreeMap::new();
    loop {
        let wait = crate::runtime_helpers::sleep_for(Duration::from_secs(1));
        #[cfg(target_arch = "wasm32")]
        tokio::select! {
            () = wait => {},
            () = crate::push::BLIND_WAKEUP.notified() => {},
        }
        #[cfg(not(target_arch = "wasm32"))]
        wait.await;
        if !projector.fence() {
            return;
        }
        let now = crate::clock::now_unix_ms();
        retry_after.retain(|_, until| *until > now);
        let account = &projector.ctx.account.authority;
        let pending = projector.ctx.state_store.read(|store| {
            store.with_unoverlaid_account_fields(|state| {
                if state.client_blocklist.is_empty() {
                    return Vec::new();
                }
                let mut seen = BTreeSet::new();
                state
                    .notification_projection
                    .iter()
                    .rev()
                    .filter_map(|item| {
                        let StoredNotification::Event { notification, .. } = item else {
                            return None;
                        };
                        if notification.actor_id.as_account_id() != Some(account)
                            || crate::notification_sound::notification_filter(item, state).is_some()
                        {
                            return None;
                        }
                        let arkret_sdk::NotificationSource::Event(source) = &notification.source;
                        let id = &source.source_event_id;
                        (!retry_after.contains_key(id) && seen.insert(id.clone()))
                            .then(|| id.clone())
                    })
                    .take(8)
                    .collect::<Vec<_>>()
            })
        });
        if pending.is_empty() {
            continue;
        }
        let Ok(client) = crate::transport::own_station_results::client_for_http(
            projector.transport.http().http(),
        )
        .await
        else {
            continue;
        };
        for id in pending {
            if !projector.fence() {
                return;
            }
            if !client
                .session()
                .is_ok_and(|session| session.account_id() == account)
            {
                break;
            }
            // A query result alone is insufficient. Garth binds the exact
            // committed original and verifies the historical producer key.
            let Ok(dependency) =
                garth::own_station_results::read_window_dependency_by_event_id(&client, &id).await
            else {
                retry_after.insert(id, crate::clock::now_unix_ms().saturating_add(30_000));
                continue;
            };
            if !projector.fence() {
                return;
            }
            let (Ok(session), Ok(bound), Ok(full)) =
                (client.session(), dependency.session(), dependency.full())
            else {
                break;
            };
            if session != bound || session.account_id() != account || full.event.event_id != id {
                break;
            }
            let changed = projector.ctx.state_store.write(|store| {
                if store.active_authority().as_ref() != Some(account) {
                    return false;
                }
                // Re-read after the await: never reinstall a removed notification.
                let mut rows = store.notification_projection();
                let mut changed = false;
                for row in &mut rows {
                    let StoredNotification::Event {
                        notification,
                        source_actor,
                    } = row
                    else {
                        continue;
                    };
                    let arkret_sdk::NotificationSource::Event(source) = &notification.source;
                    if source_actor.is_none()
                        && notification.actor_id.as_account_id() == Some(account)
                        && source.source_event_id == id
                        && source.scope_ref == full.event.scope_ref
                    {
                        *source_actor = Some(full.event.actor_id.clone());
                        changed = true;
                    }
                }
                if changed {
                    store.save_notification_projection(rows);
                }
                changed
            });
            if !changed {
                retry_after.insert(id, crate::clock::now_unix_ms().saturating_add(30_000));
            }
        }
    }
}
