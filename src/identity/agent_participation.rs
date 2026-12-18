//! Short-lived, controller-only display reads. A write always uses the CAS input
//! that accompanied the selection being edited.
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use arkret_canonical::Timestamp;
use arkret_sdk::AgentParticipationResponseBody;
use jiff::SignedDuration;
use tokio::sync::OnceCell;

type Key = (u64, String, String);
type Slot = Arc<OnceCell<(Timestamp, Option<Arc<AgentParticipationResponseBody>>)>>;
static VIEWS: LazyLock<Mutex<HashMap<Key, Slot>>> = LazyLock::new(Default::default);

pub(crate) fn reset() {
    VIEWS.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

pub(crate) fn forget(base: &str, agent: &str) {
    VIEWS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(_, origin, id), _| origin != base || id != agent);
}

pub(crate) async fn view(
    http: &arkret_sdk::http_client::Client,
    agent: &str,
    session: u64,
) -> Option<Arc<AgentParticipationResponseBody>> {
    let active = || super::device_directory::session_cache_epoch() == session;
    if !active() {
        return None;
    }
    let key = (
        session,
        http.base_url().as_str().to_owned(),
        agent.to_owned(),
    );
    let slot = {
        let mut rows = VIEWS.lock().unwrap_or_else(|p| p.into_inner());
        let now = arkret_canonical::Timestamp::now();
        rows.retain(|_, entry| entry.get().is_none_or(|(until, _)| *until > now));
        rows.entry(key.clone()).or_default().clone()
    };
    let (_, response) = slot
        .get_or_init(|| async {
            let (ms, response) = match http.agent_participation_get(agent).await {
                Ok(view) if view.agent_id.as_str() == agent => (60_000, Some(Arc::new(view))),
                Ok(_) => (30_000, None),
                Err(error) => {
                    let error = anyhow::Error::from(error);
                    let retry = crate::api_error::api_error_status_and_envelope(&error)
                        .and_then(|(_, problem)| problem.retry_after_ms())
                        .unwrap_or(0);
                    (retry.max(30_000), None)
                }
            };
            let until = i64::try_from(ms)
                .ok()
                .map(SignedDuration::from_millis)
                .and_then(|delay| arkret_canonical::Timestamp::now().checked_add(delay))
                .unwrap_or(arkret_canonical::Timestamp::MAX);
            (until, response)
        })
        .await;
    let retained = VIEWS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
        .is_some_and(|current| Arc::ptr_eq(current, &slot));
    if active() && retained {
        response.clone()
    } else {
        None
    }
}
