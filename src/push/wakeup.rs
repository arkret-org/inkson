//! The OS bridge verifies installation ownership before calling this module.
//! A wake carries no content, authority, cursor or recipient across the channel.
use std::sync::LazyLock;
use std::time::Duration;

use chime::{WakeupCoordinator, WakeupPlan};
use tokio::sync::watch;
use web_time::Instant;

static WAKE: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::channel(()).0);

/// Called by a native provider callback after removing its transport envelope.
pub fn receive_blind_wakeup(
    payload: &serde_json::Value,
) -> Result<(), arkret_push::blind_payload_sanitizer::BlindPayloadError> {
    chime::validate_blind_wakeup_payload(payload)?;
    signal();
    Ok(())
}

pub(crate) fn signal() {
    // Do not queue a permit for a future sign-in.
    let _ = WAKE.send(());
}

/// Lives for the account session, including reconnects and demand changes.
pub(crate) struct Wakeups {
    rx: watch::Receiver<()>,
    start: Instant,
    coordinator: WakeupCoordinator,
    due: Option<Duration>,
}

impl Wakeups {
    pub(crate) fn subscribe() -> Self {
        Self {
            rx: WAKE.subscribe(),
            start: Instant::now(),
            coordinator: WakeupCoordinator::default(),
            due: None,
        }
    }

    pub(crate) async fn next_sync(&mut self) {
        loop {
            let plan = if let Some(due) = self.due {
                // The next subscription reads every pending event. A burst
                // cannot move this deadline or enqueue another batch.
                crate::runtime_helpers::sleep_for(due.saturating_sub(self.start.elapsed())).await;
                self.rx.borrow_and_update();
                let Some(plan) = self.coordinator.flush_due(self.start.elapsed()) else {
                    continue;
                };
                plan
            } else {
                if self.rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
                self.coordinator.receive_signal(self.start.elapsed())
            };
            match plan {
                WakeupPlan::Sync => {
                    self.due = None;
                    return;
                }
                WakeupPlan::ScheduleBatch(due) => self.due = Some(due),
                WakeupPlan::Coalesced => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn burst_wakes_only_current_session_and_resubscribe_preserves_budget() {
        let mut wakeups = Wakeups::subscribe();
        assert!(receive_blind_wakeup(&serde_json::json!({"realm_id":"private"})).is_err());
        assert!(!wakeups.rx.has_changed().unwrap());
        for _ in 0..30 {
            signal();
            signal();
            wakeups.next_sync().await;
        }
        signal();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), wakeups.next_sync())
                .await
                .is_err()
        );
        assert!(wakeups.due.is_some());
        assert!(!Wakeups::subscribe().rx.has_changed().unwrap());
    }
}
