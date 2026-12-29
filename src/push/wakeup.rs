//! Match the OS bridge token to the active registration before waking a session.
//! A wake carries no content, authority, cursor or recipient across the channel.
use std::sync::LazyLock;
use std::time::Duration;

use chime::{WakeupCoordinator, WakeupPlan};
use tokio::sync::watch;
use web_time::Instant;

#[derive(Clone, Default)]
struct Signal {
    sequence: u64,
    installation: Option<(chime::PushPlatform, String)>,
}

impl Signal {
    fn matches(
        &self,
        account: &arkret_sdk::AccountId,
        device: &str,
        registration: Option<&chime::PushRegistrationState>,
    ) -> bool {
        let Some((platform, fingerprint)) = &self.installation else {
            return cfg!(target_arch = "wasm32");
        };
        registration.is_some_and(|r| {
            r.account_id.as_ref() == Some(account)
                && r.device_id == device
                && r.platform.as_deref() == Some(platform.as_str())
                && r.push_registration_handle.is_some()
                && r.app_id.as_deref() == Some(super::APP_ID)
                && &r.push_key_hash == fingerprint
        })
    }
}

static WAKE: LazyLock<watch::Sender<Signal>> =
    LazyLock::new(|| watch::channel(Signal::default()).0);

/// Call only from the OS adapter after removing its transport envelope.
/// The current callback token must have been installed by the matching provider.
#[cfg(not(target_arch = "wasm32"))]
pub fn receive_blind_wakeup(
    provider: super::NativePushProvider,
    payload: &serde_json::Value,
) -> anyhow::Result<()> {
    chime::validate_blind_wakeup_payload(payload)?;
    let binding = provider
        .installation()
        .ok_or_else(|| anyhow::anyhow!("missing native push token"))?;
    publish(Some(binding));
    Ok(())
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn signal() {
    publish(None);
}

fn publish(installation: Option<(chime::PushPlatform, String)>) {
    if WAKE.receiver_count() == 0 {
        return;
    }
    WAKE.send_modify(|wake| {
        wake.sequence = wake.sequence.wrapping_add(1);
        wake.installation = installation;
    });
}

/// Lives for the account session, including reconnects and demand changes.
pub(crate) struct Wakeups {
    rx: watch::Receiver<Signal>,
    consumed: u64,
    start: Instant,
    coordinator: WakeupCoordinator,
    due: Option<Duration>,
}

impl Wakeups {
    pub(crate) fn subscribe() -> Self {
        let mut rx = WAKE.subscribe();
        let consumed = rx.borrow_and_update().sequence;
        Self {
            rx,
            consumed,
            start: Instant::now(),
            coordinator: WakeupCoordinator::default(),
            due: None,
        }
    }

    pub(crate) async fn next_sync(
        &mut self,
        account: &arkret_sdk::AccountId,
        device: &str,
        registration: impl Fn() -> Option<chime::PushRegistrationState>,
    ) {
        self.wait_for_signal(|signal| signal.matches(account, device, registration().as_ref()))
            .await
    }

    async fn wait_for_signal(&mut self, allowed: impl Fn(&Signal) -> bool) {
        loop {
            let deadline = self.due;
            if let Some(due) = deadline {
                crate::runtime_helpers::sleep_for(due.saturating_sub(self.start.elapsed())).await;
            } else if self.rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
            let signal = self.rx.borrow_and_update().clone();
            let received = signal.sequence.wrapping_sub(self.consumed);
            self.consumed = signal.sequence;
            let now = self.start.elapsed();
            let plan = if deadline.is_some() {
                let Some(plan) = self.coordinator.flush_due(now) else {
                    continue;
                };
                self.due = None;
                plan
            } else {
                if !allowed(&signal) {
                    tracing::debug!(target:"inkson::push", outcome="ignored", received);
                    continue;
                }
                self.coordinator.receive_signal(now)
            };
            match plan {
                WakeupPlan::Sync => {
                    if deadline.is_some() && !allowed(&signal) {
                        continue;
                    }
                    let merged = if deadline.is_some() {
                        received
                    } else {
                        received.saturating_sub(1)
                    };
                    tracing::debug!(target:"inkson::push", outcome="sync", merged, batched=deadline.is_some());
                    return;
                }
                WakeupPlan::ScheduleBatch(due) => {
                    self.due = Some(due);
                    let delay_ms = due.saturating_sub(now).as_millis() as u64;
                    tracing::debug!(target:"inkson::push", outcome="throttled", delay_ms, merged=received.saturating_sub(1));
                }
                WakeupPlan::Coalesced => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_receipt_requires_current_account_device_and_token() {
        let account = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let device = "ak:device:01904100-0000-7000-8000-000000000004";
        let mut state = chime::PushRegistrationState {
            account_id: Some(account.clone()),
            device_id: device.into(),
            app_id: Some(super::super::APP_ID.into()),
            push_registration_handle: Some(
                arkret_wire::OpaqueLocalId::new("registration-test-inkson-001").unwrap(),
            ),
            revision: 1,
            platform: None,
            push_gateway: "https://push.example".into(),
            push_key_hash: String::new(),
            push_key_preview: String::new(),
            registered_at: None,
            expires_at: None,
            last_success_at: None,
        };
        for platform in [chime::PushPlatform::Android, chime::PushPlatform::Ios] {
            let signal = Signal {
                sequence: 1,
                installation: Some((platform, chime::hash_push_key("token"))),
            };
            state.push_key_hash = chime::hash_push_key("token");
            state.platform = Some(platform.as_str().into());
            assert!(signal.matches(&account, device, Some(&state)));
            assert!(!signal.matches(&account, device, None));
            assert!(!signal.matches(&account, "other", Some(&state)));
            state.account_id = None;
            assert!(!signal.matches(&account, device, Some(&state)));
            state.account_id = Some(account.clone());
            state.push_key_hash = chime::hash_push_key("rotated");
            assert!(!signal.matches(&account, device, Some(&state)));
        }
    }

    #[tokio::test]
    async fn burst_wakes_only_current_session_and_resubscribe_preserves_budget() {
        let mut wakeups = Wakeups::subscribe();
        #[cfg(not(target_arch = "wasm32"))]
        assert!(
            receive_blind_wakeup(
                super::super::NativePushProvider::Fcm,
                &serde_json::json!({"realm_id":"private"})
            )
            .is_err()
        );
        assert!(!wakeups.rx.has_changed().unwrap());
        for _ in 0..30 {
            signal();
            signal();
            wakeups.wait_for_signal(|_| true).await;
        }
        signal();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), wakeups.wait_for_signal(|_| true))
                .await
                .is_err()
        );
        assert!(wakeups.due.is_some());
        assert!(!Wakeups::subscribe().rx.has_changed().unwrap());
    }
}
