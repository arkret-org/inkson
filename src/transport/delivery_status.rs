//! Cross-station Event delivery status helper (`G-25`).
//!
//! Remote Stations awaiting confirmation MUST NOT be shown as delivered, and
//! delivery success is strictly distinct from recipient read receipts.

use arkret_models_collaboration::event_query::{
    EventDeliveryStatusResponseBody, EventDeliveryTargetState,
};

use crate::transport::TransportClient;

/// High-level delivery badge derived from authoritative per-target statuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliverySummaryBadge {
    /// No remote fanout targets were recorded.
    LocalOnly,
    /// At least one target is still `PendingRoute` or `PendingDelivery`.
    PendingRemote,
    /// At least one target failed due to `CancelledAuthorityLost`.
    AuthorityLost,
    /// Every target is `Delivered` (does NOT imply recipient read).
    AllDelivered,
}

/// Fold authoritative per-target delivery statuses into one concise badge.
pub fn summarize_delivery_status(body: &EventDeliveryStatusResponseBody) -> DeliverySummaryBadge {
    if body.targets.is_empty() {
        return DeliverySummaryBadge::LocalOnly;
    }
    if body
        .targets
        .iter()
        .any(|t| t.status == EventDeliveryTargetState::CancelledAuthorityLost)
    {
        return DeliverySummaryBadge::AuthorityLost;
    }
    if body.targets.iter().any(|t| {
        matches!(
            t.status,
            EventDeliveryTargetState::PendingRoute | EventDeliveryTargetState::PendingDelivery
        )
    }) {
        return DeliverySummaryBadge::PendingRemote;
    }
    DeliverySummaryBadge::AllDelivered
}

impl TransportClient {
    /// Fetch authoritative cross-station fanout delivery status for one
    /// committed Event (`ak.self.events.read.delivery_status.v1`).
    pub async fn get_event_delivery_status(
        &self,
        event_id: &arkret_sdk::EventId,
    ) -> anyhow::Result<EventDeliveryStatusResponseBody> {
        self.sdk_http_client()?
            .committed_event_delivery_status(event_id)
            .await
            .map_err(anyhow::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::event_query::EventDeliveryTargetStatus;
    use serde_json::json;

    use super::*;

    fn target(id: &str, state: &str) -> EventDeliveryTargetStatus {
        serde_json::from_value(json!({
            "target_id": id,
            "status": state
        }))
        .unwrap()
    }

    #[test]
    fn pending_remote_is_never_classified_as_all_delivered() {
        let event_id =
            arkret_sdk::EventId::new("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e")
                .unwrap();
        let pending = EventDeliveryStatusResponseBody {
            event_id: event_id.clone(),
            targets: vec![
                target("A_frozen_target_0001", "delivered"),
                target("B_frozen_target_0002", "pending_delivery"),
            ],
        };
        assert_eq!(
            summarize_delivery_status(&pending),
            DeliverySummaryBadge::PendingRemote
        );

        let delivered = EventDeliveryStatusResponseBody {
            event_id,
            targets: vec![
                target("A_frozen_target_0001", "delivered"),
                target("B_frozen_target_0002", "delivered"),
            ],
        };
        assert_eq!(
            summarize_delivery_status(&delivered),
            DeliverySummaryBadge::AllDelivered
        );
    }
}
