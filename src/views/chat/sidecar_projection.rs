use super::*;

#[derive(Clone, PartialEq)]
pub(super) struct SidecarTimelineProjection {
    pub current: std::result::Result<Vec<arkret_sdk::SidecarExchangeProjection>, String>,
    pub closes: Vec<(
        arkret_sdk::SidecarExchangeProjection,
        arkret_sdk::SidecarExchangeControl,
    )>,
    pub close_cut: Option<SidecarCloseCutFence>,
    pub private_event_ids: std::collections::BTreeSet<String>,
    pub messages: Vec<ChatMessage>,
}

#[cfg(test)]
thread_local! {
    pub(super) static PROJECTION_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One disposable read projection per store/evidence/context change. Composer,
/// panel and send-status repaints must not restore and verify private history.
pub(super) fn sidecar_timeline_projection(
    scope: &Scope,
    state_store: crate::presentation::SharedStateStore,
    timeline_basis: Bond<super::timeline_projection::TimelineProjectionBasis>,
    authority: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    realm: String,
    evidence_epoch: u64,
) -> Bond<SidecarTimelineProjection> {
    scope.bond(move || {
        let _ = evidence_epoch;
        let _basis = timeline_basis.get();
        #[cfg(test)]
        PROJECTION_BUILDS.with(|count| count.set(count.get() + 1));
        state_store.read(|store| {
            let (current, closes) =
                match crate::sidecar_fold::rebuild_with_closes(store, &authority, &realm) {
                    Ok((projections, closes)) => (Ok(projections), closes),
                    Err(error) => (Err(format!("{error:#}")), Vec::new()),
                };
            let projections = current.as_deref().unwrap_or_default();
            let close_cut = current
                .is_ok()
                .then(|| SidecarCloseCutFence::capture(store, &authority, &device, &realm))
                .flatten();
            let private_event_ids = projections
                .iter()
                .flat_map(|projection| {
                    std::iter::once(projection.private_request_event_id.to_string()).chain(
                        projection
                            .user_facing_response_event_ids
                            .iter()
                            .map(ToString::to_string),
                    )
                })
                .collect::<std::collections::BTreeSet<_>>();
            let messages = if current.is_ok() {
                store
                    .private_stream_for_project(&authority, &realm)
                    .ok()
                    .flatten()
                    .and_then(|id| store.verified_sidecar_inputs(&id).ok())
                    .into_iter()
                    .flat_map(|(_, histories)| histories.into_values().flatten())
                    .filter(|full| private_event_ids.contains(full.event.event_id.as_str()))
                    .filter_map(|full| {
                        let projection = projections.iter().find(|p| {
                            p.private_request_event_id == full.event.event_id
                                || p.user_facing_response_event_ids
                                    .contains(&full.event.event_id)
                        })?;
                        crate::views::chat::model::private_exchange_message(
                            &full.event,
                            projection,
                            store,
                            &authority,
                            &device,
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };
            SidecarTimelineProjection {
                current,
                closes,
                close_cut,
                private_event_ids,
                messages,
            }
        })
    })
}
