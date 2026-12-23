use super::*;

pub(super) fn check_owner(
    state: &DurableOutboundState,
    authority: Option<&arkret_sdk::AccountId>,
) -> garth::Result<()> {
    if let Some(owner) = authority
        && state
            .creator_bootstrap_records
            .iter()
            .any(|record| record.intent().owner_actor_id().as_account_id() != Some(owner))
    {
        return Err(garth::Error::Storage(
            "creator record belongs to another account vault".into(),
        ));
    }
    Ok(())
}

/// A true result requires the caller to commit the quarantine before returning
/// an error; it must not execute the requested queue mutation in that cut.
pub(super) fn decode_for_recovery(
    raw: Option<&str>,
    authority: Option<&arkret_sdk::AccountId>,
) -> garth::Result<(DurableOutboundState, bool)> {
    let Some(raw) = raw else {
        return Ok((DurableOutboundState::default(), false));
    };
    let mut state: DurableOutboundState = serde_json::from_str(raw).map_err(|error| {
        garth::Error::Storage(format!("decode authenticated outbound vault: {error}"))
    })?;
    check_owner(&state, authority)?;
    let mut quarantined = false;
    for record in &mut state.creator_bootstrap_records {
        if let Some(request) = record.request() {
            let matches = state
                .items
                .iter()
                .any(|item| item.event_id() == record.queue_id() && item.request() == request);
            if !matches || record.validate().is_err() {
                record.quarantine("inconsistent frozen creator unit".into())?;
                quarantined = true;
            }
        }
    }
    state.validate()?;
    Ok((state, quarantined))
}
