use super::*;

pub(super) async fn process_to_device_delivery(
    api: &TransportClient,
    response: Option<&AccountFrameStep>,
    projector: &InksonAccountProjector,
) -> anyhow::Result<()> {
    let mut first = true;
    loop {
        let result =
            process_recipient_window(api, if first { response } else { None }, projector).await;
        let expired = result
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<arkret_sdk::http_client::Error>())
            .and_then(|error| error.reason_code())
            == Some(arkret_wire::ReasonCode::InvalidAckToken);
        if !first || !expired {
            return result;
        }
        // Discard both the token and its page indices. Re-read once and
        // compare each original with durable custody under the active session.
        first = false;
    }
}

async fn process_recipient_window(
    api: &TransportClient,
    response: Option<&AccountFrameStep>,
    projector: &InksonAccountProjector,
) -> anyhow::Result<()> {
    let ctx = &projector.ctx;
    let key_clients = crate::transport::EndpointClients::from_http(api.sdk_http_client()?);
    let keys = key_clients.keys();
    let check_session = || -> anyhow::Result<()> {
        anyhow::ensure!(
            projector.fence(),
            "device pull outlived the active Account session"
        );
        Ok(())
    };
    let mut window = garth::device_delivery::DurableWindow::default();
    if let Some(response) = response {
        let Some(frame) = response.frame.to_device.as_ref() else {
            return Ok(());
        };
        // A lost frame cannot seed an ACK. Start a fresh list at the queue head.
        if !frame.lost.unwrap_or(false) {
            check_session()?;
            window.record(None, frame)?;
            let (_, selected) = crate::mls::welcome_delivery::journal_recipient_batch(
                &ctx.state_store,
                &frame.deliveries,
            )
            .await?;
            if !selected.is_empty() {
                check_session()?;
                keys.ack_device_messages(&frame.acknowledgement(selected)?)
                    .await?;
            }
        }
    }
    garth::device_delivery::drain_device_pages(
        window,
        async |after| {
            check_session()?;
            keys.receive_device_messages_page(after, Some(TO_DEVICE_PAGE_LIMIT))
                .await
        },
        async |deliveries| {
            check_session()?;
            let (_, selected) =
                crate::mls::welcome_delivery::journal_recipient_batch(&ctx.state_store, deliveries)
                    .await?;
            Ok(selected)
        },
        async |body| {
            check_session()?;
            keys.ack_device_messages(body).await?;
            Ok(())
        },
    )
    .await
}

/// Fold the realm's discussion timeline into the shared `raw_operations` log so
/// the Discussion tab projects local-first — no per-open realm backfill /
/// redecrypt — mirroring [`ingest_kanban_events`].
/// Returns the number of newly inserted / changed records. Stores only
/// ciphertext envelopes / tombstones (never decrypted plaintext); dedup is by
/// the message event id via `upsert_raw_operation`.
pub(super) fn ingest_message_events_from_projection(
    store: &mut LocalStateStore,
    realm_id: &str,
    body: &Value,
) -> usize {
    ingest_message_projection_events(store, realm_id, &sync_realm_timeline_events(body))
}

pub(crate) fn ingest_moderation_events(
    store: &mut LocalStateStore,
    events: &[garth::ClientEvent],
) -> usize {
    let records =
        crate::state::projection::moderation_ops::moderation_operations_from_client_events(events);
    let mut changed = 0;
    for record in records {
        if store.upsert_raw_operation(record.operation_id, record.realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

/// Fold a batch of discussion message events into `raw_operations`. Shared by
/// the account-aggregate sync path (above) and the per-realm `events/subscribe`
/// engine ([`crate::realm_events_engine`]). A cross-member message omitted from
/// the account aggregate still lands locally through the Realm's durable event
/// stream; both paths dedupe by message Event id.
pub(crate) fn ingest_message_projection_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[Value],
) -> usize {
    if events.is_empty() {
        return 0;
    }
    let records =
        crate::state::projection::message_ops::message_operations_from_events(realm_id, events);
    let mut changed = 0;
    for record in records {
        if store.upsert_raw_operation(record.operation_id, record.realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

pub(crate) fn ingest_message_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[garth::ClientEvent],
) -> usize {
    let records = crate::state::projection::message_ops::message_operations_from_client_events(
        realm_id, events,
    );
    let mut changed = 0;
    for record in records {
        if store.upsert_raw_operation(record.operation_id, record.realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

pub(crate) fn ingest_kanban_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[garth::ClientEvent],
) -> usize {
    let records =
        crate::state::projection::kanban_ops::kanban_operations_from_client_events(events);
    let mut changed = 0;
    for record in records {
        let operation_id = record.operation_id;
        let record_realm_id = record.realm_id.or_else(|| Some(realm_id.to_owned()));
        if store.upsert_raw_operation(operation_id, record_realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

pub(super) fn membership_operation_from_event(
    event: &arkret_sdk::Event,
) -> Option<RawOperationRecord> {
    let local_event = LocalMembershipEvent::from_sdk_event(event)?;
    let operation_id = event.event_id.as_str().to_owned();
    let metadata = LocalMembershipMetadata {
        operation_id: operation_id.clone(),
        event_id: operation_id.clone(),
        // Keep the complete Account/Service actor. Reducing it to a principal
        // string loses the Station and cannot match the accepted invite route.
        actor_id: event.actor_id.clone(),
        signing_device_id: accepted_human_event_signing_device(event),
        created_at: arkret_sdk::canonical::format_timestamp_canonical(event.created_at),
    };
    let payload = local_event.record_value(&metadata)?;

    Some(RawOperationRecord {
        operation_id,
        realm_id: Some(event.realm_id()?.to_string()),
        received_at: event.created_at,
        payload,
    })
}

pub(super) fn membership_operation_from_client_event(
    client_event: &garth::ClientEvent,
) -> Option<RawOperationRecord> {
    let event = client_event.reducer_input()?;
    membership_operation_from_event(event)
}

pub(crate) fn ingest_membership_events(
    store: &mut LocalStateStore,
    realm_id: &str,
    events: &[garth::ClientEvent],
) -> usize {
    let mut changed = 0;
    for record in events
        .iter()
        .filter_map(membership_operation_from_client_event)
    {
        let operation_id = record.operation_id;
        let record_realm_id = record.realm_id.or_else(|| Some(realm_id.to_owned()));
        if store.upsert_raw_operation(operation_id, record_realm_id, record.payload) {
            changed += 1;
        }
    }
    changed
}

pub(super) fn ingest_member_identity_events_from_projection(
    store: &mut LocalStateStore,
    realm_id: &str,
    body: &Value,
) {
    for source in [body.get("member_roster_entries")].into_iter().flatten() {
        let Some(items) = source.as_array() else {
            continue;
        };
        for entry in items {
            let Some(map) = entry.as_object() else {
                continue;
            };
            let Some(actor_id) = map.get("actor_id").and_then(|value| {
                serde_json::from_value::<arkret_sdk::ActorId>(value.clone()).ok()
            }) else {
                continue;
            };
            // Inline events have priority — they're complete envelopes.
            if let Some(events) = map.get("identity_events").and_then(Value::as_array) {
                store.ingest_member_identity_events(realm_id, &actor_id, events);
            }
        }
    }
}

/// Device authority invalidation preserves each account's Station binding.
pub(super) fn invalidate_projected_device_directories(
    response: &AccountFrameStep,
    ctx: &SyncEngineContext,
) {
    let accounts = changed_device_accounts(&response.device_lists());
    if accounts.is_empty() {
        return;
    }
    for account in accounts {
        crate::identity::device_directory::invalidate_actor(&account.to_string());
    }
    // Publish after the durable frame and cache invalidation. New endpoints
    // need admission even when they do not change Realm membership.
    ctx.projection_sink
        .projection(ClientProjectionEvent::DeviceDirectoryChanged);
}

pub(super) fn changed_device_accounts(
    changes: &AccountSubscribeDeviceListChanges,
) -> BTreeSet<arkret_sdk::AccountId> {
    changes
        .changed_ids
        .iter()
        .chain(&changes.left_ids)
        .filter_map(|actor| actor.as_account_id().cloned())
        .collect()
}

pub(super) fn device_summary_revokes_local_device(
    viewer: &arkret_sdk::AccountView,
    account_id: &arkret_sdk::AccountId,
    device_id: &str,
) -> bool {
    if viewer.principal_id != account_id.principal_id {
        return false;
    }
    let mut matches = viewer
        .devices
        .iter()
        .filter(|device| device.device_id.as_str() == device_id);
    let Some(device) = matches.next() else {
        return false;
    };
    let exact_committed_revocation = device.revocation_states.as_ref().is_some_and(|states| {
        states.iter().any(|state| {
            let arkret_wire::AccountDeviceRevocationGateRecord::Revoked(revoked) = state;
            revoked.account_id == *account_id
                && revoked.device_id == device.device_id
                && device.authorized_event_ref.as_ref()
                    == Some(&revoked.target_device_authorize_event_id)
        })
    });
    matches.next().is_none()
        && device.validate().is_ok()
        && device.status == arkret_sdk::DeviceSummaryStatus::Revoked
        && exact_committed_revocation
}

pub(super) fn apply_notification_projection(
    store: &mut LocalStateStore,
    response: &AccountFrameStep,
    account_actor: &arkret_sdk::ActorId,
) -> anyhow::Result<()> {
    let joined = crate::state::projection::notifications::JoinedRealmIds::from_realm_entries(
        &response.step.realm_entries,
        account_actor,
    );
    store.apply_notification_frame(&response.frame, account_actor, &joined)
}

pub(super) fn apply_account_data(
    store: &mut LocalStateStore,
    response: &AccountFrameStep,
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<Option<String>> {
    apply_account_data_entries(store, response.account_data(), authority)
}
