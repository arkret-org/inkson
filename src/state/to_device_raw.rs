use arkret_wire::event_kind_str;

use super::*;

#[derive(Debug, thiserror::Error)]
pub enum RecipientJournalError {
    #[error("invalid recipient delivery: {0}")]
    Invalid(String),
    #[error("recipient delivery content changed for {0}")]
    Conflict(String),
    #[error("recipient {0} is full; consume pending deliveries before retrying")]
    Full(&'static str),
    #[error("recipient journal persistence failed: {0}")]
    Storage(String),
}

fn commit_stream_cursor_key(scope: &garth::CursorScope) -> arkret_sdk::Result<String> {
    debug_assert!(matches!(scope, garth::CursorScope::CommitStream { .. }));
    serde_json::to_string(scope).map_err(Into::into)
}

impl LocalStateStore {
    fn set_client_cursor_cached(
        &mut self,
        scope: &garth::CursorScope,
        cursor: Option<String>,
    ) -> arkret_sdk::Result<()> {
        match scope {
            garth::CursorScope::AgentDeliveries { .. } => {
                return Err(arkret_sdk::Error::Protocol(
                    "human local store cannot carry an Agent runtime delivery cursor".to_owned(),
                ));
            }
            garth::CursorScope::Account { .. } => self.cached.sync_cursor = cursor,
            garth::CursorScope::CommitStream { .. } => match cursor {
                Some(cursor) => {
                    let key = commit_stream_cursor_key(scope)?;
                    self.cached.commit_stream_cursors.insert(key, cursor);
                }
                None => {
                    let key = commit_stream_cursor_key(scope)?;
                    self.cached.commit_stream_cursors.remove(&key);
                }
            },
            garth::CursorScope::DeviceMessages {
                service_id,
                actor_id,
                device_id,
            } => {
                let key = crate::client_core::device_message_cursor_key(
                    service_id.as_ref(),
                    actor_id,
                    device_id,
                )?;
                match cursor {
                    Some(cursor) => {
                        self.cached.device_message_cursors.insert(key, cursor);
                    }
                    None => {
                        self.cached.device_message_cursors.remove(&key);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn commit_client_delivery(
        &mut self,
        scope: garth::CursorScope,
        cursor: Option<String>,
        events: Vec<garth::ClientEvent>,
    ) -> arkret_sdk::Result<Option<garth::DeliveryId>> {
        self.ensure_cached_loaded();
        if !events.is_empty()
            && self.cached.client_core_pending_deliveries.len() >= garth::MAX_PENDING_DELIVERIES
        {
            return Err(arkret_sdk::Error::Protocol(
                "durable inbox capacity reached; acknowledge pending deliveries before polling"
                    .to_owned(),
            ));
        }
        if !events.is_empty() && self.cached.client_core_next_delivery_id >= u64::MAX - 1 {
            return Err(arkret_sdk::Error::Protocol(
                "delivery id overflow".to_owned(),
            ));
        }
        let previous = self.cached.clone();
        self.set_client_cursor_cached(&scope, cursor.clone())?;
        let delivery_id = if events.is_empty() {
            None
        } else {
            let next_id = self
                .cached
                .client_core_next_delivery_id
                .checked_add(1)
                .ok_or_else(|| arkret_sdk::Error::Protocol("delivery id overflow".to_owned()))?;
            let id = garth::DeliveryId::from_stored_u64(next_id)
                .map_err(|error| arkret_sdk::Error::Protocol(error.to_string()))?;
            self.cached.client_core_next_delivery_id = next_id;
            self.cached.client_core_pending_deliveries.push_back(
                crate::state::types::StoredClientDelivery {
                    id: id.get(),
                    scope,
                    cursor,
                    events: serde_json::to_value(events)?,
                    attempts: 0,
                    next_attempt_at_ms: None,
                    error_class: None,
                    last_error: None,
                },
            );
            Some(id)
        };
        if let Err(error) = self.flush() {
            self.cached = previous;
            return Err(arkret_sdk::Error::Protocol(format!(
                "persist durable inbox commit: {error}"
            )));
        }
        Ok(delivery_id)
    }

    pub(crate) fn pending_client_deliveries(
        &self,
        limit: usize,
    ) -> arkret_sdk::Result<Vec<garth::PendingDelivery<Vec<garth::ClientEvent>>>> {
        self.load()
            .client_core_pending_deliveries
            .iter()
            .take(limit.clamp(1, garth::MAX_PENDING_READ))
            .map(|delivery| {
                Ok(garth::PendingDelivery {
                    id: garth::DeliveryId::from_stored_u64(delivery.id)
                        .map_err(|error| arkret_sdk::Error::Protocol(error.to_string()))?,
                    scope: delivery.scope.clone(),
                    cursor: delivery.cursor.clone(),
                    payload: serde_json::from_value(delivery.events.clone())?,
                    attempts: delivery.attempts,
                    next_attempt_at_ms: delivery.next_attempt_at_ms,
                    error_class: delivery.error_class,
                    last_error: delivery.last_error.clone(),
                })
            })
            .collect()
    }

    pub(crate) fn client_delivery_snapshot(
        &self,
        id: garth::DeliveryId,
    ) -> Option<crate::state::types::StoredClientDelivery> {
        self.load()
            .client_core_pending_deliveries
            .into_iter()
            .find(|delivery| delivery.id == id.get())
    }

    pub(crate) fn restore_client_delivery(
        &mut self,
        delivery: crate::state::types::StoredClientDelivery,
    ) -> arkret_sdk::Result<()> {
        self.ensure_cached_loaded();
        if let Some(current) = self
            .cached
            .client_core_pending_deliveries
            .iter_mut()
            .find(|current| current.id == delivery.id)
        {
            *current = delivery;
        } else {
            self.cached
                .client_core_pending_deliveries
                .push_back(delivery);
            self.cached
                .client_core_pending_deliveries
                .make_contiguous()
                .sort_by_key(|delivery| delivery.id);
        }
        self.flush().map_err(|error| {
            arkret_sdk::Error::Protocol(format!("restore durable inbox delivery: {error}"))
        })
    }

    pub(crate) fn rollback_client_delivery_commit(
        &mut self,
        scope: &garth::CursorScope,
        previous_cursor: Option<String>,
        delivery_id: Option<garth::DeliveryId>,
    ) -> arkret_sdk::Result<()> {
        self.ensure_cached_loaded();
        self.set_client_cursor_cached(scope, previous_cursor)?;
        if let Some(delivery_id) = delivery_id {
            self.cached
                .client_core_pending_deliveries
                .retain(|delivery| delivery.id != delivery_id.get());
        }
        self.flush().map_err(|error| {
            arkret_sdk::Error::Protocol(format!("rollback durable inbox commit: {error}"))
        })
    }

    pub(crate) fn ack_client_delivery(
        &mut self,
        id: garth::DeliveryId,
    ) -> arkret_sdk::Result<bool> {
        self.ensure_cached_loaded();
        let previous = self.cached.clone();
        let before = self.cached.client_core_pending_deliveries.len();
        self.cached
            .client_core_pending_deliveries
            .retain(|delivery| delivery.id != id.get());
        if self.cached.client_core_pending_deliveries.len() == before {
            return Ok(false);
        }
        if let Err(error) = self.flush() {
            self.cached = previous;
            return Err(arkret_sdk::Error::Protocol(format!(
                "persist durable inbox acknowledgement: {error}"
            )));
        }
        Ok(true)
    }

    pub(crate) fn retry_client_delivery(
        &mut self,
        id: garth::DeliveryId,
        next_attempt_at_ms: Option<i64>,
        error_class: garth::DeliveryErrorClass,
        mut error: String,
    ) -> arkret_sdk::Result<bool> {
        self.ensure_cached_loaded();
        let previous = self.cached.clone();
        let Some(delivery) = self
            .cached
            .client_core_pending_deliveries
            .iter_mut()
            .find(|delivery| delivery.id == id.get())
        else {
            return Ok(false);
        };
        delivery.attempts = delivery
            .attempts
            .checked_add(1)
            .ok_or_else(|| arkret_sdk::Error::Protocol("delivery attempts overflow".to_owned()))?;
        delivery.next_attempt_at_ms = next_attempt_at_ms;
        delivery.error_class = Some(error_class);
        if error.len() > garth::MAX_DELIVERY_ERROR_BYTES {
            let mut end = garth::MAX_DELIVERY_ERROR_BYTES;
            while !error.is_char_boundary(end) {
                end -= 1;
            }
            error.truncate(end);
        }
        delivery.last_error = Some(error);
        if let Err(error) = self.flush() {
            self.cached = previous;
            return Err(arkret_sdk::Error::Protocol(format!(
                "persist durable inbox retry: {error}"
            )));
        }
        Ok(true)
    }

    pub fn load_client_cursor(
        &self,
        scope: &garth::CursorScope,
    ) -> arkret_sdk::Result<Option<garth::OpaqueCursor>> {
        Ok(match scope {
            garth::CursorScope::AgentDeliveries { .. } => {
                return Err(arkret_sdk::Error::Protocol(
                    "human local store cannot carry an Agent runtime delivery cursor".to_owned(),
                ));
            }
            garth::CursorScope::Account { .. } => self
                .sync_cursor()
                .filter(|cursor| !cursor.trim().is_empty()),
            garth::CursorScope::CommitStream { .. } => self
                .load()
                .commit_stream_cursors
                .get(&commit_stream_cursor_key(scope)?)
                .cloned(),
            garth::CursorScope::DeviceMessages {
                service_id,
                actor_id,
                device_id,
            } => self.device_message_cursor(&crate::client_core::device_message_cursor_key(
                service_id.as_ref(),
                actor_id,
                device_id,
            )?),
        })
    }

    pub fn save_client_cursor(
        &mut self,
        scope: &garth::CursorScope,
        cursor: garth::OpaqueCursor,
    ) -> arkret_sdk::Result<()> {
        match scope {
            garth::CursorScope::AgentDeliveries { .. } => {
                return Err(arkret_sdk::Error::Protocol(
                    "human local store cannot carry an Agent runtime delivery cursor".to_owned(),
                ));
            }
            garth::CursorScope::Account { .. } => self.save_sync_cursor(cursor),
            garth::CursorScope::CommitStream { .. } => {
                self.ensure_cached_loaded();
                self.cached
                    .commit_stream_cursors
                    .insert(commit_stream_cursor_key(scope)?, cursor);
                self.flush().map_err(|error| {
                    arkret_sdk::Error::Protocol(format!("persist commit-stream cursor: {error}"))
                })?;
            }
            garth::CursorScope::DeviceMessages {
                service_id,
                actor_id,
                device_id,
            } => self.save_device_message_cursor(
                crate::client_core::device_message_cursor_key(
                    service_id.as_ref(),
                    actor_id,
                    device_id,
                )?,
                Some(cursor),
            ),
        }
        Ok(())
    }

    pub fn clear_client_cursor(&mut self, scope: &garth::CursorScope) -> arkret_sdk::Result<()> {
        match scope {
            garth::CursorScope::AgentDeliveries { .. } => {
                return Err(arkret_sdk::Error::Protocol(
                    "human local store cannot carry an Agent runtime delivery cursor".to_owned(),
                ));
            }
            garth::CursorScope::Account { .. } => self.clear_sync_cursor(),
            garth::CursorScope::CommitStream { .. } => {
                self.ensure_cached_loaded();
                self.cached
                    .commit_stream_cursors
                    .remove(&commit_stream_cursor_key(scope)?);
                self.flush().map_err(|error| {
                    arkret_sdk::Error::Protocol(format!("clear commit-stream cursor: {error}"))
                })?;
            }
            garth::CursorScope::DeviceMessages {
                service_id,
                actor_id,
                device_id,
            } => self.save_device_message_cursor(
                crate::client_core::device_message_cursor_key(
                    service_id.as_ref(),
                    actor_id,
                    device_id,
                )?,
                None,
            ),
        }
        Ok(())
    }

    pub fn sync_cursor(&self) -> Option<String> {
        self.load().sync_cursor
    }

    pub fn save_sync_cursor(&mut self, cursor: impl Into<String>) {
        self.ensure_cached_loaded();
        let cursor = cursor.into();
        if self.cached.sync_cursor.as_deref() == Some(cursor.as_str()) {
            return;
        }
        self.cached.sync_cursor = Some(cursor);
        let _ = self.flush();
    }

    pub fn clear_sync_cursor(&mut self) {
        self.ensure_cached_loaded();
        if self.cached.sync_cursor.is_none() {
            return;
        }
        self.cached.sync_cursor = None;
        let _ = self.flush();
    }

    pub(crate) fn load_account_checkpoint(
        &self,
        scope: &garth::CursorScope,
    ) -> arkret_sdk::Result<Option<garth::AccountCursorCheckpoint>> {
        if !matches!(scope, garth::CursorScope::Account { .. }) {
            return Err(arkret_sdk::Error::Protocol(
                "account checkpoint requires an account cursor scope".to_owned(),
            ));
        }
        Ok(self
            .sync_cursor()
            .map(|cursor| garth::AccountCursorCheckpoint {
                cursor,
                station_cas: self.load().station_cas_projection,
            }))
    }

    pub(crate) fn save_account_checkpoint(
        &mut self,
        scope: &garth::CursorScope,
        checkpoint: garth::AccountCursorCheckpoint,
    ) -> arkret_sdk::Result<()> {
        if !matches!(scope, garth::CursorScope::Account { .. }) {
            return Err(arkret_sdk::Error::Protocol(
                "account checkpoint requires an account cursor scope".to_owned(),
            ));
        }
        self.ensure_cached_loaded();
        let previous_cursor = self.cached.sync_cursor.clone();
        let previous_station_cas = self.cached.station_cas_projection.clone();
        self.cached.sync_cursor = Some(checkpoint.cursor);
        self.cached.station_cas_projection = checkpoint.station_cas;
        if let Err(error) = self.flush() {
            self.cached.sync_cursor = previous_cursor;
            self.cached.station_cas_projection = previous_station_cas;
            return Err(arkret_sdk::Error::Protocol(format!(
                "persist account cursor checkpoint: {error}"
            )));
        }
        Ok(())
    }

    pub(crate) fn restore_account_checkpoint(
        &mut self,
        scope: &garth::CursorScope,
        checkpoint: Option<garth::AccountCursorCheckpoint>,
    ) -> arkret_sdk::Result<()> {
        if !matches!(scope, garth::CursorScope::Account { .. }) {
            return Err(arkret_sdk::Error::Protocol(
                "account checkpoint requires an account cursor scope".to_owned(),
            ));
        }
        self.ensure_cached_loaded();
        match checkpoint {
            Some(checkpoint) => {
                self.cached.sync_cursor = Some(checkpoint.cursor);
                self.cached.station_cas_projection = checkpoint.station_cas;
            }
            None => {
                self.cached.sync_cursor = None;
                self.cached.station_cas_projection = garth::StationCasProjection::default();
            }
        }
        self.flush().map_err(|error| {
            arkret_sdk::Error::Protocol(format!("restore account cursor checkpoint: {error}"))
        })
    }

    pub fn client_core_event_seen(&self, event_id: &str) -> bool {
        garth::BoundedSeenWindow::from_entries(
            self.load().client_core_seen_event_ids.into_inner(),
            garth::DEFAULT_SEEN_EVENTS_CAPACITY,
        )
        .contains(event_id)
    }

    pub fn remember_client_core_event(&mut self, event_id: impl Into<String>) {
        self.ensure_cached_loaded();
        let event_id = event_id.into();
        let mut window = garth::BoundedSeenWindow::from_entries(
            std::mem::take(&mut self.cached.client_core_seen_event_ids),
            garth::DEFAULT_SEEN_EVENTS_CAPACITY,
        );
        let inserted = window.remember(event_id);
        *self.cached.client_core_seen_event_ids = window.into_entries();
        if !inserted {
            return;
        }
        let _ = self.flush();
    }

    pub fn device_message_cursor(&self, key: &str) -> Option<String> {
        self.load().device_message_cursors.get(key).cloned()
    }

    pub fn save_device_message_cursor(&mut self, key: String, cursor: Option<String>) {
        self.ensure_cached_loaded();
        match cursor {
            Some(cursor) => {
                self.cached.device_message_cursors.insert(key, cursor);
            }
            None => {
                self.cached.device_message_cursors.remove(&key);
            }
        }
        let _ = self.flush();
    }

    /// Replace the local presence projection with decrypted Signal bodies.
    ///
    /// v1 removed the plaintext presence bucket from account sync; presence now
    /// arrives as `ak.presence` AEAD plaintext inside a `SignalEnvelope`, so
    /// this takes already-decrypted bodies rather than wire envelopes.
    pub fn save_presence_projection(&mut self, bodies: &[serde_json::Value]) {
        let events = bodies.to_vec();
        self.ensure_cached_loaded();
        if *self.cached.presence_projection == events {
            return;
        }
        *self.cached.presence_projection = events;
        let _ = self.flush();
    }

    /// Resolve each item against its immutable identity. An isolated stream
    /// retains its originals, but does not authorize pruning those positions.
    pub(crate) fn ingest_recipient_page(
        &mut self,
        deliveries: &[arkret_models_kernel::device_messages::RecipientDelivery],
    ) -> Result<(usize, Vec<u8>), RecipientJournalError> {
        use arkret_models_kernel::device_messages::RecipientDelivery;
        if deliveries.len() > 100 {
            return Err(RecipientJournalError::Invalid(
                "oversized recipient page".into(),
            ));
        }
        let mut inserted = 0;
        let mut selected = Vec::new();
        for (index, item) in deliveries.iter().enumerate() {
            match self.ingest_recipient_deliveries(std::slice::from_ref(item)) {
                Ok(count) => inserted += count,
                Err(err @ RecipientJournalError::Storage(_)) => return Err(err),
                Err(_) => {
                    tracing::warn!(index, "recipient delivery withheld from acknowledgement");
                    continue;
                }
            }
            let key = match item {
                RecipientDelivery::MlsWelcome { mls_welcome } => mls_welcome.welcome_id.to_string(),
                RecipientDelivery::DeviceMessage { device_message } => {
                    to_device_envelope_dedup_key(device_message)
                }
            };
            if !self
                .cached
                .degraded_streams
                .values()
                .any(|row| row.pending_deliveries.contains_key(&key))
            {
                selected.push(index as u8);
            }
        }
        Ok((inserted, selected))
    }

    /// Validate a whole page before installing any receipt or product effect.
    /// A replay must still cross the durable barrier before its ACK.
    pub fn ingest_recipient_deliveries(
        &mut self,
        deliveries: &[arkret_models_kernel::device_messages::RecipientDelivery],
    ) -> Result<usize, RecipientJournalError> {
        use RecipientJournalError::{Conflict, Full, Invalid, Storage};
        use arkret_models_kernel::device_messages::RecipientDelivery;
        if deliveries.is_empty() {
            return Ok(0);
        }
        self.ensure_cached_loaded();
        let now = arkret_canonical::Timestamp::now();
        let mut receipts = self.cached.to_device_receipts.clone();
        receipts.retain(|_, receipt| receipt.expires_at > now);
        let mut known_welcomes = BTreeMap::new();
        for row in &self.cached.to_device_inbox {
            if let Some(welcome) = crate::mls::welcome_delivery::welcome_from_inbox_row(row) {
                known_welcomes.insert(
                    welcome.welcome_id.to_string(),
                    serde_json::to_value(welcome).map_err(|e| Invalid(e.to_string()))?,
                );
            } else if let Ok(key) = to_device_message_dedup_key(row)
                && !receipts.contains_key(&key)
                && let Some(expires_at) = to_device_message_expiry(row)
            {
                receipts.insert(
                    key,
                    DeviceMessageReceipt {
                        canonical_digest: arkret_sdk::canonical::canonical_sha256(row)
                            .map_err(|e| Invalid(e.to_string()))?,
                        expires_at,
                    },
                );
            }
        }
        let mut messages = Vec::new();
        let mut welcomes = Vec::new();
        let mut quarantine = self.cached.degraded_streams.clone();
        let mut deferred = false;
        for delivery in deliveries {
            let blocked = quarantine.iter().find(|(_, row)| {
                let stream = &row.pending_target_head.stream_ref;
                match delivery {
                    RecipientDelivery::MlsWelcome { mls_welcome } =>
                        mls_welcome.effective_scope == stream.scope_ref(),
                    RecipientDelivery::DeviceMessage { device_message } => {
                        let content = &device_message.content;
                        let mut explicit = ["scope_ref", "effective_scope", "scope"].into_iter()
                            .filter_map(|field| content.get(field));
                        if let Some(scope) = explicit.next() {
                            let expected = serde_json::to_value(stream.scope_ref()).ok();
                            std::iter::once(scope).chain(explicit).any(|value| Some(value) == expected.as_ref())
                        } else {
                            matches!(stream, arkret_sdk::StreamRef::Realm { realm_id }
                                if content.get("realm_id").and_then(serde_json::Value::as_str) == Some(realm_id.as_str()))
                        }
                    }
                }
            }).map(|(key, _)| key.clone());
            if let Some(key) = blocked {
                let id = match delivery {
                    RecipientDelivery::MlsWelcome { mls_welcome } => {
                        mls_welcome.welcome_id.to_string()
                    }
                    RecipientDelivery::DeviceMessage { device_message } => {
                        to_device_envelope_dedup_key(device_message)
                    }
                };
                let raw = serde_json::to_value(delivery).map_err(|e| Invalid(e.to_string()))?;
                let row = quarantine
                    .get_mut(&key)
                    .ok_or_else(|| Invalid("missing isolation scope".into()))?;
                if let Some(prior) = row.pending_deliveries.get(&id) {
                    if prior != &raw {
                        return Err(Conflict(id));
                    }
                } else if row.pending_deliveries.len() < TO_DEVICE_INBOX_MAX {
                    row.pending_deliveries.insert(id, raw);
                    deferred = true;
                } else {
                    return Err(Full("isolated endpoint queue"));
                }
                continue;
            }
            match delivery {
                RecipientDelivery::DeviceMessage { device_message } => {
                    let key = to_device_envelope_dedup_key(device_message);
                    let value =
                        serde_json::to_value(device_message).map_err(|e| Invalid(e.to_string()))?;
                    let expires_at = to_device_message_expiry(&value)
                        .ok_or_else(|| Invalid("invalid device message expiry".into()))?;
                    let canonical_digest = arkret_sdk::canonical::canonical_sha256(&value)
                        .map_err(|e| Invalid(e.to_string()))?;
                    if let Some(existing) = receipts.get(&key) {
                        if existing.canonical_digest != canonical_digest {
                            return Err(Conflict(key));
                        }
                        continue;
                    }
                    if receipts.len() >= TO_DEVICE_RECEIPTS_MAX {
                        return Err(Full("receipt index"));
                    }
                    receipts.insert(
                        key,
                        DeviceMessageReceipt {
                            canonical_digest,
                            expires_at,
                        },
                    );
                    messages.push(value);
                }
                RecipientDelivery::MlsWelcome { mls_welcome } => {
                    mls_welcome
                        .validate_shape()
                        .map_err(|e| Invalid(e.to_string()))?;
                    let value =
                        serde_json::to_value(mls_welcome).map_err(|e| Invalid(e.to_string()))?;
                    let key = mls_welcome.welcome_id.to_string();
                    if let Some(existing) = known_welcomes.get(&key) {
                        if existing != &value {
                            return Err(Conflict(key));
                        }
                        continue;
                    }
                    known_welcomes.insert(key, value.clone());
                    let scope = serde_json::to_string(&mls_welcome.effective_scope)
                        .map_err(|e| Invalid(e.to_string()))?;
                    welcomes.push((scope, value));
                }
            }
        }
        let inserted = messages.len() + welcomes.len();
        let mut consumed = BTreeSet::new();
        if self.cached.to_device_inbox.len() + inserted > TO_DEVICE_INBOX_MAX {
            // The read marker was folded with its durable receipt. Free only
            // rows whose projection is present, never an unprocessed Welcome.
            for (index, row) in self.cached.to_device_inbox.iter().enumerate() {
                if row["kind"].as_str()
                    == Some(arkret_wire::ActorPrivateUpdateKind::READ_CURSOR_UPDATE)
                    && let Some(realm) = row["content"]["realm_id"].as_str()
                    && let Ok(scope) = serde_json::from_value::<ReadCursorScope>(
                        row["content"]["read_scope"].clone(),
                    )
                    && self
                        .cached
                        .read_cursors
                        .contains_key(&read_cursor_key(realm, &scope))
                    && let Ok(key) = to_device_message_dedup_key(row)
                    && self.cached.to_device_receipts.contains_key(&key)
                {
                    consumed.insert(index);
                }
            }
            if self.cached.to_device_inbox.len() - consumed.len() + inserted > TO_DEVICE_INBOX_MAX {
                return Err(Full("inbox"));
            }
        }
        if inserted > 0 || deferred {
            self.batch(|store| {
                store.cached.degraded_streams = quarantine;
                if !consumed.is_empty() {
                    let mut index = 0;
                    store.cached.to_device_inbox.retain(|_| {
                        let keep = !consumed.contains(&index);
                        index += 1;
                        keep
                    });
                    for (scope, mut positions) in store.cached.mls_welcome_inbox_index.clone() {
                        for position in positions.iter_mut() {
                            *position -= consumed.range(..*position).count();
                        }
                        store
                            .cached
                            .mls_welcome_inbox_index
                            .insert(scope, positions);
                    }
                }
                store.cached.to_device_receipts = receipts;
                for message in messages {
                    if !to_device_message_expired(&message, now) {
                        store.ingest_read_cursor_update_message(&message)?;
                        store.ingest_invite_delivery_update_message(&message);
                    } else if message["kind"].as_str()
                        == Some(arkret_wire::ActorPrivateUpdateKind::READ_CURSOR_UPDATE)
                    {
                        store.read_cursor_refresh_requested = true;
                    }
                    store.cached.to_device_inbox.push(message);
                }
                for (scope, value) in welcomes {
                    let position = store.cached.to_device_inbox.len();
                    store.cached.to_device_inbox.push(
                        serde_json::json!({"delivery_kind":"mls_welcome","mls_welcome":value}),
                    );
                    store
                        .cached
                        .mls_welcome_inbox_index
                        .entry(scope)
                        .or_default()
                        .push(position);
                }
                store.flush()
            })
            .map_err(|e| Storage(e.to_string()))?;
            if self.flush_suspended == 0
                && let Some(error) = self.persist_error()
            {
                return Err(Storage(error));
            }
        }
        Ok(inserted)
    }

    pub fn to_device_inbox(&self) -> Vec<Value> {
        self.load().to_device_inbox.into_inner()
    }

    pub(crate) fn welcome_inbox_for_scope(&self, scope: &arkret_sdk::ScopeRef) -> Vec<Value> {
        let Ok(key) = serde_json::to_string(scope) else {
            return Vec::new();
        };
        let now = arkret_canonical::Timestamp::now();
        self.cached
            .mls_welcome_inbox_index
            .get(&key)
            .into_iter()
            .flatten()
            .rev()
            .take(4)
            .filter_map(|position| self.cached.to_device_inbox.get(*position))
            .filter(|message| !to_device_message_expired(message, now))
            .cloned()
            .collect()
    }

    pub fn append_raw_operation(
        &mut self,
        operation_id: impl Into<String>,
        realm_id: Option<String>,
        payload: Value,
    ) {
        self.ensure_cached_loaded();
        let operation_id = operation_id.into();
        self.cached.raw_operations.push(RawOperationRecord {
            operation_id,
            realm_id,
            received_at: arkret_canonical::Timestamp::now(),
            payload,
        });
        // Roll the audit log so it can't grow without bound (and,
        // on wasm, eventually exhaust the localStorage quota and make all
        // persistence fail silently). Drop the oldest records past the cap.
        let len = self.cached.raw_operations.len();
        if len > RAW_OPERATIONS_MAX {
            self.cached
                .raw_operations
                .drain(0..len - RAW_OPERATIONS_MAX);
        }
        let _ = self.flush();
    }

    pub fn upsert_raw_operation(
        &mut self,
        operation_id: impl Into<String>,
        realm_id: Option<String>,
        payload: Value,
    ) -> bool {
        self.ensure_cached_loaded();
        let operation_id = operation_id.into();
        let incoming_event_id = raw_payload_string(&payload, "event_id");
        let incoming_payload_operation_id = raw_payload_string(&payload, "operation_id");
        let incoming_local_operation_alias =
            raw_payload_string(&payload, "local_operation_idempotency_alias");
        let incoming_message_id = raw_payload_string(&payload, "message_id")
            .filter(|_| raw_payload_is_message_create(&payload));
        let existing_index = self.cached.raw_operations.iter().position(|record| {
            record.operation_id == operation_id
                // An optimistic Event is keyed by its local operation alias.
                // Once accepted, `update_raw_operation_write_state` records the
                // final content-bound Event id in `payload.event_id`; realm
                // backfill is keyed by that final id. Join those two identities
                // here so the canonical row replaces the optimistic row instead
                // of surviving beside it as a second create.
                || raw_payload_string(&record.payload, "event_id")
                    .as_deref()
                    == Some(operation_id.as_str())
                || incoming_local_operation_alias
                    .as_deref()
                    .is_some_and(|alias| record.operation_id == alias)
                || incoming_event_id.as_deref().is_some_and(|event_id| {
                    record.operation_id == event_id
                        || raw_payload_string(&record.payload, "event_id").as_deref()
                            == Some(event_id)
                })
                || incoming_message_id.as_deref().is_some_and(|message_id| {
                    raw_payload_is_message_create(&record.payload)
                        && raw_payload_string(&record.payload, "message_id").as_deref()
                            == Some(message_id)
                })
                || incoming_payload_operation_id
                    .as_deref()
                    .is_some_and(|payload_operation_id| {
                        record.operation_id == payload_operation_id
                            || raw_payload_string(&record.payload, "operation_id").as_deref()
                                == Some(payload_operation_id)
                            || raw_payload_string(&record.payload, "event_id").as_deref()
                                == Some(payload_operation_id)
                    })
        });
        if let Some(index) = existing_index {
            let existing = &mut self.cached.raw_operations[index];
            let mut changed = false;
            if let Some(realm_id) = realm_id
                && existing.realm_id.as_deref() != Some(realm_id.as_str())
            {
                existing.realm_id = Some(realm_id);
                changed = true;
            }
            let merged_payload = merge_synced_raw_operation_payload(&existing.payload, payload);
            if existing.payload != merged_payload {
                existing.payload = merged_payload;
                changed = true;
            }
            if changed {
                existing.received_at = arkret_canonical::Timestamp::now();
                let _ = self.flush();
            }
            return changed;
        }
        self.cached.raw_operations.push(RawOperationRecord {
            operation_id,
            realm_id,
            received_at: arkret_canonical::Timestamp::now(),
            payload,
        });
        let len = self.cached.raw_operations.len();
        if len > RAW_OPERATIONS_MAX {
            self.cached
                .raw_operations
                .drain(0..len - RAW_OPERATIONS_MAX);
        }
        let _ = self.flush();
        true
    }

    /// Fill in an optimistic row's `body` once the write it stands for exists.
    ///
    /// An encrypted write cannot be built until the epoch's Event is authored,
    /// so its row is enqueued by holder-local operation id first and the body
    /// lands here.
    pub fn update_raw_operation_body(&mut self, operation_id: &str, body: Value) -> bool {
        self.ensure_cached_loaded();
        let Some(record) = self
            .cached
            .raw_operations
            .iter_mut()
            .find(|record| record.operation_id == operation_id)
        else {
            return false;
        };
        let Some(payload) = record.payload.as_object_mut() else {
            return false;
        };
        payload.insert("body".to_owned(), body);
        let _ = self.flush();
        true
    }

    pub(crate) fn raw_operation_records(&mut self) -> &[RawOperationRecord] {
        self.ensure_cached_loaded();
        &self.cached.raw_operations
    }

    /// Receipt watermark for a holder-local card display overlay. A submit
    /// receipt does not mean the product current view has reached this commit.
    pub(crate) fn record_card_display_commit(
        &mut self,
        operation_id: &str,
        commit: &arkret_wire::StreamCommit,
    ) {
        self.ensure_cached_loaded();
        let Some(record) = self.cached.raw_operations.iter_mut().find(|record| {
            record.operation_id == operation_id
                || record.operation_id == commit.event_ref.as_str()
                || raw_payload_string(&record.payload, "event_id").as_deref()
                    == Some(commit.event_ref.as_str())
        }) else {
            return;
        };
        let Some(payload) = record.payload.as_object_mut() else {
            return;
        };
        if raw_payload_is_signed_event(payload) {
            return;
        }
        if !set_kanban_display_commit(payload, commit) {
            return;
        }
        let _ = self.flush();
    }

    pub fn update_raw_operation_write_state(
        &mut self,
        operation_id: &str,
        write_state: &str,
        event_id: Option<String>,
        error: Option<String>,
    ) -> bool {
        self.ensure_cached_loaded();
        if let Some(record) = self
            .cached
            .raw_operations
            .iter_mut()
            .find(|record| record.operation_id == operation_id)
            && update_operation_write_state_payload(
                &mut record.payload,
                write_state,
                event_id.as_deref(),
                error.as_deref(),
            )
        {
            let _ = self.flush();
            return true;
        }

        // A fast submit response can arrive before the projector effect runs
        // to drain `pending_projection_commands`. Reconcile the
        // receipt into that queued record as well; otherwise the later
        // projection writes the stale `queued` payload and the card spins
        // forever even though the server already accepted it.
        self.pending_projection_commands.iter_mut().any(|command| {
            let super::LocalProjectionCommand::AppendRawOperation {
                operation_id: queued_operation_id,
                payload,
                ..
            } = command;
            queued_operation_id == operation_id
                && update_operation_write_state_payload(
                    payload,
                    write_state,
                    event_id.as_deref(),
                    error.as_deref(),
                )
        })
    }

    /// Retain the rejected submission for audit while linking its explicit
    /// user retry. This holder metadata never changes the signed Event.
    pub(crate) fn mark_message_retry_replacement(
        &mut self,
        realm_id: &str,
        previous_ref: &str,
        replacement_event_id: &str,
    ) {
        if arkret_sdk::EventId::new(replacement_event_id.to_owned()).is_err() {
            return;
        }
        self.ensure_cached_loaded();
        let mut changed = false;
        for record in &mut self.cached.raw_operations {
            let Some(event) = record
                .payload
                .get("event")
                .and_then(|value| serde_json::from_value::<arkret_sdk::Event>(value.clone()).ok())
            else {
                continue;
            };
            if event.kind != arkret_sdk::EventKind::MessageCreate
                || event.realm_id().is_none_or(|id| id.as_str() != realm_id)
                || record.payload.get("producer_proof").is_some()
                || record.payload.get("write_state").and_then(Value::as_str) != Some("rejected")
                || replacement_event_id == event.event_id.as_str()
                || !(record.operation_id == previous_ref
                    || event.event_id.as_str() == previous_ref
                    || arkret_sdk::MessageId::from_event_id(&event.event_id).as_str()
                        == previous_ref
                    || record
                        .payload
                        .get("retry_replacement_event_id")
                        .and_then(Value::as_str)
                        == Some(previous_ref))
            {
                continue;
            }
            if let Some(payload) = record.payload.as_object_mut() {
                payload.insert(
                    "retry_replacement_event_id".to_owned(),
                    Value::String(replacement_event_id.to_owned()),
                );
                changed = true;
            }
        }
        if changed {
            let _ = self.flush();
        }
    }
}

fn update_operation_write_state_payload(
    payload: &mut Value,
    write_state: &str,
    event_id: Option<&str>,
    error: Option<&str>,
) -> bool {
    let Some(payload) = payload.as_object_mut() else {
        return false;
    };
    // Holder-local write metadata never enters a signed Event row: any extra
    // member makes it fail closed Event verification.
    if raw_payload_is_signed_event(payload)
        || (event_id.is_none()
            && payload.get("event_id").is_some_and(Value::is_string)
            && matches!(write_state, "failed" | "dropped" | "cancelled" | "rejected"))
    {
        return false;
    }
    payload.insert(
        "write_state".to_owned(),
        Value::String(write_state.to_owned()),
    );
    match event_id {
        Some(event_id) => {
            payload.insert("event_id".to_owned(), Value::String(event_id.to_owned()));
        }
        None => {
            payload.remove("event_id");
        }
    }
    match error {
        Some(error) => {
            payload.insert("error".to_owned(), Value::String(error.to_owned()));
        }
        None => {
            payload.remove("error");
        }
    }
    true
}

/// A row whose top level is the producer-signed Event itself, as a verified
/// scan or Realm stream stores it.
fn raw_payload_is_signed_event(payload: &serde_json::Map<String, Value>) -> bool {
    payload.get("producer_proof").is_some_and(Value::is_object)
}

fn raw_payload_string(payload: &Value, key: &str) -> Option<String> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn raw_payload_is_message_create(payload: &Value) -> bool {
    raw_operation_kind(payload) == Some(event_kind_str::MESSAGE_CREATE)
        && raw_payload_string(payload, "message_id")
            .as_deref()
            .is_some_and(|message_id| message_id.starts_with("ak:message:"))
}

fn merge_synced_raw_operation_payload(existing: &Value, mut incoming: Value) -> Value {
    let incoming_redacted = raw_payload_is_redaction_tombstone(&incoming);
    if raw_payload_is_redaction_tombstone(existing) && !incoming_redacted {
        return existing.clone();
    }
    let Some(incoming_object) = incoming.as_object_mut() else {
        return incoming;
    };
    let Some(existing_object) = existing.as_object() else {
        return incoming;
    };
    // Canonical Kanban create backfill can arrive before the first placement
    // Move. Keep the holder-local display intent on the local operation row
    // throughout that gap, without adding members to a producer-signed Event
    // or restoring private content after redaction.
    if !raw_payload_is_signed_event(incoming_object)
        && !incoming_redacted
        && incoming_object.get("effect").is_none_or(Value::is_null)
        && let Some(effect) = existing_object.get("effect")
        && existing_object.get("kind").and_then(Value::as_str)
            == Some(event_kind_str::STRAND_CREATE)
    {
        incoming_object.insert("effect".to_owned(), effect.clone());
    }
    for key in [
        // Accepted optimistic rows keep their holder-local record key.  The
        // receipt's content-bound identity remains authoritative after a later
        // canonical Event backfill replaces the payload shape.
        "event_id",
        "local_operation_idempotency_alias",
        "synthesis_entry_id",
        "synthesis_revision_body",
        "encrypted_payload_local",
        // The accepted invite authoring path pins this from its typed delivery
        // target. Realm Event projections intentionally do not repeat the
        // private service route, so preserve it for deferred MLS claim retry.
        "recipient_id",
        // The producer's draft-time object handle. Losing it would strand every
        // reference other rows recorded against the temporary id (see below).
        "local_temporary_target_ref",
    ] {
        if incoming_object.get(key).is_none_or(|value| value.is_null())
            && let Some(value) = existing_object.get(key).filter(|value| !value.is_null())
        {
            incoming_object.insert(key.to_owned(), value.clone());
        }
    }
    if !incoming_redacted
        && !raw_payload_is_signed_event(incoming_object)
        && !incoming_object.contains_key("card_display_commit")
        && let Some(marker) = existing_object.get("card_display_commit")
    {
        incoming_object.insert("card_display_commit".to_owned(), marker.clone());
    }
    // A verified backfill stores the signed envelope, the only input for
    // authenticated decryption. A holder-local receipt of the same Event that
    // lands afterwards does not carry it and must not erase it. An incoming
    // row that is itself the signed Event already is that envelope; grafting
    // a second copy onto it would make it no longer a closed Event.
    if !raw_payload_is_signed_event(incoming_object)
        && incoming_object.get("event").is_none_or(Value::is_null)
        && let Some(event) = existing_object.get("event").filter(|event| {
            event
                .get("event_id")
                .is_some_and(|id| Some(id) == incoming_object.get("event_id"))
        })
    {
        incoming_object.insert("event".to_owned(), event.clone());
    }
    // Only the verified-page funnel supplies this coordinate. Exact original
    // replay must retain it, while a different envelope or tombstone cannot
    // inherit the old Event's schedule provenance.
    if !incoming_redacted
        && !raw_payload_is_signed_event(incoming_object)
        && incoming_object.get("accepted_commit").is_none()
        && incoming_object.get("event").is_some()
        && incoming_object.get("event") == existing_object.get("event")
        && let Some(commit) = existing_object.get("accepted_commit")
        && commit.get("event_id")
            == incoming_object
                .get("event")
                .and_then(|event| event.get("event_id"))
    {
        incoming_object.insert("accepted_commit".to_owned(), commit.clone());
    }
    // An event-derived create's optimistic row is keyed by the DRAFT object id
    // (`local_target_ref` = retype(draft event_id)); the canonical row that
    // replaces it re-derives `local_target_ref` from the ACCEPTED event id.
    // The draft handle is what the pending-create derivation and any child
    // optimistically created while the accept receipt was in flight still point
    // at, so keep it on the merged row as `local_temporary_target_ref` — the
    // alias source `event_derived_target_aliases` resolves those references
    // with.
    if incoming_object
        .get("local_temporary_target_ref")
        .is_none_or(Value::is_null)
        && let (Some(existing_ref), Some(incoming_ref)) = (
            existing_object
                .get("local_target_ref")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty()),
            incoming_object
                .get("local_target_ref")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty()),
        )
        && existing_ref != incoming_ref
    {
        let existing_ref = existing_ref.to_owned();
        incoming_object.insert(
            "local_temporary_target_ref".to_owned(),
            Value::String(existing_ref),
        );
    }
    incoming
}

/// Store the same compact watermark whether the queue or verified backfill wins.
pub(super) fn set_kanban_display_commit(
    payload: &mut serde_json::Map<String, Value>,
    commit: &arkret_wire::StreamCommit,
) -> bool {
    let marker = serde_json::json!({
        "stream_ref": commit.stream_ref,
        "revision": {
            "commit_id": commit.commit_id,
            "stream_position": commit.stream_position,
        },
    });
    if payload.get("card_display_commit") == Some(&marker) {
        return false;
    }
    payload.insert("card_display_commit".to_owned(), marker);
    true
}

fn raw_payload_is_redaction_tombstone(payload: &Value) -> bool {
    payload.get("redacted").and_then(Value::as_bool) == Some(true)
        || payload.get("state").and_then(Value::as_str) == Some("redacted")
        || payload
            .get("payload")
            .is_some_and(raw_payload_is_redaction_tombstone)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod durable_inbox_tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use arkret_models_collaboration::sync_frames::account_subscribe::{
        NotificationDelta, NotificationDeltaAction,
    };
    use serde_json::json;

    use super::LocalStateStore;

    #[test]
    fn card_receipt_watermark_survives_backfill_only_as_local_metadata() {
        let existing = json!({"kind":"ak.strand.update", "card_display_commit": {"revision": 2}});
        let incoming = json!({"kind":"ak.strand.update", "write_state":"synced"});
        let merged = super::merge_synced_raw_operation_payload(&existing, incoming);
        assert_eq!(
            merged["card_display_commit"],
            existing["card_display_commit"]
        );
        for incoming in [
            json!({"kind":"ak.strand.update", "producer_proof":{"verification_method":"did:web:fixture.example#k"}}),
            json!({"kind":"ak.strand.update", "redacted":true}),
        ] {
            assert_eq!(
                super::merge_synced_raw_operation_payload(&existing, incoming.clone()),
                incoming
            );
        }
    }

    fn temp_path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("inkson-realm-inbox-{nonce}.json"))
    }

    #[test]
    fn private_draft_effect_is_not_copied_into_signed_events_or_redactions() {
        let existing = json!({
            "kind": "ak.strand.create",
            "effect": {"title": "Private card", "list_space_id": "local-list"}
        });
        for incoming in [
            json!({"kind": "ak.strand.create", "producer_proof": {"verification_method":"did:web:fixture.example#k"}}),
            json!({"kind": "ak.strand.create", "redacted": true}),
        ] {
            assert_eq!(
                super::merge_synced_raw_operation_payload(&existing, incoming.clone()),
                incoming
            );
        }
    }

    #[test]
    fn realm_cursor_and_delivery_survive_restart_until_ack() {
        let path = temp_path();
        let realm_id =
            arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap();
        let scope = garth::CursorScope::CommitStream {
            service_id: None,
            stream_ref: garth::StreamRef::Realm { realm_id },
        };
        let event = garth::ClientEvent::Notification(NotificationDelta {
            id: arkret_sdk::NotificationIdentity::Projection(
                arkret_sdk::NotificationProjectionId::new(
                    "ak:notification_projection:AdaNq4qN-xTAcv8kCT3P9mL5AsSzg0PFlSELggvhw2Pw",
                )
                .unwrap(),
            ),
            action: NotificationDeltaAction::Remove,
            data: Some(arkret_sdk::sync::NotificationData::OrdinaryRemoval(
                arkret_sdk::sync::OrdinaryNotificationRemovalData {
                    reason: arkret_sdk::sync::OrdinaryNotificationRemovalReason::Expired,
                },
            )),
        });

        let delivery_id = LocalStateStore::with_path(&path)
            .commit_client_delivery(
                scope.clone(),
                Some("ak:cursor:cmVhbG0tY29tbWl0dGVk".to_owned()),
                vec![event],
            )
            .unwrap()
            .unwrap();

        let mut restarted = LocalStateStore::with_path(&path);
        assert_eq!(
            restarted.load_client_cursor(&scope).unwrap().as_deref(),
            Some("ak:cursor:cmVhbG0tY29tbWl0dGVk")
        );
        let pending = restarted.pending_client_deliveries(10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, delivery_id);
        restarted
            .retry_client_delivery(
                delivery_id,
                Some(42),
                garth::DeliveryErrorClass::Processing,
                "projection failed".to_owned(),
            )
            .unwrap();

        let mut after_retry = LocalStateStore::with_path(&path);
        let pending = after_retry.pending_client_deliveries(10).unwrap();
        assert_eq!(pending[0].attempts, 1);
        assert_eq!(pending[0].next_attempt_at_ms, Some(42));
        assert!(after_retry.ack_client_delivery(delivery_id).unwrap());
        assert!(
            LocalStateStore::with_path(&path)
                .pending_client_deliveries(10)
                .unwrap()
                .is_empty()
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn canonical_event_backfill_replaces_accepted_optimistic_alias_row() {
        let path = temp_path();
        let realm_id = "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6";
        let operation_alias = "01904100-0000-7000-8000-000000000099";
        let event_id = "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let temporary_target = "ak:space:AaDn_ypTG8vV4ToKfz6JtG2xnepF9QDlafPZCT-UYPyR";
        let canonical_target = "ak:space:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let mut store = LocalStateStore::with_path(&path);

        assert!(store.upsert_raw_operation(
            operation_alias,
            Some(realm_id.to_owned()),
            json!({
                "kind": "ak.space.create",
                "operation_id": operation_alias,
                "local_target_ref": temporary_target,
                "write_state": "queued",
                "body": { "object": { "kind": "list", "title": "Todo", "realm_id": realm_id } }
            }),
        ));
        assert!(store.update_raw_operation_write_state(
            operation_alias,
            "accepted",
            Some(event_id.to_owned()),
            None,
        ));

        assert!(store.upsert_raw_operation(
            event_id,
            Some(realm_id.to_owned()),
            json!({
                "kind": "ak.space.create",
                "operation_id": event_id,
                "local_target_ref": canonical_target,
                "write_state": "synced",
                "body": { "object": { "kind": "list", "title": "Todo", "realm_id": realm_id } }
            }),
        ));

        let rows = store.load().raw_operations;
        assert_eq!(rows.len(), 1, "backfill must replace the alias row");
        assert_eq!(rows[0].operation_id, operation_alias);
        assert_eq!(rows[0].payload["write_state"], json!("synced"));
        assert_eq!(rows[0].payload["event_id"], json!(event_id));
        assert_eq!(rows[0].payload["local_target_ref"], json!(canonical_target));
        let _ = std::fs::remove_file(path);
    }

    /// A signed Event row stays a closed Event: a later committed receipt and
    /// a later stream copy of the same Event never graft holder-local members
    /// (or a second nested envelope) onto it.
    #[test]
    fn signed_event_rows_stay_closed_across_receipt_and_stream_merges() {
        let path = temp_path();
        let realm_id = "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6";
        let event_id = "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let signed = json!({
            "event_id": event_id,
            "kind": "ak.message.create",
            "realm_id": realm_id,
            "payload": { "strand_id": "ak:strand:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1" },
            "producer_proof": { "verification_method":"did:web:fixture.example#k" },
        });
        let mut store = LocalStateStore::with_path(&path);

        store.upsert_raw_operation(
            event_id,
            Some(realm_id.to_owned()),
            json!({ "event": signed, "event_id": event_id, "write_state": "committed" }),
        );
        store.upsert_raw_operation(event_id, Some(realm_id.to_owned()), signed.clone());
        let rows = store.load().raw_operations;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].payload, signed, "the stream copy is the whole row");

        assert!(!store.update_raw_operation_write_state(
            event_id,
            "accepted",
            Some(event_id.to_owned()),
            None,
        ));
        assert_eq!(store.load().raw_operations[0].payload, signed);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn canonical_event_alias_reconciles_pre_fix_optimistic_row_without_receipt_id() {
        let path = temp_path();
        let realm_id = "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6";
        let operation_alias = "01904100-0000-7000-8000-000000000098";
        let event_id = "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let mut store = LocalStateStore::with_path(&path);
        store.upsert_raw_operation(
            operation_alias,
            Some(realm_id.to_owned()),
            json!({
                "kind": "ak.space.create",
                "operation_id": operation_alias,
                "local_target_ref": "ak:space:AaDn_ypTG8vV4ToKfz6JtG2xnepF9QDlafPZCT-UYPyR",
                "write_state": "queued",
                "body": { "object": { "kind": "list", "title": "Todo", "realm_id": realm_id } }
            }),
        );

        store.upsert_raw_operation(
            event_id,
            Some(realm_id.to_owned()),
            json!({
                "kind": "ak.space.create",
                "operation_id": event_id,
                "local_operation_idempotency_alias": operation_alias,
                "local_target_ref": "ak:space:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "write_state": "synced",
                "body": { "object": { "kind": "list", "title": "Todo", "realm_id": realm_id } }
            }),
        );

        let rows = store.load().raw_operations;
        assert_eq!(
            rows.len(),
            1,
            "the signed Event's local alias heals old rows"
        );
        assert_eq!(rows[0].payload["write_state"], json!("synced"));
        let _ = std::fs::remove_file(path);
    }

    /// The canonical row replacing an optimistic create must keep the draft
    /// object handle: the pending-create derivation and children optimistically
    /// created while the accept receipt was in flight all still reference it,
    /// and `event_derived_target_aliases` can only resolve them if the merged
    /// row records draft -> accepted. (2026-08-19 board-title incident: the
    /// merge dropped the handle, the alias vanished, and the switcher showed
    /// the raw draft id with "No lists yet".)
    #[test]
    fn canonical_event_merge_preserves_draft_target_handle() {
        let path = temp_path();
        let realm_id = "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6";
        let operation_alias = "01904100-0000-7000-8000-000000000097";
        let event_id = "ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let temporary_target = "ak:space:AaDn_ypTG8vV4ToKfz6JtG2xnepF9QDlafPZCT-UYPyR";
        let canonical_target = "ak:space:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let mut store = LocalStateStore::with_path(&path);
        store.upsert_raw_operation(
            operation_alias,
            Some(realm_id.to_owned()),
            json!({
                "kind": "ak.space.create",
                "operation_id": operation_alias,
                "local_target_ref": temporary_target,
                "write_state": "queued",
                "body": { "object": { "kind": "board", "title": "Board", "realm_id": realm_id } }
            }),
        );

        store.upsert_raw_operation(
            event_id,
            Some(realm_id.to_owned()),
            json!({
                "kind": "ak.space.create",
                "operation_id": event_id,
                "local_operation_idempotency_alias": operation_alias,
                "local_target_ref": canonical_target,
                "write_state": "synced",
                "body": { "object": { "kind": "board", "title": "Board", "realm_id": realm_id } }
            }),
        );

        let rows = store.load().raw_operations;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].payload["local_target_ref"],
            json!(canonical_target),
            "the merged row is keyed by the accepted object id"
        );
        assert_eq!(
            rows[0].payload["local_temporary_target_ref"],
            json!(temporary_target),
            "the draft handle survives the merge as the alias source"
        );
        let _ = std::fs::remove_file(path);
    }
}
