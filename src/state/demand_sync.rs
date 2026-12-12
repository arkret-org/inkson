use arkret_sdk::Event;
use arkret_sdk::sync::{AccountFilter, AccountSubscribeFrame};
use arkret_wire::Cursor;

use super::*;

mod realm_list;
pub(crate) use realm_list::RealmListReadFence;

#[cfg(any(test, target_arch = "wasm32"))]
pub(in crate::state) fn initial_account_scope_resets(
    frame: &AccountSubscribeFrame,
) -> anyhow::Result<BTreeSet<String>> {
    realm_list::initial_resets(frame)
}

/// Baseline delivery channels of the account stream.
///
/// The wire baseline segment is an opaque JSON value; this is the host's typed
/// view of the channel names it carries, used only to track which account-scoped
/// caches a snapshot has finished replacing. It is not a protocol identifier
/// set and never reaches the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccountBaselineChannel {
    AccountDataEvents,
    StationCas,
    DeviceLists,
    Notifications,
}

use AccountBaselineChannel as Channel;

/// Host view of one account baseline segment.
#[derive(Clone, Debug)]
struct BaselineSegmentView {
    snapshot_cursor: String,
    channels: BTreeSet<Channel>,
    completed_channels: Vec<Channel>,
}

/// Host view of one Realm-list row.
///
/// `revision` is the account Station's own list revision for this row. It is a
/// per-row monotone counter on the account list projection, never a Realm
/// commit position: Realm and Sidecar streams each have their own
/// position and none of them is exposed here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct RealmRow {
    pub realm_id: arkret_sdk::RealmId,
    pub revision: u64,
    pub membership: arkret_wire::MembershipState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_strand_id: Option<arkret_sdk::StrandId>,
}

#[derive(Clone, Debug)]
struct RealmRemovalView {
    realm_id: arkret_sdk::RealmId,
    revision: u64,
}

#[derive(Clone, Debug)]
struct RealmListPageView {
    snapshot_cursor: String,
    snapshot_revision: u64,
    items: Vec<RealmRow>,
    next_cursor: Option<Cursor>,
    complete: bool,
}

#[derive(Clone, Debug, Default)]
struct RealmListChangesView {
    upserts: Vec<RealmRow>,
    removals: Vec<RealmRemovalView>,
}

/// Typed host view of the opaque list/baseline members of one frame.
///
/// Parsing fails closed: a member that does not decode is treated as absent
/// rather than silently half-applied, and the frame is rejected.
struct FrameViews {
    realm_list: Option<RealmListPageView>,
    realm_list_changes: Option<RealmListChangesView>,
    baseline: Option<BaselineSegmentView>,
}

impl FrameViews {
    fn decode(frame: &AccountSubscribeFrame) -> anyhow::Result<Self> {
        let realm_list = if let Some(page) = frame.realm_list.as_ref() {
            Some(RealmListPageView {
                snapshot_cursor: page.snapshot_cursor.clone(),
                snapshot_revision: page.snapshot_revision,
                items: page.items.iter().map(realm_row).collect(),
                next_cursor: page
                    .next_cursor
                    .as_ref()
                    .map(|cursor| Cursor::new(cursor.clone()))
                    .transpose()?,
                complete: page.is_terminal(),
            })
        } else {
            None
        };
        let realm_list_changes =
            frame
                .realm_list_changes
                .as_ref()
                .map(|changes| RealmListChangesView {
                    upserts: changes.upserts.iter().map(realm_row).collect(),
                    removals: changes
                        .removals
                        .iter()
                        .map(|row| RealmRemovalView {
                            realm_id: row.realm_id.clone(),
                            revision: row.revision,
                        })
                        .collect(),
                });
        let baseline = frame.baseline.as_ref().map(|segment| BaselineSegmentView {
            snapshot_cursor: segment.snapshot_cursor.clone(),
            channels: segment
                .channels
                .iter()
                .copied()
                .map(baseline_channel)
                .collect(),
            completed_channels: segment
                .completed_channels
                .iter()
                .copied()
                .map(baseline_channel)
                .collect(),
        });
        Ok(Self {
            realm_list,
            realm_list_changes,
            baseline,
        })
    }
}

fn realm_row(
    row: &arkret_models_collaboration::sync_frames::demand_sync::AccountRealmView,
) -> RealmRow {
    RealmRow {
        realm_id: row.realm_id.clone(),
        revision: row.revision,
        membership: match row.membership {
            arkret_models_collaboration::sync_frames::demand_sync::RealmListMembership::Join => {
                arkret_wire::MembershipState::Join
            }
            arkret_models_collaboration::sync_frames::demand_sync::RealmListMembership::Knock => {
                arkret_wire::MembershipState::Knock
            }
        },
        title: row.title.clone(),
        default_strand_id: row.default_strand_id.clone(),
    }
}

fn baseline_channel(
    channel: arkret_models_collaboration::sync_frames::demand_sync::AccountBaselineChannel,
) -> Channel {
    use arkret_models_collaboration::sync_frames::demand_sync::AccountBaselineChannel as Wire;
    match channel {
        Wire::AccountDataEvents => Channel::AccountDataEvents,
        Wire::StationCas => Channel::StationCas,
        Wire::DeviceLists => Channel::DeviceLists,
        Wire::Notifications => Channel::Notifications,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct DemandSyncState {
    filter: Option<SavedAccountFilter>,
    list_after: Option<Cursor>,
    requested_list_after: Option<Cursor>,
    list_snapshot: Option<String>,
    list_revision: u64,
    list_complete: bool,
    list_seen: imbl::OrdSet<String>,
    summaries: imbl::OrdMap<String, RealmRow>,
    // Last negative Account-list revision, retained across a newer joined row.
    // It fences old requests across leave/rejoin; it is never a stream position.
    summary_removals: imbl::OrdMap<String, u64>,
    global_snapshot: Option<String>,
    channels: imbl::OrdMap<Channel, BaselineChannelState>,
    #[serde(default)]
    notification_baseline: garth::NotificationBaseline,
    account_events: imbl::OrdMap<String, Box<Event>>,
    device_ids: imbl::OrdSet<String>,

    details: imbl::OrdMap<String, DetailState>,
}

// This is the last demand accepted for the saved cursor. An older filter
// object still denotes prior demand, but only a current filter can be reused.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
enum SavedAccountFilter {
    Current(AccountFilter),
    Unrecognized(serde_json::Map<String, Value>),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct BaselineChannelState {
    seen: imbl::OrdSet<String>,
    mutated: imbl::OrdSet<String>,
    complete: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct DetailState {
    snapshot: Option<String>,
    invalidated_snapshot: Option<String>,
    invalidation_revision: u64,
    invalidated: bool,
    complete: bool,
}

impl DemandSyncState {
    fn accepts(&mut self, channel: Channel, key: &str, baseline: bool) -> bool {
        let Some(state) = self.channels.get_mut(&channel) else {
            return true;
        };
        if baseline {
            state.seen.insert(key.to_owned());
            !state.complete && !state.mutated.contains(key)
        } else {
            if !state.complete {
                state.mutated.insert(key.to_owned());
            }
            true
        }
    }
    fn retained(&self, channel: Channel, key: &str) -> bool {
        self.channels
            .get(&channel)
            .is_some_and(|state| state.seen.contains(key) || state.mutated.contains(key))
    }
}

impl LocalStateStore {
    pub(crate) fn local_device_refresh_pending(&self) -> bool {
        self.cached.local_device_refresh_pending
    }

    pub(crate) fn set_local_device_refresh_pending(&mut self, pending: bool) {
        self.ensure_cached_loaded();
        if self.cached.local_device_refresh_pending != pending {
            self.cached.local_device_refresh_pending = pending;
            let _ = self.flush();
        }
    }

    /// Invalidate a partially applied frame before a coalesced batch can persist it.
    /// A fresh baseline repairs derived caches without copying the account history.
    pub(crate) fn abort_account_demand_frame(&mut self, generation: u64) {
        self.reset_account_demand_progress();
        self.cached.current_reset_required = true;
        self.clear_sync_cursor();
        self.set_current_generation(generation);
    }

    pub(crate) fn reset_account_demand_progress(&mut self) {
        self.ensure_cached_loaded();
        let state = &mut self.cached.demand_sync;
        state.filter = None;
        state.list_after = None;
        state.requested_list_after = None;
        state.list_snapshot = None;
        state.list_complete = false;
        state.list_seen.clear();
        state.global_snapshot = None;
        state.notification_baseline = Default::default();
        state.channels.clear();

        state.details.for_each_mut(|_, detail| {
            detail.invalidated = true;
            detail.complete = false;
            detail.invalidated_snapshot = detail.snapshot.clone();
        });
        self.clear_current_product_view();
    }
    /// Already delivered holder-private Events from the active Account's state.
    pub(crate) fn current_account_data_events(&self) -> Vec<Event> {
        self.load()
            .demand_sync
            .account_events
            .into_values()
            .map(|event| *event)
            .collect()
    }

    /// Install an accepted inbox Event, including our own confirmed DELETE,
    /// into the existing account current and its derived local disposition.
    pub(crate) fn apply_notification_inbox_event(
        &mut self,
        authority: &arkret_sdk::AccountId,
        event: &Event,
    ) -> anyhow::Result<bool> {
        self.install_notification_inbox_event(authority, event, false)
    }

    #[cfg(test)]
    fn apply_confirmed_notification_inbox_delete(
        &mut self,
        authority: &arkret_sdk::AccountId,
        event: &Event,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(
            event.payload.get("tombstone").and_then(Value::as_bool) == Some(true),
            "confirmed inbox deletion is not a tombstone"
        );
        self.install_notification_inbox_event(authority, event, true)
    }

    fn install_notification_inbox_event(
        &mut self,
        authority: &arkret_sdk::AccountId,
        event: &Event,
        live_confirmation: bool,
    ) -> anyhow::Result<bool> {
        self.ensure_cached_loaded();
        let Some((id, archived)) =
            crate::account_data::notification_inbox_update(authority, event)?
        else {
            return Ok(false);
        };
        let revision = crate::account_data::notification_inbox_event_revision(event)?
            .ok_or_else(|| anyhow::anyhow!("notification inbox Event has no revision"))?;
        let key = event
            .payload
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("notification inbox Event has no key"))?;
        if let Some(current) = self.cached.demand_sync.account_events.get(key) {
            let previous = crate::account_data::notification_inbox_event_revision(current)?
                .ok_or_else(|| anyhow::anyhow!("inbox current has no revision"))?;
            if previous > revision {
                return Ok(false);
            }
            anyhow::ensure!(
                previous != revision || current.event_id == event.event_id,
                "inbox Event changed at the same revision"
            );
        }
        if live_confirmation {
            self.cached
                .demand_sync
                .accepts(Channel::AccountDataEvents, key, false);
        }
        self.cached
            .demand_sync
            .account_events
            .insert(key.to_owned(), Box::new(event.clone()));
        self.set_notification_archived(id, archived);
        Ok(true)
    }

    pub(crate) fn should_replace_sync_demand_filter(&self, requested: &AccountFilter) -> bool {
        match &self.cached.demand_sync.filter {
            None => false,
            Some(SavedAccountFilter::Unrecognized(_)) => true,
            Some(SavedAccountFilter::Current(previous)) => {
                previous != requested
                    || requested.realm_ids.iter().flatten().any(|realm| {
                        self.realm_detail_requires_replacement(realm.as_str())
                            || !self.current_product_view_ready(realm.as_str())
                    })
            }
        }
    }
    pub(crate) fn save_sync_demand_filter(
        &mut self,
        filter: Option<AccountFilter>,
    ) -> anyhow::Result<()> {
        if let Some(filter) = &filter {
            filter.validate()?;
        }
        self.ensure_cached_loaded();
        self.cached.demand_sync.filter = filter.map(SavedAccountFilter::Current);
        self.flush()
    }
    pub(crate) fn request_next_sync_realm_list_page(&mut self) {
        self.ensure_cached_loaded();
        self.cached.demand_sync.requested_list_after = self.cached.demand_sync.list_after.clone();
        let _ = self.flush();
    }
    pub(crate) fn sync_requested_realm_list_after(&self) -> Option<Cursor> {
        self.cached.demand_sync.requested_list_after.clone()
    }
    pub(crate) fn sync_realm_list_after(&self) -> Option<Cursor> {
        self.cached.demand_sync.list_after.clone()
    }

    /// Current joined rows from the accepted account list, independent of
    /// navigation projections and retained holder-private preferences.
    pub(crate) fn sync_joined_realm_ids(&self) -> std::collections::BTreeSet<String> {
        self.load()
            .demand_sync
            .summaries
            .iter()
            .filter(|(_, row)| row.membership == arkret_wire::MembershipState::Join)
            .map(|(id, _)| id.clone())
            .collect()
    }
    pub(crate) fn realm_detail_invalidated(&self, realm_id: &str) -> bool {
        if self.current_product_view_ready(realm_id) {
            return false;
        }
        match self.cached.demand_sync.details.get(realm_id) {
            Some(state) => state.invalidated || !state.complete,
            None => match &self.cached.demand_sync.filter {
                None => false,
                Some(SavedAccountFilter::Unrecognized(_)) => true,
                Some(SavedAccountFilter::Current(filter)) => filter
                    .realm_ids
                    .iter()
                    .flatten()
                    .any(|realm| realm.as_str() == realm_id),
            },
        }
    }

    pub(crate) fn realm_detail_requires_replacement(&self, realm_id: &str) -> bool {
        self.cached
            .demand_sync
            .details
            .get(realm_id)
            .is_none_or(|state| state.invalidated || !state.complete)
    }

    pub(crate) fn realm_detail_invalidation_revision(&self, realm_id: &str) -> u64 {
        self.cached
            .demand_sync
            .details
            .get(realm_id)
            .map_or(0, |state| state.invalidation_revision)
    }

    /// Runs inside the caller's cursor transaction before derived projection reducers.
    /// It never installs a cursor and never flushes independently.
    pub(crate) fn prepare_account_demand_frame(
        &mut self,
        frame: &AccountSubscribeFrame,
    ) -> anyhow::Result<AccountSubscribeFrame> {
        frame.validate()?;
        self.ensure_cached_loaded();
        let views = FrameViews::decode(frame)?;
        let mut stale_inbox = std::collections::BTreeSet::new();
        let mut inbox_heads = std::collections::BTreeMap::new();
        for event in frame
            .account_data
            .as_ref()
            .into_iter()
            .flat_map(|data| &data.events)
        {
            let Some(revision) = crate::account_data::notification_inbox_event_revision(event)?
            else {
                continue;
            };
            let key = event
                .payload
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("notification inbox Event has no key"))?;
            let current = inbox_heads.get(key).or_else(|| {
                self.cached
                    .demand_sync
                    .account_events
                    .get(key)
                    .map(Box::as_ref)
            });
            if let Some(current) = current
                && let Some(previous) =
                    crate::account_data::notification_inbox_event_revision(current)?
            {
                anyhow::ensure!(
                    previous != revision || current.event_id == event.event_id,
                    "inbox Event changed at the same revision"
                );
                if previous > revision {
                    stale_inbox.insert(event.event_id.clone());
                    continue;
                }
            }
            inbox_heads.insert(key.to_owned(), event.clone());
        }
        // Validate every conflict before mutating the cache: LocalStateStore::batch coalesces
        // writes but does not roll back a returned error.
        if let Some(page) = &views.realm_list
            && self.cached.demand_sync.list_snapshot.as_ref() == Some(&page.snapshot_cursor)
        {
            anyhow::ensure!(
                self.cached.demand_sync.list_revision == page.snapshot_revision,
                "Realm list snapshot changed revision"
            );
        }
        for row in views.realm_list.iter().flat_map(|page| &page.items).chain(
            views
                .realm_list_changes
                .iter()
                .flat_map(|changes| &changes.upserts),
        ) {
            if let Some(previous) = self.cached.demand_sync.summaries.get(row.realm_id.as_str()) {
                anyhow::ensure!(
                    previous.revision != row.revision || previous == row,
                    "Realm summary changed at same revision"
                );
            }
        }
        let mut accepted = frame.clone();
        if let Some(baseline) = &views.baseline
            && self.cached.demand_sync.global_snapshot.as_deref()
                != Some(baseline.snapshot_cursor.as_str())
        {
            self.cached.demand_sync.global_snapshot = Some(baseline.snapshot_cursor.clone());
            self.cached.demand_sync.channels = [
                Channel::AccountDataEvents,
                Channel::StationCas,
                Channel::DeviceLists,
            ]
            .into_iter()
            .map(|channel| (channel, BaselineChannelState::default()))
            .collect();
        }
        let baseline = |channel| {
            views
                .baseline
                .as_ref()
                .is_some_and(|segment| segment.channels.contains(&channel))
        };
        self.apply_realm_list_views(&views)?;
        if let Some(invalidations) = &frame.realm_invalidations {
            for invalidation in invalidations {
                let state = self
                    .cached
                    .demand_sync
                    .details
                    .entry(invalidation.realm_id.to_string())
                    .or_default();
                if invalidation.revision >= state.invalidation_revision {
                    state.invalidation_revision = invalidation.revision;
                    state.invalidated = true;
                    state.complete = false;
                    state.invalidated_snapshot = state.snapshot.clone();
                    super::realm_tree_snapshot::invalidate_current_view(
                        &self.current_view,
                        invalidation.realm_id.as_str(),
                    );
                    if let Some(view) = self
                        .realm_security_view
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_mut()
                    {
                        view.states.remove(invalidation.realm_id.as_str());
                    }
                }
            }
        }
        if let Some(realms) = &mut accepted.realms {
            realms.entries.retain(|id, entry| {
                let state = self
                    .cached
                    .demand_sync
                    .details
                    .entry(id.clone())
                    .or_default();
                if entry.unavailable.is_some() {
                    state.invalidated = true;
                    state.complete = false;
                    state.invalidated_snapshot = state.snapshot.clone();
                    super::realm_tree_snapshot::invalidate_current_view(&self.current_view, id);
                    if let Some(view) = self
                        .realm_security_view
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_mut()
                    {
                        view.states.remove(id);
                    }
                    return true;
                }
                if let Some(segment) = &entry.baseline {
                    if state.invalidated_snapshot.as_ref() == Some(&segment.snapshot_cursor) {
                        return false;
                    }
                    if state.snapshot.as_ref() != Some(&segment.snapshot_cursor) {
                        state.snapshot = Some(segment.snapshot_cursor.clone());
                        state.complete = false;
                    }
                    if segment.complete {
                        state.complete = true;
                        state.invalidated = false;
                    }
                }
                true
            });
        }
        if let Some(data) = &mut accepted.account_data {
            data.events.retain(|event| {
                let notification_key = serde_json::from_value::<arkret_sdk::Notification>(
                    Value::Object(event.payload.clone().into_iter().collect()),
                )
                .ok()
                .map(|notification| format!("notification:{}", notification.id));
                let key = notification_key.as_deref().unwrap_or_else(|| {
                    event
                        .payload
                        .get("key")
                        .and_then(Value::as_str)
                        .unwrap_or(event.event_id.as_str())
                });
                if !self.cached.demand_sync.accepts(
                    Channel::AccountDataEvents,
                    key,
                    baseline(Channel::AccountDataEvents),
                ) {
                    return false;
                }
                if stale_inbox.contains(&event.event_id) {
                    return false;
                }
                self.cached
                    .demand_sync
                    .account_events
                    .insert(key.to_owned(), Box::new(event.clone()));
                true
            });
            if let Some(cas) = &mut data.station_cas {
                let is_baseline = baseline(Channel::StationCas);
                cas.upserts.retain(|row| {
                    self.cached.demand_sync.accepts(
                        Channel::StationCas,
                        row.account_data_key.as_str(),
                        is_baseline,
                    )
                });
                cas.removals.retain(|removal| {
                    self.cached.demand_sync.accepts(
                        Channel::StationCas,
                        &removal.account_data_key,
                        is_baseline,
                    )
                });
            }
        }

        if let Some(devices) = &mut accepted.device_lists {
            let mut changed = Vec::new();
            for id in std::mem::take(&mut devices.changed_ids) {
                let key = id.canonical_key()?;
                if self.cached.demand_sync.accepts(
                    Channel::DeviceLists,
                    &key,
                    baseline(Channel::DeviceLists),
                ) {
                    self.cached.demand_sync.device_ids.insert(key);
                    changed.push(id);
                }
            }
            devices.changed_ids = changed;
            let mut left = Vec::new();
            for id in std::mem::take(&mut devices.left_ids) {
                let key = id.canonical_key()?;
                if self.cached.demand_sync.accepts(
                    Channel::DeviceLists,
                    &key,
                    baseline(Channel::DeviceLists),
                ) {
                    self.cached.demand_sync.device_ids.remove(&key);
                    left.push(id);
                }
            }
            devices.left_ids = left;
        }
        Ok(accepted)
    }

    pub(crate) fn apply_notification_frame(
        &mut self,
        frame: &AccountSubscribeFrame,
        actor: &arkret_sdk::ActorId,
        joined: &super::projection::notifications::JoinedRealmIds,
    ) -> anyhow::Result<()> {
        use super::projection::notifications::display_notification;
        if frame.baseline.is_none() && frame.notifications.is_none() && joined.is_empty() {
            return Ok(());
        }
        let recipient = actor
            .as_account_id()
            .ok_or_else(|| anyhow::anyhow!("expected an account recipient"))?;
        self.ensure_cached_loaded();
        let changes = self
            .cached
            .demand_sync
            .notification_baseline
            .apply_frame(recipient, frame)?;
        if !changes.replace && changes.rows.is_empty() && joined.is_empty() {
            return Ok(());
        }
        let mut incoming = BTreeMap::new();
        for (id, row) in changes.rows {
            incoming.insert(
                id,
                row.map(|delta| display_notification(&delta, actor))
                    .transpose()?,
            );
        }
        let current = &mut self.cached.notification_projection;
        current.retain_mut(|item| {
            if let StoredNotification::Invite { invite } = item {
                return !joined.contains(invite.realm_id.as_str());
            }
            match incoming.remove(&item.notification_id()) {
                Some(Some(replacement)) => {
                    *item = replacement;
                    true
                }
                Some(None) => false,
                None => !changes.replace,
            }
        });
        current.extend(incoming.into_values().flatten());
        Ok(())
    }

    pub(crate) fn finish_account_demand_frame(
        &mut self,
        frame: &AccountSubscribeFrame,
    ) -> anyhow::Result<()> {
        let Some(segment) = FrameViews::decode(frame)?.baseline else {
            return Ok(());
        };
        anyhow::ensure!(
            self.cached.demand_sync.global_snapshot.as_deref()
                == Some(segment.snapshot_cursor.as_str()),
            "Baseline completion belongs to another snapshot"
        );
        for channel in &segment.completed_channels {
            if self
                .cached
                .demand_sync
                .channels
                .get(channel)
                .is_some_and(|state| state.complete)
            {
                continue;
            }
            match channel {
                Channel::StationCas => {
                    self.cached
                        .station_cas_account_data
                        .retain(|key, _| self.cached.demand_sync.retained(*channel, key));
                    let delivery = self
                        .cached
                        .station_cas_account_data
                        .get(arkret_wire::AccountDataKey::ACCOUNT_INVITE_DELIVERY)
                        .map(|row| row.content.clone());
                    self.replace_invite_delivery_cell(delivery.as_ref());
                }
                Channel::AccountDataEvents => {
                    let stale = self
                        .cached
                        .demand_sync
                        .account_events
                        .keys()
                        .filter(|key| !self.cached.demand_sync.retained(*channel, key))
                        .cloned()
                        .collect::<Vec<_>>();
                    for key in stale {
                        if let Some(event) = self.cached.demand_sync.account_events.remove(&key)
                            && let Ok(notification) =
                                serde_json::from_value::<arkret_sdk::Notification>(Value::Object(
                                    event.payload.into_iter().collect(),
                                ))
                        {
                            self.cached
                                .notification_projection
                                .retain(|item| item.notification_id() != notification.id.as_str());
                        }
                        self.cached.saved_account_data.remove(&key);
                        self.remove_scheduled_send_account_data_entry(&key);
                        if let Some(realm) =
                            crate::account_data::realm_id_from_realm_remark_key(&key)
                        {
                            self.cached.realm_remarks.remove(realm);
                        }
                    }
                    // Absence is authoritative only after this complete channel
                    // baseline. Keep runtime approval's local dismiss separate.
                    let absent_inbox = self
                        .cached
                        .notification_client_state
                        .keys()
                        .filter_map(|id| {
                            id.parse::<arkret_wire::NotificationProjectionId>().ok()?;
                            let key = crate::account_data::notification_inbox_account_data_key(id)
                                .ok()?;
                            (!self.cached.demand_sync.account_events.contains_key(&key))
                                .then(|| id.clone())
                        })
                        .collect::<Vec<_>>();
                    for id in absent_inbox {
                        if let Some(state) = self.cached.notification_client_state.get_mut(&id) {
                            state.archived = false;
                        }
                    }
                }
                Channel::Notifications => continue, // Garth installs this channel atomically.
                Channel::DeviceLists => {
                    let retained = self
                        .cached
                        .demand_sync
                        .device_ids
                        .iter()
                        .filter(|id| self.cached.demand_sync.retained(*channel, id))
                        .cloned()
                        .collect();
                    self.cached.demand_sync.device_ids = retained;
                }
            }
            if let Some(state) = self.cached.demand_sync.channels.get_mut(channel) {
                state.complete = true;
                state.seen.clear();
                state.mutated.clear();
            }
        }
        Ok(())
    }

    fn project_demand_summary(&mut self, row: &RealmRow) -> anyhow::Result<()> {
        let id = row.realm_id.to_string();
        if row.membership != arkret_wire::MembershipState::Join {
            self.project_demand_removal(&id);
        }
        let projection = self
            .cached
            .realm_tree_projections
            .entry(id)
            .or_insert_with(|| serde_json::json!({}));
        if let Some(object) = projection.as_object_mut() {
            object.insert("realm_id".into(), Value::String(row.realm_id.to_string()));
            object.insert("membership".into(), serde_json::to_value(row.membership)?);
            object.remove("title");
            object.remove("default_strand_id");
            if let Some(title) = &row.title {
                object.insert("title".into(), Value::String(title.clone()));
            }
            if let Some(strand) = &row.default_strand_id {
                object.insert(
                    "default_strand_id".into(),
                    Value::String(strand.to_string()),
                );
            }
        }
        Ok(())
    }
    fn project_demand_removal(&mut self, id: &str) {
        super::realm_tree_snapshot::invalidate_current_view(&self.current_view, id);
        if let Some(view) = self
            .realm_security_view
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_mut()
        {
            view.states.remove(id);
        }
        self.cached.realm_tree_projections.remove(id);
        self.cached.realm_collaboration_roles.remove(id);
        let detail = self
            .cached
            .demand_sync
            .details
            .entry(id.to_owned())
            .or_default();
        detail.invalidated = true;
        detail.complete = false;
        detail.invalidated_snapshot = detail.snapshot.clone();
    }
}

impl DemandSyncState {
    pub(super) fn durable_changes(
        &self,
        old: &Self,
        changes: &mut super::account_items::Changes,
    ) -> anyhow::Result<()> {
        changes.scalar(
            vec!["demand_sync".into(), "filter".into()],
            Some(&old.filter),
            Some(&self.filter),
        )?;
        changes.scalar(
            vec!["demand_sync".into(), "list_after".into()],
            Some(&old.list_after),
            Some(&self.list_after),
        )?;
        changes.scalar(
            vec!["demand_sync".into(), "requested_list_after".into()],
            Some(&old.requested_list_after),
            Some(&self.requested_list_after),
        )?;
        changes.scalar(
            vec!["demand_sync".into(), "list_snapshot".into()],
            Some(&old.list_snapshot),
            Some(&self.list_snapshot),
        )?;
        changes.scalar(
            vec!["demand_sync".into(), "list_revision".into()],
            Some(&old.list_revision),
            Some(&self.list_revision),
        )?;
        changes.scalar(
            vec!["demand_sync".into(), "list_complete".into()],
            Some(&old.list_complete),
            Some(&self.list_complete),
        )?;
        changes.set(
            vec!["demand_sync".into(), "list_seen".into()],
            &old.list_seen,
            &self.list_seen,
        )?;
        changes.map(
            vec!["demand_sync".into(), "summaries".into()],
            Some(&old.summaries),
            Some(&self.summaries),
            |changes, p, a, b| {
                changes.scalar(p, a, b)?;
                Ok(())
            },
        )?;
        changes.map(
            vec!["demand_sync".into(), "summary_removals".into()],
            Some(&old.summary_removals),
            Some(&self.summary_removals),
            |changes, p, a, b| {
                changes.scalar(p, a, b)?;
                Ok(())
            },
        )?;
        changes.scalar(
            vec!["demand_sync".into(), "global_snapshot".into()],
            Some(&old.global_snapshot),
            Some(&self.global_snapshot),
        )?;
        changes.scalar(
            vec!["demand_sync".into(), "notification_baseline".into()],
            Some(&old.notification_baseline),
            Some(&self.notification_baseline),
        )?;
        changes.map(
            vec!["demand_sync".into(), "channels".into()],
            Some(&old.channels),
            Some(&self.channels),
            |changes, p, a, b| {
                let mut seen = p.clone();
                seen.push("seen".into());
                changes.set_optional(seen, a.map(|s| &s.seen), b.map(|s| &s.seen))?;
                let mut mutated = p.clone();
                mutated.push("mutated".into());
                changes.set_optional(mutated, a.map(|s| &s.mutated), b.map(|s| &s.mutated))?;
                let mut complete = p;
                complete.push("complete".into());
                changes.scalar(complete, a.map(|s| &s.complete), b.map(|s| &s.complete))?;
                Ok(())
            },
        )?;
        changes.map(
            vec!["demand_sync".into(), "account_events".into()],
            Some(&old.account_events),
            Some(&self.account_events),
            |changes, p, a, b| {
                changes.scalar(p, a, b)?;
                Ok(())
            },
        )?;
        changes.set(
            vec!["demand_sync".into(), "device_ids".into()],
            &old.device_ids,
            &self.device_ids,
        )?;

        changes.map(
            vec!["demand_sync".into(), "details".into()],
            Some(&old.details),
            Some(&self.details),
            |changes, p, a, b| {
                changes.scalar(p, a, b)?;
                Ok(())
            },
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    const REALM: &str = "ak:realm:AeWYNl1hiGDuy4WCQ03g5lgs2NZzf_SFYgjsfhG-t9cg";
    const EVENT: &str = "ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD";
    fn frame(value: Value) -> AccountSubscribeFrame {
        serde_json::from_value(value).unwrap()
    }
    fn detail_baseline(snapshot: &str, cut: u64, complete: bool) -> Value {
        json!({
            "snapshot_cursor": snapshot,
            "cut_revision": cut,
            "coverage": {
                "realm_id": REALM,
                "stream_heads": [{
                    "stream_ref": {"kind": "realm", "realm_id": REALM},
                    "stream_position": cut,
                    "commit_id": arkret_wire::StreamCommitId::from_digest([0x31; 32])
                }],
                "complete_for_authorized_streams": complete
            },
            "complete": complete
        })
    }
    fn store() -> LocalStateStore {
        LocalStateStore::with_path(std::env::temp_dir().join(format!(
                "inkson-demand-{}.json",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            )))
    }
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn notification_baseline_resumes_after_restart_and_preserves_local_read() {
        let mut first = Box::new(store());
        let actor =
            arkret_sdk::ActorId::account(crate::test_support::authority("did:web:alice.example"));
        let id = arkret_sdk::derive_notification_projection_id(
            actor.as_account_id().unwrap(),
            &arkret_sdk::ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            &EVENT.parse().unwrap(),
            arkret_sdk::OrdinaryNotificationKind::Message,
        )
        .unwrap();
        let data = json!({"scope_ref":{"kind":"realm","realm_id":REALM},"source_event_id":EVENT,"notification_kind":"message",
                         "priority":"normal","created_at":"2026-09-10T10:00:00.000Z"});
        let row = json!({"id":id,"action":"upsert","data":data});
        let page = |items: Vec<Value>, complete: bool| {
            frame(json!({
                "kind":"delta","cursor":"ak:cursor:YQ","notifications":{"deltas":items},
                "baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["notifications"],
                            "completed_channels":if complete {json!(["notifications"])} else {json!([])}}
            }))
        };
        let joined = super::super::projection::notifications::JoinedRealmIds::default();
        first
            .apply_notification_frame(&page(vec![row.clone()], false), &actor, &joined)
            .unwrap();
        first.set_notification_read(id.to_string(), true);
        first.flush().unwrap();
        let path = first.path.clone();
        assert!(first.notification_projection().is_empty());
        drop(first);
        let mut reopened = Box::new(LocalStateStore::with_path(path));
        reopened
            .apply_notification_frame(&page(vec![], true), &actor, &joined)
            .unwrap();
        assert_eq!(
            reopened.notification_projection()[0].notification_id(),
            id.as_str()
        );
        let mut wrong = row;
        wrong["data"]["notification_kind"] = json!("mention");
        let live = |items: Vec<Value>| {
            frame(json!({
                "kind":"delta","cursor":"ak:cursor:Yg","notifications":{"deltas":items}
            }))
        };
        let remove = json!({"id":id,"action":"remove","data":{"reason":"source_removed"}});
        assert!(
            reopened
                .apply_notification_frame(&live(vec![remove.clone(), wrong]), &actor, &joined)
                .is_err()
        );
        assert_eq!(reopened.notification_projection().len(), 1);
        reopened
            .apply_notification_frame(&live(vec![remove]), &actor, &joined)
            .unwrap();
        assert!(reopened.notification_projection().is_empty());
        assert!(reopened.load().notification_client_state[id.as_str()].read);
    }

    #[test]
    fn unrecognized_saved_filter_is_replaced_at_the_existing_cursor() {
        for saved_filter in [
            json!({"realm_ids": [REALM], "window_limit": 20}),
            json!({"unknown_filter_option": {"selection": ["example"]}}),
        ] {
            let mut original = store();
            let mut saved = serde_json::to_value(ClientLocalState::default()).unwrap();
            saved["demand_sync"]["filter"] = saved_filter.clone();
            saved["sync_cursor"] = json!("ak:cursor:YQ");
            saved["plain_local_data"] = json!({"keep": "account value"});
            assert!(serde_json::from_value::<AccountFilter>(saved_filter).is_err());
            original.save(serde_json::from_value(saved).unwrap());

            let mut reopened = LocalStateStore::with_path(&original.path);
            reopened.ensure_cached_loaded();
            let requested = AccountFilter {
                max_window_event_count: Some(20),
                ..Default::default()
            };
            assert_eq!(reopened.sync_cursor().as_deref(), Some("ak:cursor:YQ"));
            assert!(reopened.realm_detail_invalidated(REALM));
            assert!(reopened.should_replace_sync_demand_filter(&requested));
            reopened
                .save_sync_demand_filter(Some(requested.clone()))
                .unwrap();

            let mut next = LocalStateStore::with_path(&original.path);
            next.ensure_cached_loaded();
            assert_eq!(next.sync_cursor().as_deref(), Some("ak:cursor:YQ"));
            assert_eq!(next.cached.plain_local_data["keep"], "account value");
            assert!(!next.should_replace_sync_demand_filter(&requested));
            assert_eq!(
                serde_json::to_value(&next.cached.demand_sync).unwrap()["filter"],
                json!({"max_window_event_count": 20})
            );
        }
    }

    fn inbox_fixture() -> (arkret_sdk::AccountId, String, String) {
        use base64::Engine as _;
        let authority = crate::test_support::authority(&format!(
            "ak:did_core:web:inbox-{}.example",
            crate::operation::uuid_v7()
        ));
        let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([39; 32]);
        let secure = crate::secure_key_store::default_secure_key_store("inkson");
        crate::mls::runtime::store_account_mls_secret(secure.as_ref(), &authority, &secret)
            .unwrap();
        let id = arkret_sdk::derive_notification_projection_id(
            &authority,
            &arkret_sdk::ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            &EVENT.parse().unwrap(),
            arkret_sdk::OrdinaryNotificationKind::Message,
        )
        .unwrap()
        .to_string();
        let key = crate::account_data::notification_inbox_account_data_key(&id).unwrap();
        (authority, id, key)
    }
    fn inbox_event(
        authority: &arkret_sdk::AccountId,
        key: &str,
        revision: u64,
        deleted: bool,
    ) -> Event {
        let mut payload = json!({"key":key,"expected_server_revision":revision-1});
        if deleted {
            payload["tombstone"] = json!(true);
        } else {
            let id = arkret_sdk::notification_inbox_account_data_key_notification_id(key).unwrap();
            let value = crate::account_data::notification_inbox_value(
                id.as_str(),
                arkret_sdk::NotificationInboxState::Archived,
                "01970e589d21-0001-a13f9c2e",
                "ak:device:01904100-0000-7000-8000-000000000001",
            )
            .unwrap();
            payload["encrypted_payload"] = crate::account_data::encrypt_account_data_value(
                authority,
                key,
                &serde_json::to_value(value).unwrap(),
            )
            .unwrap();
        }
        arkret_wire::test_support::raw_event_for_actor_at(
            "ak.account_data.set",
            arkret_wire::ScopeRef::Realm {
                realm_id: REALM.parse().unwrap(),
            },
            arkret_sdk::ActorId::account(authority.clone()),
            payload,
            "2026-10-19T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap()
    }
    fn apply_inbox_frame(
        store: &mut LocalStateStore,
        authority: &arkret_sdk::AccountId,
        input: Value,
    ) -> anyhow::Result<AccountSubscribeFrame> {
        let incoming = frame(input);
        let accepted = store.prepare_account_demand_frame(&incoming)?;
        if let Some(data) = &accepted.account_data {
            crate::sync_engine::apply_account_data_entries(store, &data.events, authority)?;
        }
        store.finish_account_demand_frame(&accepted)?;
        store.flush()?;
        Ok(accepted)
    }
    #[inline(never)]
    fn inbox_store() -> Box<LocalStateStore> {
        Box::new(store())
    }
    #[inline(never)]
    fn inbox_flags(device: &LocalStateStore, id: &str) -> (bool, bool) {
        let state = device.load();
        let disposition = &state.notification_client_state[id];
        (disposition.read, disposition.archived)
    }
    fn inbox_baseline(complete: bool) -> Value {
        json!({"kind":"delta","cursor":"ak:cursor:YQ","baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["account_data_events"],"completed_channels":if complete {json!(["account_data_events"])} else {json!([])}},"account_data":{"events":[]}})
    }
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn notification_inbox_delete_recovers_two_devices_and_cold_restart_without_changing_read() {
        let (authority, id, key) = inbox_fixture();
        let archive = inbox_event(&authority, &key, 1, false);
        let deletion = inbox_event(&authority, &key, 2, true);
        let mut first = inbox_store();
        let mut second = inbox_store();
        let second_path = second.path.clone();
        for device in [&mut first, &mut second] {
            device.set_notification_read(id.clone(), true);
            apply_inbox_frame(
                device,
                &authority,
                json!({"kind":"delta","cursor":"ak:cursor:YQ","account_data":{"events":[archive]}}),
            )
            .unwrap();
            assert!(inbox_flags(device, &id).1);
        }
        assert!(
            first
                .apply_confirmed_notification_inbox_delete(&authority, &deletion)
                .unwrap()
        );
        apply_inbox_frame(
            &mut second,
            &authority,
            json!({"kind":"delta","cursor":"ak:cursor:Yg","account_data":{"events":[deletion]}}),
        )
        .unwrap();
        drop(second);
        let second = Box::new(LocalStateStore::with_path(second_path));
        for device in [&first, &second] {
            let state = device.load();
            assert!(!state.notification_client_state[&id].archived);
            assert!(state.notification_client_state[&id].read);
            assert!(
                state.notification_projection.is_empty(),
                "an inbox deletion cannot recreate content"
            );
            assert_eq!(
                device.current_account_data_events()[0].event_id,
                deletion.event_id
            );
        }
    }
    #[test]
    fn notification_inbox_old_archive_cannot_replace_delete_but_new_archive_can() {
        let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
            std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
        );
        let (authority, id, key) = inbox_fixture();
        let mut device = inbox_store();
        let deletion = inbox_event(&authority, &key, 2, true);
        device
            .apply_confirmed_notification_inbox_delete(&authority, &deletion)
            .unwrap();
        let old = inbox_event(&authority, &key, 1, false);
        let accepted = apply_inbox_frame(
            &mut device,
            &authority,
            json!({"kind":"delta","cursor":"ak:cursor:YQ","account_data":{"events":[old]}}),
        )
        .unwrap();
        assert!(accepted.account_data.unwrap().events.is_empty());
        assert!(!inbox_flags(&device, &id).1);
        let new = inbox_event(&authority, &key, 3, false);
        apply_inbox_frame(
            &mut device,
            &authority,
            json!({"kind":"delta","cursor":"ak:cursor:Yg","account_data":{"events":[new]}}),
        )
        .unwrap();
        assert!(inbox_flags(&device, &id).1);
        assert!(
            !device
                .apply_confirmed_notification_inbox_delete(&authority, &deletion)
                .unwrap()
        );
        assert!(inbox_flags(&device, &id).1);
    }
    #[test]
    fn notification_inbox_baseline_absence_only_clears_on_completion() {
        let (authority, id, key) = inbox_fixture();
        let mut device = inbox_store();
        device.set_notification_read(id.clone(), true);
        device
            .apply_notification_inbox_event(&authority, &inbox_event(&authority, &key, 1, false))
            .unwrap();
        let approval = "ak:notification:01904100-0000-7000-8000-848727f328fe";
        device.set_notification_archived(approval, true);
        apply_inbox_frame(&mut device, &authority, inbox_baseline(false)).unwrap();
        assert!(inbox_flags(&device, &id).1);
        apply_inbox_frame(&mut device, &authority, inbox_baseline(true)).unwrap();
        assert_eq!(inbox_flags(&device, &id), (true, false));
        assert!(inbox_flags(&device, approval).1);
    }
    #[test]
    fn notification_inbox_live_delete_survives_inflight_baseline() {
        let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
            std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
        );
        let (authority, _, key) = inbox_fixture();
        let mut another = inbox_store();
        apply_inbox_frame(&mut another, &authority, inbox_baseline(false)).unwrap();
        let deletion = inbox_event(&authority, &key, 2, true);
        another
            .apply_confirmed_notification_inbox_delete(&authority, &deletion)
            .unwrap();
        apply_inbox_frame(&mut another, &authority, inbox_baseline(true)).unwrap();
        assert_eq!(
            another.current_account_data_events()[0].event_id,
            deletion.event_id
        );
    }
    #[test]
    fn notification_inbox_foreign_corrupt_and_same_revision_updates_do_not_unhide() {
        let _secure = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(
            std::sync::Arc::new(crate::secure_key_store::MemorySecureKeyStore::new()),
        );
        let (authority, id, key) = inbox_fixture();
        let mut device = inbox_store();
        let archive = inbox_event(&authority, &key, 1, false);
        device
            .apply_notification_inbox_event(&authority, &archive)
            .unwrap();
        let other = crate::test_support::authority("ak:did_core:web:other-inbox.example");
        assert!(
            device
                .apply_confirmed_notification_inbox_delete(
                    &other,
                    &inbox_event(&authority, &key, 2, true)
                )
                .is_err()
        );
        let mut corrupt = inbox_event(&authority, &key, 2, false);
        corrupt
            .payload
            .insert("encrypted_payload".into(), json!({"ciphertext":"invalid"}));
        assert!(
            device
                .apply_notification_inbox_event(&authority, &corrupt)
                .is_err()
        );
        let conflict = inbox_event(&authority, &key, 1, true);
        let before = device.current_account_data_events();
        assert!(
            apply_inbox_frame(
                &mut device,
                &authority,
                json!({"kind":"delta","cursor":"ak:cursor:YQ","account_data":{"events":[conflict]}})
            )
            .is_err()
        );
        assert_eq!(
            device.current_account_data_events()[0].event_id,
            before[0].event_id
        );
        assert!(inbox_flags(&device, &id).1);
    }
    fn apply(store: &mut LocalStateStore, frame: &AccountSubscribeFrame) -> AccountSubscribeFrame {
        let accepted = store.prepare_account_demand_frame(frame).unwrap();
        if let Some(cas) = accepted
            .account_data
            .as_ref()
            .and_then(|data| data.station_cas.as_ref())
        {
            store.apply_station_cas_account_data(std::slice::from_ref(cas));
        }
        store.finish_account_demand_frame(&accepted).unwrap();
        accepted
    }

    #[test]
    fn older_list_page_cannot_resurrect_live_removal() {
        let mut store = store();
        let first = frame(
            json!({"kind":"delta","cursor":"ak:cursor:YQ","realm_list":{"snapshot_cursor":"ak:cursor:cw","snapshot_revision":10,"items":[{"realm_id":REALM,"revision":9,"activity_position":1,"membership":"join"}],"next_cursor":"ak:cursor:cA"}}),
        );
        apply(&mut store, &first);
        assert_eq!(
            store.sync_realm_list_after(),
            Some(Cursor::new("ak:cursor:cA").unwrap())
        );
        apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:Yg","realm_list_changes":{"upserts":[],"removals":[{"realm_id":REALM,"revision":11}]}}),
            ),
        );
        apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:Yw","realm_list":{"snapshot_cursor":"ak:cursor:cw","snapshot_revision":10,"items":[{"realm_id":REALM,"revision":10,"activity_position":1,"membership":"join","title":"old"}]}}),
            ),
        );
        assert!(!store.cached.realm_tree_projections.contains_key(REALM));
        assert_eq!(
            store.cached.demand_sync.summary_removals.get(REALM),
            Some(&11)
        );
        assert!(store.sync_realm_list_after().is_none());
    }
    #[test]
    fn baseline_station_cas_preserves_interleaved_newer_row_and_prunes_only_at_completion() {
        let mut store = store();
        let row = |revision, content| json!({"account_data_key":"test.key","revision":revision,"content":{"value":content},"updated_at":"2026-09-10T00:00:00.000Z"});
        apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:YQ","baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["station_cas"],"completed_channels":[]},"account_data":{"events":[],"station_cas":{"upserts":[],"removals":[]}}}),
            ),
        );
        apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:Yg","account_data":{"events":[],"station_cas":{"upserts":[row(8,"new")],"removals":[]}}}),
            ),
        );
        let accepted = apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:Yw","baseline":{"snapshot_cursor":"ak:cursor:cw","channels":["station_cas"],"completed_channels":["station_cas"]},"account_data":{"events":[],"station_cas":{"upserts":[row(7,"old")],"removals":[]}}}),
            ),
        );
        assert!(
            accepted
                .account_data
                .unwrap()
                .station_cas
                .unwrap()
                .upserts
                .is_empty()
        );
        assert_eq!(
            store.cached.station_cas_account_data["test.key"].revision,
            8
        );
    }
    /// Install a product view carrying the Realm's required current values.
    fn install_ready_view(store: &mut LocalStateStore) {
        let row = |selector: arkret_wire::CurrentSelector, value: Value| {
            serde_json::from_value::<arkret_wire::CurrentState>(json!({
                "selector": selector,
                "source_stream_ref": {"kind":"realm","realm_id":REALM},
                "revision": {
                    "commit_id": arkret_wire::StreamCommitId::from_digest([0x21; 32]),
                    "stream_position": 1
                },
                "value": value
            }))
            .unwrap()
        };
        crate::test_support::install_current_entries(
            store,
            REALM,
            vec![
                row(
                    arkret_wire::CurrentSelector::RealmProfile,
                    json!({"schema":"ak.schema.realm_profile.v1","title":"r"}),
                ),
                row(arkret_wire::CurrentSelector::RealmPolicyBundle, json!({})),
            ],
        );
        assert!(store.current_product_view_ready(REALM));
    }
    #[test]
    fn invalidation_rejects_old_detail_completion() {
        let mut store = store();
        install_ready_view(&mut store);
        assert!(!store.realm_detail_invalidated(REALM));
        apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:YQ","realms":{REALM:{"baseline":detail_baseline("ak:cursor:cw", 2, false)}}}),
            ),
        );
        apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:Yg","realm_invalidations":[{"realm_id":REALM,"revision":3}]}),
            ),
        );
        let accepted = apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:Yw","realms":{REALM:{"baseline":detail_baseline("ak:cursor:cw", 2, true)}}}),
            ),
        );
        assert!(accepted.realms.unwrap().entries.is_empty());
        assert!(store.realm_detail_invalidated(REALM));
        assert!(!store.current_product_view_ready(REALM));
    }

    #[test]
    fn completed_detail_is_current_before_optional_product_cells_exist() {
        let mut store = store();
        let unrelated_realm = arkret_sdk::RealmId::from_event_id(
            &arkret_sdk::EventId::from_digest(arkret_sdk::DigestSuite::Sha256, [0x31; 32]),
        );
        assert!(!store.realm_detail_invalidated(REALM));
        assert!(!store.realm_detail_invalidated(unrelated_realm.as_str()));
        store
            .save_sync_demand_filter(Some(AccountFilter {
                realm_ids: Some(vec![arkret_sdk::RealmId::new(REALM).unwrap()]),
                ..Default::default()
            }))
            .unwrap();
        assert!(store.realm_detail_invalidated(REALM));
        assert!(!store.realm_detail_invalidated(unrelated_realm.as_str()));
        assert!(store.realm_detail_requires_replacement(REALM));
        apply(
            &mut store,
            &frame(
                json!({"kind":"delta","cursor":"ak:cursor:YQ","realms":{REALM:{"baseline":detail_baseline("ak:cursor:cw", 2, true)}}}),
            ),
        );

        assert!(!store.realm_detail_invalidated(REALM));
        assert!(!store.realm_detail_requires_replacement(REALM));
        // Baseline completion is delivery progress, not a verified current
        // value or an authoring decision by the governing Station.
        assert!(store.realm_current_state_entries(REALM).is_empty());
        assert!(!store.current_product_view_ready(REALM));
    }

    #[test]
    fn failed_frame_invalidates_partial_progress_before_batch_flush() {
        let mut store = store();
        store.ensure_cached_loaded();
        store.cached.current_generation = 4;
        store.cached.demand_sync.details.insert(
            REALM.into(),
            DetailState {
                complete: true,
                ..Default::default()
            },
        );
        store
            .cached
            .realm_tree_projections
            .insert(REALM.into(), json!({"title":"cached"}));
        install_ready_view(&mut store);
        let result = store.batch(|store| -> anyhow::Result<()> {
            store.set_current_generation(5);
            store.save_sync_cursor("ak:cursor:YQ");
            let result = Err(anyhow::anyhow!("frame reduction failed"));
            store.abort_account_demand_frame(4);
            result
        });
        assert!(result.is_err());
        assert_eq!(store.current_generation(), 4);
        assert!(store.sync_cursor().is_none());
        assert!(store.cached.demand_sync.filter.is_none());
        assert!(store.realm_detail_invalidated(REALM));
        assert!(store.current_product_view().is_none());
        assert!(!store.cached.demand_sync.details[REALM].complete);
    }
}
