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
use arkret_models_collaboration::sync_frames::demand_sync::AccountBaselineChannel as Channel;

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
    is_terminal_page: bool,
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
                is_terminal_page: page.is_terminal(),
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
            channels: segment.channels.iter().cloned().collect(),
            completed_channels: segment.completed_channels.clone(),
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
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn sync_realm_list_snapshot(&self) -> Option<String> {
        self.cached.demand_sync.list_snapshot.clone()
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
        if let Some(realms) = &mut accepted.realms_page {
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
            // A Realm detail baseline can finish in a delta without a global
            // baseline. Wake waiting readers to check the account and cut again.
            if frame.realm_invalidations.is_some()
                || frame.realms_page.as_ref().is_some_and(|page| {
                    page.entries
                        .values()
                        .any(|entry| entry.baseline.is_some() || entry.unavailable.is_some())
                })
            {
                crate::state::notify_current_change();
            }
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
        crate::state::notify_current_change();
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
        let previous = &old.notification_baseline;
        let next = &self.notification_baseline;
        let path = vec!["demand_sync".into(), "notification_baseline".into()];
        changes.scalar(
            path.clone(),
            Some(&previous.checkpoint_header()),
            Some(&next.checkpoint_header()),
        )?;
        let mut rows = path.clone();
        rows.extend(["pending".into(), "rows".into()]);
        changes.map(
            rows,
            previous.pending_rows(),
            next.pending_rows(),
            |changes, key, before, after| changes.scalar(key, before, after),
        )?;
        let mut overrides = path;
        overrides.extend(["pending".into(), "live_overrides".into()]);
        changes.set_optional(
            overrides,
            previous.pending_overrides(),
            next.pending_overrides(),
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
mod tests;
