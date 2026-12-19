use arkret_wire::SchemaId;

use super::*;

impl LocalStateStore {
    pub fn save_notification_projection(&mut self, notifications: Vec<StoredNotification>) {
        self.ensure_cached_loaded();
        *self.cached.notification_projection = notifications;
        let _ = self.flush();
    }

    pub fn notification_projection(&self) -> Vec<StoredNotification> {
        self.load().notification_projection.into_inner()
    }

    pub fn set_notification_read(&mut self, notification_id: impl Into<String>, read: bool) {
        self.ensure_cached_loaded();
        let entry = self
            .cached
            .notification_client_state
            .entry(notification_id.into())
            .or_default();
        if entry.read == read {
            return; // no change — don't dirty the store
        }
        entry.read = read;
        let _ = self.flush();
    }

    pub fn set_notification_archived(
        &mut self,
        notification_id: impl Into<String>,
        archived: bool,
    ) {
        self.ensure_cached_loaded();
        self.cached
            .notification_client_state
            .entry(notification_id.into())
            .or_default()
            .archived = archived;
        let _ = self.flush();
    }

    pub async fn build_read_cursor_candidate(
        actor: impl Into<String>,
        device_id: impl Into<String>,
        realm_id: impl Into<String>,
        topic_id: Option<String>,
        event_id: impl Into<String>,
    ) -> anyhow::Result<ReadMarkerRecord> {
        let actor = actor.into();
        let realm_id = realm_id.into();
        let device_id = device_id.into();
        let event_id = event_id.into();
        let topic_id = topic_id.filter(|topic| !topic.trim().is_empty());
        let read_scope = read_scope_for_cursor(&realm_id, topic_id.as_deref());
        let position = ReadCursorPosition {
            event_id: arkret_sdk::EventId::new(event_id)?,
            hlc: crate::signing_stamp::issue_protocol_hlc(&realm_id).await?,
        };
        let marker = ReadMarkerRecord {
            body: ReadMarkerBody {
                schema: SchemaId::READ_CURSOR_V1.to_owned(),
                realm_id: realm_id.clone(),
                read_scope: read_scope.clone(),
                position,
            },
            actor,
            device_id,
            updated_at: arkret_canonical::Timestamp::now(),
        };
        Ok(marker)
    }

    #[cfg(test)]
    pub fn build_read_cursor_candidate_for_test(
        &self,
        actor: impl Into<String>,
        device_id: impl Into<String>,
        realm_id: impl Into<String>,
        topic_id: Option<String>,
        event_id: impl Into<String>,
    ) -> anyhow::Result<ReadMarkerRecord> {
        crate::signing_stamp::run_ready_test(Self::build_read_cursor_candidate(
            actor, device_id, realm_id, topic_id, event_id,
        ))
    }

    pub fn apply_read_cursor_outcome(
        &mut self,
        (actor, outcome): (arkret_sdk::ActorId, arkret_sdk::ReadCursorMarker),
    ) -> anyhow::Result<ReadMarkerRecord> {
        self.ensure_cached_loaded();
        if let Some(account) = self.active_authority() {
            anyhow::ensure!(
                actor.as_account_id() == Some(&account),
                "read cursor belongs to another account"
            );
        }
        let marker = ReadMarkerRecord {
            body: ReadMarkerBody {
                schema: SchemaId::READ_CURSOR_V1.to_owned(),
                realm_id: outcome.realm_id.to_string(),
                read_scope: outcome.read_scope,
                position: outcome.position,
            },
            actor: actor.to_string(),
            device_id: outcome.device_id.to_string(),
            updated_at: outcome.updated_at,
        };
        self.replace_read_cursor_projection(marker.clone());
        self.flush()?;
        Ok(marker)
    }

    fn replace_read_cursor_projection(&mut self, marker: ReadMarkerRecord) {
        let key = read_cursor_key(&marker.body.realm_id, &marker.body.read_scope);
        // Once the cursor moves again, non-message events may have no retained
        // stream coordinates for comparison. Preserve the exact acknowledged source.
        for item in self
            .cached
            .notification_projection
            .iter()
            .filter(|item| {
                item.realm_id() == Some(marker.body.realm_id.as_str())
                    && item.source_event_id() == Some(marker.body.position.event_id.as_str())
                    && crate::navigation_notifications::event_read_scope(item, &self.cached)
                        == marker.body.read_scope
            })
            .map(StoredNotification::notification_id)
            .collect::<Vec<_>>()
        {
            self.cached
                .notification_client_state
                .entry(item)
                .or_default()
                .read = true;
        }
        self.cached.read_cursors.insert(key, marker);
    }

    #[cfg(test)]
    pub(crate) fn seed_read_cursor_projection(
        &mut self,
        marker: ReadMarkerRecord,
    ) -> anyhow::Result<()> {
        self.ensure_cached_loaded();
        self.replace_read_cursor_projection(marker);
        self.flush()
    }

    pub fn latest_read_cursor(&self, realm_id: &str) -> Option<ReadMarkerRecord> {
        self.load()
            .read_cursors
            .into_values()
            .filter(|marker| marker.body.realm_id == realm_id)
            .max_by(|left, right| left.updated_at.cmp(&right.updated_at))
    }

    pub(crate) fn ingest_read_cursor_update_message(&mut self, message: &Value) -> bool {
        if message
            .get("kind")
            .or_else(|| message.get("type"))
            .and_then(Value::as_str)
            != Some(arkret_wire::ActorPrivateUpdateKind::READ_CURSOR_UPDATE)
        {
            return false;
        }
        let content = message.get("content").unwrap_or(message);
        let Some(actor_id) = content
            .get("actor_id")
            .and_then(|value| serde_json::from_value::<arkret_sdk::ActorId>(value.clone()).ok())
        else {
            return false;
        };
        let Some(device_id) = content.get("device_id").and_then(Value::as_str) else {
            return false;
        };
        let Some(realm_id) = content.get("realm_id").and_then(Value::as_str) else {
            return false;
        };
        let Some(read_scope_value) = content.get("read_scope") else {
            return false;
        };
        let Some(position_value) = content.get("position") else {
            return false;
        };
        let Ok(read_scope) = serde_json::from_value::<ReadCursorScope>(read_scope_value.clone())
        else {
            return false;
        };
        let Ok(position) = serde_json::from_value::<ReadCursorPosition>(position_value.clone())
        else {
            return false;
        };
        let updated_at = content
            .get("updated_at")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<arkret_canonical::Timestamp>().ok())
            .map(|value| value)
            .unwrap_or_else(arkret_canonical::Timestamp::now);
        let Some(principal) = actor_id.signing_principal_id() else { return false; };
        let marker = ReadMarkerRecord {
            body: ReadMarkerBody {
                schema: SchemaId::READ_CURSOR_V1.to_owned(),
                realm_id: realm_id.to_owned(),
                read_scope: read_scope.clone(),
                position,
            },
            actor: principal.as_str().to_owned(),
            device_id: device_id.to_owned(),
            updated_at,
        };
        // This account-stream update is emitted only after Coland has applied
        // the causal read-cursor reducer. Its payload is the persisted winner,
        // so the client must not run a second, HLC-only merge.
        self.replace_read_cursor_projection(marker);
        true
    }

    // ── Per-realm watch level (spec push-notifications.md §4.3.2) ──
    //
    // A realm with no stored entry resolves to the protocol default
    // `WatchLevel::MentionsOnly`; only non-default levels are persisted.
    // Binary "mute" is just the `Muted` end of this scale, so the
    // `*_muted` helpers below stay as thin wrappers for the notification
    // drawer / chat sidebar toggles.

    /// Set (or clear) the per-realm watch level. Storing the default
    /// (`MentionsOnly`) removes the override so the realm follows global
    /// defaults again.
    pub fn set_realm_watch_level(&mut self, realm_id: impl Into<String>, level: WatchLevel) {
        self.ensure_cached_loaded();
        let realm_id = realm_id.into();
        if level == WatchLevel::default() {
            self.cached.realm_watch_levels.remove(&realm_id);
        } else {
            self.cached.realm_watch_levels.insert(realm_id, level);
        }
        let _ = self.flush();
    }

    /// Effective per-realm watch level (default `MentionsOnly` when unset).
    pub fn realm_watch_level(&self, realm_id: &str) -> WatchLevel {
        self.load()
            .realm_watch_levels
            .get(realm_id)
            .copied()
            .unwrap_or_default()
    }

    /// All non-default per-realm watch level overrides.
    pub fn realm_watch_levels(&self) -> BTreeMap<String, WatchLevel> {
        self.load().realm_watch_levels.into_iter().collect()
    }

    pub fn set_realm_muted(&mut self, realm_id: impl Into<String>, muted: bool) {
        let level = if muted {
            WatchLevel::Muted
        } else {
            WatchLevel::default()
        };
        self.set_realm_watch_level(realm_id, level);
    }

    pub fn muted_realms(&self) -> Vec<String> {
        self.load()
            .realm_watch_levels
            .into_iter()
            .filter_map(|(realm_id, level)| (level == WatchLevel::Muted).then_some(realm_id))
            .collect()
    }

    pub fn presence_visibility(&self) -> PresenceVisibility {
        self.load().presence_visibility
    }

    pub fn set_presence_visibility(&mut self, visibility: PresenceVisibility) {
        self.ensure_cached_loaded();
        self.cached.presence_visibility = visibility;
        let _ = self.flush();
    }

    // ── Manual presence preference (profiles-presence.md §3.6) ─

    pub fn presence_preference(&self) -> PresencePreference {
        self.load().presence_preference
    }

    pub fn set_presence_preference(&mut self, preference: PresencePreference) {
        self.ensure_cached_loaded();
        self.cached.presence_preference = preference;
        let _ = self.flush();
    }

    // ── Read receipt preferences (spec client-preferences.md §3.6) ─

    pub fn read_receipt_default_send(&self) -> bool {
        self.load().read_receipt_default_send
    }

    pub fn set_read_receipt_default_send(&mut self, send: bool) {
        self.ensure_cached_loaded();
        self.cached.read_receipt_default_send = send;
        let _ = self.flush();
    }

    pub fn read_receipt_default_display(&self) -> bool {
        self.load().read_receipt_default_display
    }

    pub fn set_read_receipt_default_display(&mut self, display: bool) {
        self.ensure_cached_loaded();
        self.cached.read_receipt_default_display = display;
        let _ = self.flush();
    }

    pub fn set_read_receipt_realm_override(
        &mut self,
        realm_id: impl Into<String>,
        send: Option<bool>,
    ) {
        self.ensure_cached_loaded();
        let realm_id = realm_id.into();
        match send {
            Some(value) => {
                self.cached
                    .read_receipt_realm_overrides
                    .insert(realm_id, value);
            }
            None => {
                self.cached.read_receipt_realm_overrides.remove(&realm_id);
            }
        }
        let _ = self.flush();
    }

    pub fn read_receipt_realm_overrides(&self) -> BTreeMap<String, bool> {
        self.load()
            .read_receipt_realm_overrides
            .into_iter()
            .collect()
    }

    pub fn set_read_receipt_realm_display_override(
        &mut self,
        realm_id: impl Into<String>,
        display: Option<bool>,
    ) {
        self.ensure_cached_loaded();
        let realm_id = realm_id.into();
        match display {
            Some(value) => {
                self.cached
                    .read_receipt_realm_display_overrides
                    .insert(realm_id, value);
            }
            None => {
                self.cached
                    .read_receipt_realm_display_overrides
                    .remove(&realm_id);
            }
        }
        let _ = self.flush();
    }

    pub fn read_receipt_realm_display_overrides(&self) -> BTreeMap<String, bool> {
        self.load()
            .read_receipt_realm_display_overrides
            .into_iter()
            .collect()
    }

    pub fn read_receipt_strand_override(&self, strand_id: &str) -> Option<bool> {
        self.load()
            .read_receipt_strand_overrides
            .get(strand_id)
            .copied()
    }

    pub fn set_read_receipt_strand_override(
        &mut self,
        strand_id: impl Into<String>,
        send: Option<bool>,
    ) {
        self.ensure_cached_loaded();
        let strand_id = strand_id.into();
        match send {
            Some(value) => {
                self.cached
                    .read_receipt_strand_overrides
                    .insert(strand_id, value);
            }
            None => {
                self.cached.read_receipt_strand_overrides.remove(&strand_id);
            }
        }
        let _ = self.flush();
    }

    pub fn read_receipt_strand_overrides(&self) -> BTreeMap<String, bool> {
        self.load()
            .read_receipt_strand_overrides
            .into_iter()
            .collect()
    }

    pub fn read_receipt_strand_display_override(&self, strand_id: &str) -> Option<bool> {
        self.load()
            .read_receipt_strand_display_overrides
            .get(strand_id)
            .copied()
    }

    pub fn set_read_receipt_strand_display_override(
        &mut self,
        strand_id: impl Into<String>,
        display: Option<bool>,
    ) {
        self.ensure_cached_loaded();
        let strand_id = strand_id.into();
        match display {
            Some(value) => {
                self.cached
                    .read_receipt_strand_display_overrides
                    .insert(strand_id, value);
            }
            None => {
                self.cached
                    .read_receipt_strand_display_overrides
                    .remove(&strand_id);
            }
        }
        let _ = self.flush();
    }

    pub fn read_receipt_strand_display_overrides(&self) -> BTreeMap<String, bool> {
        self.load()
            .read_receipt_strand_display_overrides
            .into_iter()
            .collect()
    }

    // ── Realm remarks (spec client-preferences.md §3.7) ─

    /// Settings display only: authoritative policy from the installed complete cut.
    pub fn read_receipt_policy_for_realm(
        &self,
        realm_id: &str,
    ) -> Option<arkret_sdk::ReadReceiptPolicy> {
        let scope = arkret_sdk::ScopeRef::Realm {
            realm_id: realm_id.parse().ok()?,
        };
        self.current_read_receipt_policy(&scope).ok()
    }

    /// Resolve the holder's preference; scope disclosure is checked at sending.
    pub fn read_receipt_should_send(
        &self,
        strand_id: Option<&str>,
        realm_id: Option<&str>,
    ) -> bool {
        let snapshot = self.load();
        if let Some(fid) = strand_id
            && let Some(value) = snapshot.read_receipt_strand_overrides.get(fid)
        {
            return *value;
        }
        if let Some(rid) = realm_id
            && let Some(value) = snapshot.read_receipt_realm_overrides.get(rid)
        {
            return *value;
        }
        snapshot.read_receipt_default_send
    }

    /// Recheck disclosure, exact target and holder qualification immediately before sealing.
    pub(crate) fn require_read_receipt_send(
        &self,
        scope: &arkret_sdk::ScopeRef,
        strand: &arkret_sdk::StrandId,
        event: &arkret_sdk::EventId,
    ) -> anyhow::Result<()> {
        let state = self.load();
        anyhow::ensure!(
            state
                .verified_message_commits
                .iter()
                .any(|target| target.accepted_ref.event_id == *event
                    && target.scope_ref == *scope
                    && target.strand_id == *strand
                    && target.track_name == "discussion"),
            "receipt target has no verified exact scope/Strand/track author"
        );
        let policy = self.current_read_receipt_policy(scope)?;
        let allowed = match policy.disclosure {
            arkret_sdk::ReadReceiptDisclosure::Disabled => false,
            arkret_sdk::ReadReceiptDisclosure::Required => true,
            arkret_sdk::ReadReceiptDisclosure::Optional => self.read_receipt_should_send(
                Some(strand.as_str()),
                scope.realm_id().map(|id| id.as_str()),
            ),
        };
        anyhow::ensure!(allowed, "receipt sending is disabled for this scope");
        Ok(())
    }

    pub fn read_receipt_should_display(
        &self,
        strand_id: Option<&str>,
        realm_id: Option<&str>,
    ) -> bool {
        let snapshot = self.load();
        if let Some(fid) = strand_id
            && let Some(value) = snapshot.read_receipt_strand_display_overrides.get(fid)
        {
            return *value;
        }
        if let Some(rid) = realm_id
            && let Some(value) = snapshot.read_receipt_realm_display_overrides.get(rid)
        {
            return *value;
        }
        snapshot.read_receipt_default_display
    }

    pub fn set_notification_kind_enabled(&mut self, kind: impl Into<String>, enabled: bool) {
        self.ensure_cached_loaded();
        self.cached
            .muted_notification_kinds
            .insert(kind.into(), enabled);
        let _ = self.flush();
    }

    pub fn notification_kind_enabled(&self, kind: &str) -> bool {
        self.load()
            .muted_notification_kinds
            .get(kind)
            .copied()
            .unwrap_or(true)
    }

    pub fn notification_dnd_settings(&self) -> Option<crate::notification_rules::DndSettings> {
        self.load().notification_dnd_settings
    }

    pub fn set_notification_dnd_settings(
        &mut self,
        settings: Option<crate::notification_rules::DndSettings>,
    ) {
        self.ensure_cached_loaded();
        self.cached.notification_dnd_settings = settings;
        let _ = self.flush();
    }
}
