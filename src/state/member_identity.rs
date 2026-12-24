use arkret_wire::event_kind_str;

use super::*;

impl LocalStateStore {
    pub(crate) fn remove_member_identity(&mut self, realm: &str, actor: &arkret_sdk::ActorId) {
        self.ensure_cached_loaded();
        if let Some(old) = self
            .cached
            .member_identity_events
            .get_mut(realm)
            .and_then(|cache| cache.remove(&actor.to_string()))
        {
            if let Some(subject) = old.first().and_then(|row| {
                serde_json::from_value::<arkret_sdk::AccountId>(row["subject_account_id"].clone())
                    .ok()
            }) {
                self.cached
                    .member_handle_cache
                    .remove(&member_handle_cache_key(&subject, Some(realm)));
            }
            let _ = self.flush();
        }
    }

    /// Reconcile only roster-bearing projections. Partial pages never imply removals.
    pub(crate) fn reconcile_member_identities(&mut self, realm: &str, projection: &Value) {
        if projection.get("member_roster_entries").is_none() {
            return;
        }
        self.ensure_cached_loaded();
        let entries =
            crate::state::realm_membership::validated_realm_roster_entries(Some(projection));
        let mut cache = self
            .cached
            .member_identity_events
            .get(realm)
            .cloned()
            .unwrap_or_default();
        let previous = cache.clone();
        if projection
            .get("member_roster_entries_limited")
            .and_then(Value::as_bool)
            != Some(true)
        {
            cache.clear();
        }
        for entry in entries {
            let key = entry.actor_id.to_string();
            cache.remove(&key);
            let (Some(subject), Some(digest)) = (
                &entry.subject_account_id,
                &entry.member_display_state_digest,
            ) else {
                continue;
            };
            let original = if let Some(events) = entry.identity_events.as_deref() {
                events.first().cloned()
            } else {
                let Some(id) = entry.identity_event_ids.first() else {
                    continue;
                };
                previous
                    .get(&key)
                    .and_then(|rows| rows.first())
                    .filter(|row| {
                        row["subject_account_id"] == serde_json::json!(subject)
                            && row["member_display_state_digest"] == digest.as_str()
                            && row["event"]["event_id"] == id.as_str()
                    })
                    .and_then(|row| serde_json::from_value(row["event"].clone()).ok())
            };
            let Some(event) = original else { continue };
            if !verified_identity_event(realm, &entry.actor_id, subject, &event) {
                continue;
            }
            let bucket = cache.entry(key).or_default();
            bucket.push(serde_json::json!({
                "subject_account_id": subject, "member_display_state_digest": digest, "event": event
            }));
        }
        for (key, old) in &previous {
            if cache.get(key) != Some(old) {
                if let Some(subject) = old.first().and_then(|row| {
                    serde_json::from_value::<arkret_sdk::AccountId>(
                        row["subject_account_id"].clone(),
                    )
                    .ok()
                }) {
                    self.cached
                        .member_handle_cache
                        .remove(&member_handle_cache_key(&subject, Some(realm)));
                }
            }
        }
        self.cached
            .member_identity_events
            .insert(realm.to_owned(), cache);
        let _ = self.flush();
    }

    /// MID-3 — return the resolved [`arkret_sdk::MemberIdentity`]
    /// for `(realm_id, actor_id)`, or `None` when no plaintext identity
    /// has been observed (decryption pending or no events ingested
    /// yet). UI surfaces SHOULD fall back to a muted placeholder when
    /// [`is_member_decryption_pending`] returns `true`, and to the
    /// compact DID otherwise.
    pub fn resolved_member_identity(
        &self,
        realm_id: &str,
        actor_id: &arkret_sdk::ActorId,
    ) -> Option<arkret_sdk::MemberIdentity> {
        let envelopes = self.member_identity_envelopes(realm_id, actor_id);
        if envelopes.is_empty() {
            return None;
        }
        let mut store = crate::identity::member_identity_store::MemberIdentityStore::new();
        store.ingest_inline(realm_id, actor_id, &envelopes);
        store.current_identity(realm_id, actor_id)
    }

    /// Return a fresh cached primary handle lookup for a subject in a Realm
    /// display context. `Some(entry)` with `entry.primary_handle == None` is
    /// a fresh negative cache entry; callers should not immediately re-query.
    ///
    /// The subject is the exact `AccountId`; `discovery/discovery-directory.md`
    /// forbids merging the same principal's other Station account, so there is
    /// no principal-only lookup form.
    pub fn cached_member_handle_lookup(
        &self,
        subject_account_id: &arkret_sdk::AccountId,
        realm_id: Option<&str>,
        member_display_state_digest: Option<&str>,
    ) -> Option<MemberHandleCacheEntry> {
        if subject_account_id.validate().is_err() {
            return None;
        }
        let state = self.load();
        let key = member_handle_cache_key(subject_account_id, realm_id);
        let entry = state.member_handle_cache.get(&key)?;
        if entry.cache_expires_at <= arkret_canonical::Timestamp::now() {
            return None;
        }
        if let Some(expected) = member_display_state_digest
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match entry.member_display_state_digest.as_deref() {
                Some(cached) if cached == expected => {}
                _ => return None,
            }
        }
        Some(entry.clone())
    }

    /// Save a display-only handle result. The cache TTL
    /// is capped at one hour, and additionally capped by the earliest visible
    /// claim expiry when the response supplies one. Empty results use a short
    /// negative-cache TTL so a render loop does not hammer the Directory.
    pub fn save_member_handle_lookup(
        &mut self,
        subject_account_id: &arkret_sdk::AccountId,
        realm_id: Option<String>,
        member_display_state_digest: Option<String>,
        primary_handle: Option<String>,
        claims_count: usize,
        evaluated_at: Option<Timestamp>,
        earliest_claim_expires_at: Option<Timestamp>,
    ) {
        self.ensure_cached_loaded();
        if subject_account_id.validate().is_err() {
            return;
        }
        let realm_id = realm_id
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let primary_handle = primary_handle.and_then(|value| {
            crate::identity::handle::parse_user_handle(&value).map(|h| h.display)
        });
        let now = arkret_canonical::Timestamp::now();
        let ttl = if primary_handle.is_some() || claims_count > 0 {
            MEMBER_HANDLE_CACHE_TTL_SECONDS
        } else {
            MEMBER_HANDLE_NEGATIVE_CACHE_TTL_SECONDS
        };
        let mut cache_expires_at = now + jiff::SignedDuration::from_secs(ttl);
        if let Some(claim_expiry) = earliest_claim_expires_at
            && claim_expiry > now
            && claim_expiry < cache_expires_at
        {
            cache_expires_at = claim_expiry;
        }
        let entry = MemberHandleCacheEntry {
            subject_account_id: subject_account_id.clone(),
            realm_id: realm_id.clone(),
            primary_handle,
            claims_count,
            fetched_at: now,
            evaluated_at,
            cache_expires_at,
            member_display_state_digest: member_display_state_digest
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
        };
        let key = member_handle_cache_key(subject_account_id, realm_id.as_deref());
        self.cached.member_handle_cache.insert(key, entry);
        let _ = self.flush();
    }

    fn member_identity_envelopes(
        &self,
        realm_id: &str,
        actor_id: &arkret_sdk::ActorId,
    ) -> Vec<Value> {
        self.cached
            .member_identity_events
            .get(realm_id)
            .and_then(|by_actor| by_actor.get(&actor_id.to_string()))
            .cloned()
            .unwrap_or_default()
            .into_inner()
            .into_iter()
            .filter_map(|row| row.get("event").cloned())
            .collect()
    }
}

fn verified_identity_event(
    realm: &str,
    actor: &arkret_sdk::ActorId,
    subject: &arkret_sdk::AccountId,
    event: &arkret_wire::Event,
) -> bool {
    if &event.actor_id != actor
        || event.kind.as_str() != event_kind_str::MEMBER_IDENTITY_UPDATE
        || !event.realm_id().is_some_and(|id| id.as_str() == realm)
    {
        return false;
    }
    let Ok(suite) = event.event_id.event_digest().digest_suite() else {
        return false;
    };
    let Ok(Some(producer)) = event.verify_producer_proof_self_consistency(suite) else {
        return false;
    };
    if &producer.account_id != subject
        || event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .is_err()
    {
        return false;
    }
    let crate::identity::device_directory::CacheLookup::Hit(key) =
        crate::identity::device_directory::cached_device_signing_key(
            &actor.to_string(),
            producer.device_id.as_str(),
        )
    else {
        return false;
    };
    if arkret_signatures::verify_event_producer_proof(event, &key, suite).is_err() {
        return false;
    }
    let mut verified = crate::identity::member_identity_store::MemberIdentityStore::new();
    verified.ingest_inline(realm, actor, &[serde_json::json!(event)]);
    verified
        .current_identity(realm, actor)
        .is_some_and(|identity| identity.subject_actor_id.as_account_id() == Some(subject))
}

#[cfg(test)]
mod roster_tests {
    use super::*;

    #[test]
    fn withdrawal_invalid_original_and_changed_reference_evict_old_plaintext() {
        let actor =
            crate::mls_api_helpers::local_account_actor_id("did:web:withdrawal.example").unwrap();
        let realm = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
        let subject = actor.as_account_id().unwrap();
        let old = serde_json::json!({
            "subject_account_id":subject, "member_display_state_digest":format!("sha256:{}", "a".repeat(64)),
            "event":{"event_id":"ak:event:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","payload":{"display_name":"old"}}
        });
        for members in [
            serde_json::json!([]),
            serde_json::json!([{"actor_id":actor,"membership":"join"}]),
            serde_json::json!([{"actor_id":actor,"membership":"join","subject_account_id":subject,
                "member_display_state_digest":format!("sha256:{}", "b".repeat(64)),
                "identity_event_ids":["ak:event:Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]}]),
            serde_json::json!([{"actor_id":actor,"membership":"join","subject_account_id":subject,
                "member_display_state_digest":format!("sha256:{}", "b".repeat(64)),
                "identity_events":[{"payload":{"encrypted_payload":{}}}]}]),
        ] {
            let mut store = LocalStateStore::default();
            store.ensure_cached_loaded();
            store
                .cached
                .member_identity_events
                .entry(realm.to_owned())
                .or_default()
                .insert(actor.to_string(), vec![old.clone()].into());
            store.reconcile_member_identities(
                realm,
                &serde_json::json!({"member_roster_entries":members}),
            );
            assert!(store.cached.member_identity_events[realm].is_empty());
        }
    }
}
