use super::*;

pub(crate) fn apply_account_data_entries(
    store: &mut LocalStateStore,
    entries: &[arkret_sdk::Event],
    authority: &arkret_sdk::AccountId,
) -> anyhow::Result<Option<String>> {
    garth::validate_account_data_updates(
        entries,
        &arkret_sdk::ActorId::account(authority.clone()),
    )?;
    let mut synced_theme = None;
    for entry in entries {
        let Some(account_data_key) = entry.payload.get("key").and_then(Value::as_str) else {
            continue;
        };
        if arkret_sdk::notification_inbox_account_data_key_notification_id(account_data_key)
            .is_some()
        {
            store.apply_notification_inbox_event(authority, entry)?;
            continue;
        }
        match crate::sidecar::ingest_sidecar_view_state_account_data(
            store,
            authority,
            account_data_key,
            &entry.payload,
        ) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    "sync engine: ignoring malformed Sidecar view-state account_data: {error}"
                );
                continue;
            }
        }
        // Ak.client.ui_state — theme + avatar pointer.
        if account_data_key == AccountDataKey::CLIENT_UI_STATE {
            if entry.payload.get("tombstone").and_then(Value::as_bool) == Some(true) {
                if let Some(revision) = entry
                    .payload
                    .get("expected_server_revision")
                    .and_then(|v| {
                        arkret_canonical::serde_helpers::replace_expected_int64_decimal::deserialize(
                            v,
                        )
                        .ok()
                    })
                    .and_then(|revision| revision.checked_add(1))
                {
                    crate::account_data::install_navigation_preferences(
                        store,
                        &serde_json::json!({}),
                        revision,
                    );
                }
                continue;
            }
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            ) {
                Ok(content) => {
                    if let Some(revision) = entry
                        .payload
                        .get("expected_server_revision")
                        .and_then(|v| {
                            arkret_canonical::serde_helpers::replace_expected_int64_decimal::deserialize(
                                v,
                            )
                            .ok()
                        })
                        .and_then(|revision| revision.checked_add(1))
                    {
                        crate::account_data::install_navigation_preferences(
                            store, &content, revision,
                        );
                    }
                    let local_theme = store
                        .load_plain_local_data("theme")
                        .unwrap_or_else(|| "system".to_owned());
                    if let Some(remote_theme) =
                        crate::account_data::merge_client_ui_theme(&local_theme, &content)
                    {
                        store.save_plain_local_data("theme", remote_theme.clone());
                        synced_theme = Some(remote_theme);
                    }
                    if let Some(avatar_blob_ref) =
                        crate::account_data::avatar_blob_ref_from_client_ui(&content)
                    {
                        store.save_plain_local_data("avatar_blob_ref", avatar_blob_ref);
                    } else if crate::account_data::avatar_blob_ref_tombstoned_from_client_ui(
                        &content,
                    ) {
                        store.save_plain_local_data("avatar_blob_ref", "");
                    }
                }
                Err(error) => tracing::warn!(
                    "sync engine: ignoring undecryptable ak.client.ui_state: {error}"
                ),
            }
            continue;
        }
        // Ak.account.blocklist — personal block list.
        if account_data_key == AccountDataKey::PRESENCE_VISIBILITY {
            let Some(visibility) = crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .ok()
            .as_ref()
            .and_then(|content| content.get("presence_visibility"))
            .and_then(Value::as_str)
            .and_then(crate::state::PresenceVisibility::parse_wire) else {
                tracing::warn!(
                    "sync engine: ignoring malformed ak.presence.visibility account_data"
                );
                continue;
            };
            store.set_presence_visibility(visibility);
            continue;
        }
        // Ak.presence.preference — manual presence preference
        // (profiles-presence.md §3.6). The server stores only the standard
        // account-data AEAD envelope; decrypt before applying it locally.
        if account_data_key == AccountDataKey::PRESENCE_PREFERENCE {
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .and_then(|content| serde_json::from_value(content).map_err(Into::into))
            {
                Ok(preference) => store.set_presence_preference(preference),
                Err(error) => tracing::warn!(
                    "sync engine: ignoring undecryptable ak.presence.preference: {error}"
                ),
            }
            continue;
        }
        if account_data_key == AccountDataKey::PUSH_RULES {
            if entry.payload.get("tombstone").and_then(Value::as_bool) == Some(true) {
                store.install_verified_push_rules(None)?;
            } else if let Some(rules) = crate::notification_rules::verified_push_rules_update(
                authority,
                std::slice::from_ref(entry),
            ) {
                store.install_verified_push_rules(Some(rules))?;
            }
            continue;
        }
        if account_data_key == AccountDataKey::DND_SCHEDULE {
            if entry.payload.get("tombstone").and_then(Value::as_bool) == Some(true) {
                store.set_notification_dnd_settings(None);
                continue;
            }
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            ) {
                Ok(content) => {
                    let mut current = store.notification_dnd_settings();
                    match chime::apply_dnd_update(&mut current, &content) {
                        Ok(()) => store.set_notification_dnd_settings(current),
                        Err(rejection) => {
                            store.dnd_repair_for = Some(authority.clone());
                            tracing::warn!(
                                code = rejection.wire_code(),
                                "sync engine: ignoring invalid ak.dnd_schedule; retaining the last valid setting"
                            );
                        }
                    }
                }
                Err(error) => {
                    store.dnd_repair_for = Some(authority.clone());
                    tracing::warn!("sync engine: ignoring undecryptable ak.dnd_schedule: {error}")
                }
            }
            continue;
        }
        if account_data_key == AccountDataKey::ACCOUNT_BLOCKLIST {
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .and_then(|content| {
                let payload = crate::account_data::blocklist_payload_from_account_data(&content)
                    .map_err(anyhow::Error::msg)?;
                let accepted: arkret_sdk::AccountDataSetPayload =
                    serde_json::from_value(serde_json::to_value(&entry.payload)?)?;
                accepted.validate().map_err(anyhow::Error::msg)?;
                let revision = accepted
                    .expected_server_revision
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("blocklist accepted revision overflow"))?;
                Ok((revision, payload.entries))
            }) {
                Ok((revision, entries)) => {
                    store.set_client_blocklist(revision, entries);
                }
                Err(error) => {
                    store.invalidate_blocklist_freshness();
                    return Err(
                        error.context("blocklist catch-up cannot commit an undecryptable revision")
                    );
                }
            }
            continue;
        }
        // Ak.contacts.actor.<principal_key> — holder-private global petnames.
        if crate::account_data::principal_key_from_contact_remark_key(account_data_key).is_some() {
            if entry.payload.get("tombstone").and_then(Value::as_bool) == Some(true) {
                match crate::account_data::account_data_namespace_key(authority) {
                    Ok(namespace_key) => {
                        store
                            .remove_contact_remark_by_storage_key(&namespace_key, account_data_key);
                    }
                    Err(error) => tracing::warn!(
                        key = %account_data_key,
                        "sync engine: Contact petname tombstone cannot be applied: {error}",
                    ),
                }
                continue;
            }
            match crate::account_data::decrypt_account_data_entry(
                authority,
                account_data_key,
                &entry.payload,
            )
            .and_then(|content| {
                let remark: crate::account_data::ContactRemark = serde_json::from_value(content)?;
                let namespace_key = crate::account_data::account_data_namespace_key(authority)?;
                remark
                    .validate_for_account_data_key(&namespace_key, account_data_key)
                    .map_err(anyhow::Error::msg)?;
                Ok(remark)
            }) {
                Ok(remark) => {
                    let principal_id = remark.subject.principal_id.to_string();
                    store.set_contact_remark(principal_id, remark);
                }
                Err(error) => {
                    tracing::warn!(
                        key = %account_data_key,
                        "sync engine: ignoring malformed Contact petname: {error}",
                    );
                }
            }
            continue;
        }
        // Ak.contacts.realm.<realm_id> — actor-private Realm remarks.
        let Some(realm_id) = crate::account_data::realm_id_from_realm_remark_key(account_data_key)
        else {
            continue;
        };
        match crate::account_data::decrypt_account_data_entry(
            authority,
            account_data_key,
            &entry.payload,
        )
        .and_then(|content| serde_json::from_value(content).map_err(Into::into))
        {
            Ok(remark) => store.set_realm_remark(realm_id.to_owned(), remark),
            Err(error) => {
                tracing::warn!(
                    "sync engine: ignoring malformed Realm remark for {realm_id}: {error}",
                );
            }
        }
    }
    Ok(synced_theme)
}

pub(super) fn apply_account_frame_payload(
    store: &mut LocalStateStore,
    response: &AccountFrameStep,
    ctx: &SyncEngineContext,
) -> anyhow::Result<(Option<String>, bool)> {
    let mut realm_projection_changed = false;
    // Account-frame validation checks shape, not the Realm authority chain.
    // Its committed rows cannot seed historical Agent signer evidence until
    // they cross a fresh `apply_verified_scan` boundary.
    // Apply explicit Realm deltas; baseline completion is reconciled separately
    // by the demand-sync reducer.
    for (id, body) in &response.step.realm_projections {
        let id = id.as_str();
        if !realm_projection_is_durable(body) {
            continue;
        }
        // The live epoch represents the durable Realm projection as a
        // whole, not only events understood by one product surface.
        // Summary/member/state-only deltas must invalidate durable
        // consumers just as timeline events do.
        realm_projection_changed = true;
        // Typed current rows and baseline progress are owned by the durable
        // current index, which installed this frame before the projection is
        // folded. Account records keep no second copy of either.
        let mut body = body.clone();
        if let Some(object) = body.as_object_mut() {
            object.remove("current");
            object.remove("baseline");
        }
        let existing = store.realm_tree_projection(id);
        // Explicit removals override pagination. A member omitted from a
        // partial page for any other reason retains its last verified card.
        if let Some(changes) = body
            .get(garth::projection::MEMBER_ROSTER_CURRENT_CHANGES)
            .and_then(serde_json::Value::as_array)
        {
            for change in changes {
                if matches!(change["membership"].as_str(), Some("leave" | "ban"))
                    && let Ok(actor) =
                        serde_json::from_value::<arkret_sdk::ActorId>(change["actor_id"].clone())
                {
                    store.remove_member_identity(id, &actor);
                }
            }
        }
        garth::projection::merge_member_roster_current_changes(existing.as_ref(), &mut body)?;
        let frame = RealmProjectionFrame::Incremental(&body);
        let projection = reconcile_realm_projection(existing.as_ref(), frame);
        store.save_realm_tree_projection(id.to_owned(), projection.clone());
        // Collaboration role is installed from the verified genesis Commit.
        // Optional window-start display metadata cannot authorize MLS routing.
        let _ = ingest_message_events_from_projection(store, id, &projection);
        // Fold the discussion timeline into `raw_operations` too so the
        // card-detail Discussion tab renders local-first instead of
        // refetching + redecrypting the realm on every open.
        // Reconcile disclosure and invalidate stale plaintext before rendering.
        ingest_member_identity_events_from_projection(store, id, &projection);
    }
    let synced_theme = apply_account_data(store, response, &ctx.account.authority)?;
    store.apply_station_cas_account_data(&response.station_cas_account_data());
    // Fold holder-private delivery cells before Realm membership
    // adjudicates the inbox. If a frame carries both an older full
    // invite-delivery cell and membership=`join`, the joined roster
    // is authoritative for the final notification projection and
    // must not let the stale delivery re-add the invite afterward.
    store.ingest_recipient_page(response.to_device())?;
    apply_notification_projection(
        store,
        response,
        &arkret_sdk::ActorId::account(ctx.account.authority.clone()),
    )?;

    for (realm, entry) in &response.step.realm_entries {
        store.evict_redacted_material(
            realm.as_str(),
            entry.committed_events.iter().flatten(),
            entry
                .current
                .as_ref()
                .map_or(&[], |current| current.entries.as_slice()),
        )?;
    }
    Ok((synced_theme, realm_projection_changed))
}
