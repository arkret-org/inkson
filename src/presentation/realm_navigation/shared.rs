//! Realm-governed flat Chat defaults, separate from holder-private ordering.
use arkret_sdk::{CurrentSelector, CurrentState, Strand, StrandPatchPayload};
use serde_json::Value;

use super::*;

pub(crate) fn append_rank(
    store: &crate::state::LocalStateStore,
    realm: &str,
) -> anyhow::Result<String> {
    let mut keys = Vec::new();
    if let Some(view) = store.current_product_view()
        && let Some(entries) = view.entries_for(realm)
    {
        for row in entries {
            let CurrentState::Value {
                selector: CurrentSelector::Strand { .. },
                value,
                ..
            } = row
            else {
                continue;
            };
            if let Ok(chat) = serde_json::from_value::<Strand>(value.clone())
                && chat.is_active_chat()
            {
                keys.push(chat.chat_order_key()?);
            }
        }
    }
    store.with_unoverlaid_account_fields(|snapshot| {
        for record in &snapshot.raw_operations {
            if record.realm_id.as_deref() == Some(realm)
                && record.payload.get("kind").and_then(Value::as_str) == Some("ak.strand.create")
                && matches!(
                    record.payload.get("write_state").and_then(Value::as_str),
                    Some("optimistic" | "queued" | "submitting" | "submitted")
                )
                && let Some(rank) = record
                    .payload
                    .pointer("/body/object/chat_rank")
                    .or_else(|| record.payload.pointer("/object/chat_rank"))
                    .and_then(Value::as_str)
            {
                keys.push(rank.to_owned());
            }
        }
    });
    Ok(arkret_sdk::rank_between(
        keys.iter().max().map(String::as_str),
        None,
    )?)
}

fn current_rows(
    store: &crate::state::LocalStateStore,
    realm: &str,
    baseline: &BTreeMap<String, CurrentState>,
) -> BTreeMap<String, CurrentState> {
    let mut rows = baseline.clone();
    if let Some(view) = store.current_product_view()
        && let Some(entries) = view.entries_for(realm)
    {
        for row in entries {
            let CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                revision,
                source_stream_ref,
                ..
            } = row
            else {
                continue;
            };
            if let Some(CurrentState::Value {
                revision: old,
                source_stream_ref: old_stream,
                ..
            }) = rows.get(strand_id.as_str())
                && source_stream_ref == old_stream
                && revision.stream_position >= old.stream_position
            {
                rows.insert(strand_id.to_string(), row.clone());
            }
        }
    }
    rows
}

fn pending_rank(payload: &Value, row: &CurrentState) -> bool {
    match payload.get("write_state").and_then(Value::as_str) {
        Some("optimistic" | "queued" | "submitting" | "submitted") => true,
        Some("accepted" | "synced" | "effective" | "committed") => {
            let Some(marker) = payload.get("card_display_commit") else {
                return false;
            };
            let (Some(stream), Some(position)) = (
                marker.get("stream_ref"),
                marker
                    .pointer("/revision/stream_position")
                    .and_then(Value::as_u64),
            ) else {
                return false;
            };
            let CurrentState::Value {
                source_stream_ref,
                revision,
                ..
            } = row;
            serde_json::to_value(source_stream_ref).ok().as_ref() == Some(stream)
                && revision.stream_position < position
        }
        _ => false,
    }
}

pub(crate) fn unsettled_targets(
    store: &crate::state::LocalStateStore,
    realm: &str,
    baseline: &BTreeMap<String, CurrentState>,
) -> std::collections::BTreeSet<String> {
    let rows = current_rows(store, realm, baseline);
    store.with_unoverlaid_account_fields(|snapshot| {
        snapshot
            .raw_operations
            .iter()
            .filter_map(|record| {
                if record.realm_id.as_deref() != Some(realm)
                    || record.payload.get("kind").and_then(Value::as_str)
                        != Some("ak.strand.update")
                {
                    return None;
                }
                let body: StrandPatchPayload =
                    serde_json::from_value(record.payload.get("body")?.clone()).ok()?;
                if !body
                    .patch
                    .iter()
                    .any(|(path, _)| path.as_str() == "chat_rank")
                {
                    return None;
                }
                let row = rows.get(body.strand_id.as_str())?;
                pending_rank(&record.payload, row).then(|| body.strand_id.to_string())
            })
            .collect()
    })
}

fn rank_keys(
    store: &crate::state::LocalStateStore,
    realm: &str,
    rows: &BTreeMap<String, CurrentState>,
) -> BTreeMap<String, String> {
    let mut chats: BTreeMap<String, Strand> = rows
        .iter()
        .filter_map(|(id, row)| {
            let CurrentState::Value { value, .. } = row;
            let chat: Strand = serde_json::from_value(value.clone()).ok()?;
            (chat.realm_id.as_str() == realm && chat.is_active_chat()).then(|| (id.clone(), chat))
        })
        .collect();
    store.with_unoverlaid_account_fields(|snapshot| {
        let mut operations: Vec<_> = snapshot
            .raw_operations
            .iter()
            .filter(|record| {
                record.realm_id.as_deref() == Some(realm)
                    && record.payload.get("kind").and_then(Value::as_str)
                        == Some("ak.strand.update")
                    && record.payload.pointer("/body/patch/chat_rank").is_some()
            })
            .collect();
        operations.sort_by_key(|record| {
            (
                !matches!(
                    record.payload.get("write_state").and_then(Value::as_str),
                    Some("accepted" | "synced" | "effective" | "committed")
                ),
                record
                    .payload
                    .pointer("/card_display_commit/revision/stream_position")
                    .and_then(Value::as_u64)
                    .unwrap_or_default(),
                record.received_at,
                record.operation_id.clone(),
            )
        });
        for record in operations {
            if record.payload.get("kind").and_then(Value::as_str) != Some("ak.strand.update") {
                continue;
            }
            let Some(body) = record.payload.get("body") else {
                continue;
            };
            let Ok(body) = serde_json::from_value::<StrandPatchPayload>(body.clone()) else {
                continue;
            };
            if body.validate().is_err() {
                continue;
            }
            let Some(row) = rows.get(body.strand_id.as_str()) else {
                continue;
            };
            if !pending_rank(&record.payload, row) {
                continue;
            }
            let Some(chat) = chats.get_mut(body.strand_id.as_str()) else {
                continue;
            };
            for (_, op) in body
                .patch
                .iter()
                .filter(|(path, _)| path.as_str() == "chat_rank")
            {
                chat.chat_rank = op.value().and_then(Value::as_str).map(str::to_owned);
            }
        }
    });
    chats
        .into_iter()
        .filter_map(|(id, chat)| chat.chat_order_key().ok().map(|key| (id, key)))
        .collect()
}

pub(crate) fn ordered_chats(
    store: &crate::state::LocalStateStore,
    realm: &str,
    baseline: &BTreeMap<String, CurrentState>,
    mut entries: Vec<NavigationEntry>,
) -> Vec<NavigationEntry> {
    let rows = current_rows(store, realm, baseline);
    let keys = rank_keys(store, realm, &rows);
    entries.retain(|entry| keys.contains_key(&entry.id));
    entries.sort_by_key(|entry| {
        (
            keys.get(&entry.id).cloned().unwrap_or_default(),
            entry.id.clone(),
        )
    });
    entries
}

fn drop_rank(
    entries: &[NavigationEntry],
    keys: &BTreeMap<String, String>,
    moved: &str,
    target: &str,
    after: bool,
) -> anyhow::Result<Option<String>> {
    let previous: Vec<_> = entries.iter().map(|entry| entry.id.as_str()).collect();
    anyhow::ensure!(
        moved != target && previous.contains(&moved),
        "Invalid Chat order target"
    );
    let mut next = previous.clone();
    next.retain(|id| *id != moved);
    let at = next
        .iter()
        .position(|id| *id == target)
        .ok_or_else(|| anyhow::anyhow!("Chat order target is no longer visible"))?
        + usize::from(after);
    next.insert(at, moved);
    if next == previous {
        return Ok(None);
    }
    let left = at
        .checked_sub(1)
        .and_then(|index| keys.get(next[index]))
        .map(String::as_str);
    let right = next
        .get(at + 1)
        .and_then(|id| keys.get(*id))
        .map(String::as_str);
    let rank = arkret_sdk::rank_between(left, right)?;
    anyhow::ensure!(
        left.is_none_or(|left| left < rank.as_str())
            && right.is_none_or(|right| rank.as_str() < right),
        "Adjust adjacent Chats before retrying this move"
    );
    Ok(Some(rank))
}

pub(crate) fn move_default(
    app: Rc<InksonContext>,
    realm: String,
    baseline: BTreeMap<String, CurrentState>,
    entries: Vec<NavigationEntry>,
    moved: &str,
    target: &str,
    after: bool,
    busy: Cage<bool>,
    status: Cage<String>,
) {
    if busy.get_untracked() {
        return;
    }
    let Some(account) = app.active_account.get_untracked() else {
        return;
    };
    let generation = app.session_generation.get_untracked();
    let prepared = app.state_store.read(|store| -> anyhow::Result<_> {
        anyhow::ensure!(
            !store.current_reset_required() && !store.account_scope_read_denied(&realm),
            "Chat current is unavailable"
        );
        let rows = current_rows(store, &realm, &baseline);
        let keys = rank_keys(store, &realm, &rows);
        let Some(rank) = drop_rank(&entries, &keys, moved, target, after)? else {
            return Ok(None);
        };
        let CurrentState::Value { value, .. } = rows
            .get(moved)
            .ok_or_else(|| anyhow::anyhow!("Chat current is unavailable"))?;
        let hash = arkret_sdk::Hash::new(arkret_sdk::canonical::sha256_digest(
            arkret_sdk::canonical::canonical_json_bytes(value)?,
        ))?;
        let body =
            StrandPatchPayload::for_chat_rank(arkret_sdk::StrandId::new(moved)?, Some(rank), hash)?;
        body.validate_chat_rank_update(value)?;
        let builder =
            crate::operation::TypedOperationBuilder::new::<arkret_sdk::event_spec::StrandUpdate>(
                &realm,
                account.authority.principal_id.as_str(),
                body.clone(),
            )
            .target_ref(moved);
        let operation = if let Some(context) = store.direct_structure_context(
            &realm,
            &arkret_sdk::ActorId::account(account.authority.clone()),
        ) {
            let intent = crate::mls::direct_binding::participant_authoring_intent(
                builder.intent()?,
                context.authority_source,
                &context.authority_event_ref,
            )?;
            crate::operation::LocalOperation::new(intent)
        } else {
            builder.build_sdk_event("inkson")?
        };
        Ok(Some((operation, body)))
    });
    let (operation, body) = match prepared {
        Ok(Some(value)) => value,
        Ok(None) => return,
        Err(error) => {
            status.revise(|value| *value = error.to_string());
            return;
        }
    };
    busy.revise(|value| *value = true);
    status.revise(String::clear);
    // LocalOperation owns the standard ActiveWrite guard. Publish the drop
    // before any network await; interrupted unsigned drafts are reconciled by
    // the existing outbound recovery path rather than becoming shared facts.
    let id = operation.local_operation_id().to_string();
    app.state_store.write(|store| {
        store.upsert_outbound_draft(
            id.clone(),
            Some(realm.clone()),
            serde_json::json!({
                "kind":"ak.strand.update","body":&body,"write_state":"optimistic","operation_id":&id
            }),
        )
    });
    let revision = app.state_store.revision();
    app.state_revision.revise(|value| *value = revision);
    let base = app.base_url.get_untracked();
    let token = app.token.get_untracked();
    let task_owner = app.clone();
    let _ = task_owner.spawn(async move {
        let result = async {
            crate::transport::auth::with_authed_sdk_client(&base, token.clone(), |http| {
                let body = body.clone();
                let account = account.clone();
                let realm = realm.clone();
                async move {
                    let resource = arkret_sdk::WireResourceSelector::strand(
                        arkret_sdk::RealmId::new(realm)?,
                        body.strand_id,
                    );
                    let decision = crate::transport::realm_read::authz_check_resource(
                        &http,
                        account.authority.principal_id.as_str(),
                        "ak.strand.update",
                        Some(resource),
                    )
                    .await?;
                    anyhow::ensure!(
                        crate::transport::realm_read::authz_allowed(&decision),
                        "You cannot change this Chat's Realm default order"
                    );
                    Ok(())
                }
            })
            .await
            .map_err(|error| anyhow::anyhow!(error.display()))?;
            anyhow::ensure!(
                app.session_matches(generation, &Some(account.clone())),
                "Chat order session changed"
            );
            let barrier = app.state_store.read(|store| store.begin_durable_flush())?;
            barrier.wait().await?;
            let api = crate::transport::auth::authed_api_with_sync(&base, token, None)?;
            let result = api
                .event_submitter()?
                .with_state_store(app.state_store.handle())
                .with_authority(account.authority.clone())
                .submit_sdk_event(&operation)
                .await?;
            anyhow::ensure!(
                app.session_matches(generation, &Some(account.clone())),
                "Chat order session changed"
            );
            if let Some(commit) = result.commit.as_ref() {
                app.state_store.write(|store| {
                    store.update_raw_operation_write_state(
                        &id,
                        "accepted",
                        Some(result.event_id.clone()),
                        None,
                    );
                    store.record_card_display_commit(&id, commit);
                });
            } else if let Some(reason) = result.rejection_reason_code {
                anyhow::bail!(reason)
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if !app.session_matches(generation, &Some(account)) {
            return;
        }
        if let Err(error) = result {
            app.state_store.write(|store| {
                store.update_raw_operation_write_state(&id, "failed", None, Some(error.to_string()))
            });
            status.revise(|value| *value = error.to_string());
        }
        let revision = app.state_store.revision();
        app.state_revision.revise(|value| *value = revision);
        busy.revise(|value| *value = false);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepted_chat_rank_waits_for_its_target_current_revision() {
        let token = "ASOv-EoZPg5yuM1Pv__u1K8vD3Q9342GxwoWmkKwjqOn";
        let stream = serde_json::json!({"kind":"realm","realm_id":format!("ak:realm:{token}")});
        let row = CurrentState::Value {
            selector: CurrentSelector::Strand {
                strand_id: arkret_sdk::StrandId::new(format!("ak:strand:{token}")).unwrap(),
            },
            source_stream_ref: serde_json::from_value(stream.clone()).unwrap(),
            revision: arkret_sdk::CurrentRevision {
                commit_id: arkret_sdk::RealmCommitId::from_digest([5; 32]),
                stream_position: 5,
            },
            value: serde_json::json!({}),
        };
        let accepted = serde_json::json!({"write_state":"accepted","card_display_commit":{"stream_ref":stream,"revision":{"stream_position":6}}});
        assert!(pending_rank(&accepted, &row));
        let mut current = row.clone();
        let CurrentState::Value { revision, .. } = &mut current;
        revision.stream_position = 6;
        assert!(!pending_rank(&accepted, &current));
        assert!(!pending_rank(
            &serde_json::json!({"write_state":"accepted"}),
            &row
        ));
        assert!(!pending_rank(
            &serde_json::json!({"write_state":"failed"}),
            &row
        ));
        assert!(pending_rank(
            &serde_json::json!({"write_state":"submitting"}),
            &row
        ));
    }
}
