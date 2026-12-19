use super::*;

#[derive(Clone, PartialEq)]
pub(super) struct TimelineProjectionBasis {
    state: ClientLocalState,
    current: Option<crate::current_projection::RealmCurrentView>,
    historical_content_revision: u64,
}

/// Project the member's display copy after decryption and revision folding.
pub(super) fn project_member_rows(
    store: &LocalStateStore,
    account: &arkret_sdk::AccountId,
    realm: &str,
    rows: &mut Vec<ChatMessage>,
    now: arkret_canonical::Timestamp,
) -> Option<arkret_canonical::Timestamp> {
    if let Ok(realm_id) = arkret_sdk::RealmId::new(realm) {
        use arkret_event_draft::EventContentEnvelopesExt as _;
        let scope = arkret_sdk::ScopeRef::realm(realm_id);
        if store.roster_history_frozen(&scope, None) {
            let originals = store
                .encrypted_originals_for(realm)
                .into_iter()
                .map(|event| (event.event_id.clone(), event))
                .collect::<std::collections::BTreeMap<_, _>>();
            for row in rows
                .iter_mut()
                .filter(|row| !row.pending && !row.failed && !row.redacted)
            {
                let disputed = row
                    .protocol_content
                    .as_ref()
                    .and_then(|content| originals.get(&content.source))
                    .and_then(|event| event.event_content_envelopes().ok())
                    .is_none_or(|slots| {
                        slots.iter().any(|slot| {
                            store.roster_history_frozen(
                                &scope,
                                Some(slot.envelope.encryption_context.epoch()),
                            )
                        })
                    });
                if disputed {
                    row.body.clear();
                    row.revisions.clear();
                    row.protocol_content = None;
                    row.mentions.clear();
                    row.crypto_state = MessageCryptoState::KeyMissing;
                }
            }
        }
    }
    let Some(cut) = store.member_read_grants(account, realm) else {
        rows.clear();
        return None;
    };
    if !cut.has_sensitive_rules() {
        return None;
    }
    let actor = arkret_sdk::ActorId::account(account.clone());
    let mut deadline = None;
    rows.retain_mut(|row| {
        if row.realm_id != realm {
            return false;
        }
        let Ok(realm_id) = arkret_sdk::RealmId::new(realm) else {
            return false;
        };
        let Some(message) = row
            .protocol_message_id
            .as_deref()
            .and_then(|id| arkret_sdk::MessageId::new(id).ok())
        else {
            return false;
        };
        let Ok(strand) = arkret_sdk::StrandId::new(row.strand_id.as_str()) else {
            return false;
        };
        let mut targets = vec![arkret_wire::WireResourceSelector::strand(
            realm_id.clone(),
            strand,
        )];
        let mut target = arkret_wire::WireResourceSelector::realm(realm_id.clone());
        target.kind = arkret_wire::ResourceSelectorKind::Message;
        target.message_id = Some(message.clone());
        targets.push(target);
        let mut events = vec![message.event_id()];
        if let Some(source) = &row.revision_source {
            let Ok(id) = arkret_sdk::EventId::from_event_digest(source) else {
                return false;
            };
            events.push(id);
        }
        if let Some(original) = &row.protocol_content {
            events.push(original.source.clone());
        }
        for id in events {
            let mut target = arkret_wire::WireResourceSelector::realm(realm_id.clone());
            target.kind = arkret_wire::ResourceSelectorKind::Event;
            target.event_id = Some(id);
            targets.push(target);
        }
        let Ok(fields) = cut.fields_for_targets(&actor, &realm_id, targets, now, &mut deadline)
        else {
            return false;
        };
        // The folded history retains plaintext but lacks per-version source IDs.
        row.revisions.clear();
        if fields.is_empty() {
            return true;
        }
        // Polls and rich attachments have separate display assets. Suppress
        // their row unless the protected display is provably a text block.
        if row.protocol_content.as_ref().is_none_or(|source| {
            source.content.kind.as_str() != "ak.content.text" || !source.content.parts.is_empty()
        }) {
            return false;
        }
        if !fields.paths().all(|path| {
            matches!(
                path,
                "content"
                    | "content.body"
                    | "body"
                    | "encrypted_content"
                    | "new_content"
                    | "new_content.body"
            )
        }) {
            return false;
        }
        let mut body = Value::String(std::mem::take(&mut row.body));
        let keep = [
            "body",
            "content.body",
            "new_content.body",
            "encrypted_content",
        ]
        .into_iter()
        .all(|path| fields.project(path, &mut body));
        row.body = if keep {
            body.as_str().unwrap_or_default().to_owned()
        } else {
            String::new()
        };
        row.protocol_content = None;
        row.content_format = None;
        row.mentions.clear();
        row.error = None;
        true
    });
    deadline
}

#[cfg(test)]
thread_local! {
    pub(super) static WEAVE_HEAD_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static ORDINARY_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn ordinary_timeline_projection(
    scope: &Scope,
    state_store: crate::presentation::SharedStateStore,
    basis: Bond<TimelineProjectionBasis>,
    messages: Cage<Vec<ChatMessage>>,
    principal: String,
    authority: arkret_sdk::AccountId,
    device: arkret_sdk::DeviceId,
    evidence_epoch: u64,
) -> Bond<Vec<ChatMessage>> {
    scope.bond(move || {
        let _ = evidence_epoch;
        #[cfg(test)]
        ORDINARY_BUILDS.with(|count| count.set(count.get() + 1));
        let rows = messages.get();
        let snapshot = basis.get();
        state_store.read(|store| {
            let identity = Some((&authority, principal.as_str(), &device));
            let mut folded = fold_local_state_into_chat_messages_with_sidecar(
                verified_scope_timeline_seed(&rows),
                &snapshot.state,
                Some(store),
                identity,
            );
            merge_chat_messages(
                &mut folded,
                chat_messages_from_sync_realms_with_sidecar(
                    &snapshot.state.realm_tree_projections,
                    Some(store),
                    identity,
                ),
            );
            #[cfg(all(target_arch = "wasm32", feature = "wasm-localstorage-secrets-test"))]
            {
                let count = |state: &ClientLocalState| {
                    state
                        .raw_operations
                        .iter()
                        .filter(|record| {
                            message_candidates(&record.payload)
                                .iter()
                                .any(|candidate| message_kind_is_create(candidate))
                        })
                        .count()
                };
                tracing::warn!(
                    raw_message_rows = count(&snapshot.state),
                    live_raw_message_rows = count(&store.load()),
                    projected_message_rows = folded.len(),
                    "Ordinary timeline projection inputs observed"
                );
            }
            position_local_timeline_rows(folded)
        })
    })
}

/// Disposable content inputs exclude cursors and unrelated delivery bookkeeping.
pub(super) fn timeline_projection_basis(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
) -> Bond<TimelineProjectionBasis> {
    let read_context = context.clone();
    let read = move || {
        read_context.state_store.read(|store| {
            let mut state = store.load();
            state.sync_cursor = None;
            state.commit_stream_cursors.clear();
            state.device_message_cursors.clear();
            state.client_core_pending_deliveries.clear();
            state.client_core_next_delivery_id = 0;
            state.client_core_seen_event_ids.clear();
            state.presence_projection.clear();
            state.notification_projection.clear();
            state.notification_client_state.clear();
            state.read_cursors.clear();
            TimelineProjectionBasis {
                state,
                current: store.current_product_view(),
                historical_content_revision: store.historical_content_rosters.revision(),
            }
        })
    };
    let published = scope.cage(read());
    scope.effect(move || {
        let _ = context.realm_live_epoch.get();
        let _ = context.state_revision.get();
        let next = read();
        if published.get_untracked() != next {
            published.revise(|value| *value = next);
        }
    });
    scope.bond(move || published.get())
}

/// Merge display heads only: neither wall clocks nor Event IDs may reverse the
/// accepted order within an ordinary or native Sidecar stream. Explicit source
/// anchors remain lower bounds, rather than pinning every private row forever
/// behind future ordinary messages.
pub(super) fn interleave_private_timeline_rows(
    rows: Vec<ChatMessage>,
    projections: &std::collections::BTreeMap<String, &arkret_sdk::SidecarExchangeProjection>,
) -> Vec<ChatMessage> {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    let mut ordinary = VecDeque::new();
    let mut private = BTreeMap::<String, VecDeque<ChatMessage>>::new();
    for row in rows {
        if let Some(projection) = projections.get(&row.id) {
            private
                .entry(projection.realm_id.to_string())
                .or_default()
                .push_back(row);
        } else {
            ordinary.push_back(row);
        }
    }
    let mut shown_source_ids = BTreeSet::new();
    let mut available = BTreeSet::new();
    let mut blocked = BTreeMap::<String, Vec<String>>::new();
    let mut pending_heads = private.keys().cloned().collect::<VecDeque<_>>();
    let mut merged = Vec::new();
    while !ordinary.is_empty() || !available.is_empty() || !pending_heads.is_empty() {
        while let Some(stream_id) = pending_heads.pop_front() {
            #[cfg(test)]
            WEAVE_HEAD_VISITS.with(|count| count.set(count.get() + 1));
            let Some(row) = private.get(&stream_id).and_then(|stream| stream.front()) else {
                continue;
            };
            let Some(projection) = projections.get(&row.id) else {
                continue;
            };
            if let Some(anchor) = projection
                .source_event_id
                .as_ref()
                .filter(|anchor| !shown_source_ids.contains(anchor.as_str()))
            {
                blocked
                    .entry(anchor.to_string())
                    .or_default()
                    .push(stream_id);
                continue;
            }
            let time = row
                .created_at
                .map(|at| at.as_millisecond())
                .unwrap_or_else(|| projection.source_hlc.components().physical_ms as i64);
            available.insert((
                time,
                projection.source_hlc.clone(),
                projection.client_order_key.clone(),
                projection.exchange_id.to_string(),
                row.id.clone(),
                stream_id,
            ));
        }
        let private_precedes = available.first().is_some_and(|head| {
            ordinary.front().is_none_or(|row| {
                row.created_at
                    .is_some_and(|at| head.0 <= at.as_millisecond())
            })
        });
        if private_precedes {
            let Some(head) = available.pop_first() else {
                continue;
            };
            let stream_id = head.5;
            if let Some(row) = private.get_mut(&stream_id).and_then(VecDeque::pop_front) {
                merged.push(row);
                pending_heads.push_back(stream_id);
            }
        } else if let Some(row) = ordinary.pop_front() {
            if let Some(streams) = blocked.remove(&row.id) {
                pending_heads.extend(streams);
            }
            shown_source_ids.insert(row.id.clone());
            merged.push(row);
        } else {
            // Missing anchors cannot authorize an otherwise hidden private row.
            break;
        }
    }
    merged
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[tokio::test]
async fn search_and_timeline_use_the_same_signed_plaintext_grant_inventory() {
    use crate::state::current_index::search::tests::{authorized_store, install_search_field_rule};
    for handling in ["redact", "hash", "omit"] {
        let (_directory, mut store, account, original) = authorized_store().await;
        install_search_field_rule(&mut store, handling).await;
        let realm = &original.event.require_realm_id().unwrap();
        let index = crate::state::CurrentIndex::open(
            &account.authority,
            store.current_generation(),
            store.current_index_location(),
        )
        .await
        .unwrap();
        let cut = index.read_realm_cut(realm.as_str()).await.unwrap();
        let grants = index.search_grant_cut(realm, cut.generation).await.unwrap();
        let view = crate::current_projection::RealmCurrentView::new(
            realm.as_str(),
            cut.entries.clone(),
            cut.complete,
        )
        .unwrap();
        drop(cut);
        store
            .install_product_view_with_read_grants(view, Some(std::sync::Arc::new(grants)))
            .unwrap();
        let mut rows = chat_messages_from_search_originals(
            std::slice::from_ref(&original),
            &store,
            &account.authority,
            &account.device_id,
        );
        assert_eq!(rows.len(), 1);
        let plaintext = rows[0].body.clone();
        assert!(!plaintext.is_empty());
        rows[0].revisions.push(plaintext);
        project_member_rows(
            &store,
            &account.authority,
            realm.as_str(),
            &mut rows,
            arkret_canonical::Timestamp::now(),
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].body,
            if handling == "redact" {
                "[redacted]"
            } else {
                ""
            }
        );
        assert!(
            rows[0].revisions.is_empty()
                && rows[0].protocol_content.is_none()
                && rows[0].mentions.is_empty()
        );
        store.set_current_reset_required(true);
        project_member_rows(
            &store,
            &account.authority,
            realm.as_str(),
            &mut rows,
            arkret_canonical::Timestamp::now(),
        );
        assert!(rows.is_empty());
    }
}
