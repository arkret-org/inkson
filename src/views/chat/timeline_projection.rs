use super::*;

#[derive(Clone, PartialEq)]
pub(super) struct TimelineProjectionBasis {
    state: Rc<ClientLocalState>,
    realm: String,
    current_generation: Option<u64>,
    display_generation: Option<u64>,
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
    pub(super) static ORDINARY_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// A verified current cut can carry the only remaining copy of a Message
// tombstone. Never infer it from a withheld Event or an Event-only redaction.
fn apply_current_message_redactions(
    rows: &mut Vec<ChatMessage>,
    view: &crate::current_projection::RealmCurrentView,
) {
    use arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue;
    use arkret_wire::{CurrentSelector, CurrentState};
    let Ok(realm) = arkret_sdk::RealmId::new(view.realm_id.as_str()) else {
        return;
    };
    for entry in &view.entries {
        let CurrentState::Value {
            selector: CurrentSelector::ObjectRedaction { target_ref },
            revision,
            value,
        } = entry
        else {
            continue;
        };
        let Ok(id) = arkret_sdk::MessageId::new(target_ref.as_str()) else {
            continue;
        };
        let event = id.event_id().to_string();
        rows.retain(|row| {
            row.realm_id != view.realm_id
                || !(row.matches_id_or_protocol(id.as_str()) || row.id == event)
        });
        let Ok(redaction) = serde_json::from_value::<ObjectRedactionCurrentValue>(value.clone())
        else {
            continue;
        };
        if redaction
            .validate_at_revision(id.as_str(), revision)
            .is_err()
            || redaction.validate_realm(&realm).is_err()
        {
            continue;
        }
        let Some(stub) = redaction.redacted_message else {
            continue;
        };
        let Some(strand) = stub.strand_id else {
            continue;
        };
        rows.push(ChatMessage {
            realm_id: view.realm_id.clone(),
            id: event,
            protocol_message_id: Some(id.to_string()),
            strand_id: strand.to_string(),
            created_at: stub.created_at,
            timestamp: stub
                .created_at
                .map(|ts| ts.utc_datetime().strftime("%H:%M").to_string())
                .unwrap_or_default(),
            actor_id: None,
            sender: String::new(),
            executed_by: None,
            body: String::new(),
            content_format: None,
            protocol_content: None,
            local_scope: None,
            reply_to: None,
            reactions: Vec::new(),
            redacted: true,
            edited: false,
            revisions: Vec::new(),
            revision_source: None,
            pending: false,
            failed: false,
            error: None,
            mentions: Vec::new(),
            crypto_state: MessageCryptoState::Plaintext,
        });
    }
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
    // The controller also holds accepted rows for commands and retry.
    // Publishing those rows must not trigger a second full history fold.
    let seeds = scope.cage(messages.with_untracked(|rows| verified_scope_timeline_seed(rows)));
    scope.effect(move || {
        let next = messages.with(|rows| verified_scope_timeline_seed(rows));
        if seeds.with_untracked(|old| old != &next) {
            seeds.revise(|old| *old = next);
        }
    });
    scope.bond(move || {
        let _ = evidence_epoch;
        #[cfg(test)]
        ORDINARY_BUILDS.with(|count| count.set(count.get() + 1));
        let rows = seeds.get();
        let snapshot = basis.get();
        state_store.read(|store| {
            let identity = Some((&authority, principal.as_str(), &device));
            let mut folded = fold_local_state_into_chat_messages_with_sidecar(
                rows,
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
            if let Some(view) = &snapshot.current
                && view.complete_cut
                && store.display_cut_generation(&view.realm_id).is_some()
            {
                apply_current_message_redactions(&mut folded, view);
            }
            folded.retain(|row| row.realm_id == snapshot.realm);
            position_local_timeline_rows(folded)
        })
    })
}

/// Disposable content inputs exclude cursors and unrelated delivery bookkeeping.
pub(super) fn timeline_projection_basis(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    selected: Vary<String>,
) -> Bond<TimelineProjectionBasis> {
    let read_context = context.clone();
    let journals = std::cell::RefCell::new(crate::state::TimelineJournals::default());
    let read = move || {
        let realm = selected.get();
        read_context
            .state_store
            .read(|store| TimelineProjectionBasis {
                state: Rc::new(store.timeline_inputs(&realm, &mut journals.borrow_mut())),
                current: store
                    .current_product_view()
                    .filter(|view| view.realm_id == realm),
                current_generation: store.current_product_cut_generation(&realm),
                display_generation: store.display_cut_generation(&realm),
                realm,
                historical_content_revision: store.historical_content_rosters.revision(),
            })
    };
    let published = scope.cage(read());
    scope.effect(move || {
        let _ = context.realm_live_epoch.get();
        let _ = context.state_revision.get();
        let next = read();
        if published.with_untracked(|previous| previous != &next) {
            published.revise(|value| *value = next);
        }
    });
    scope.bond(move || published.get())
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
